package aiskills

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
	"github.com/google/uuid"
	"github.com/nats-io/nats.go"

	"openxdr/server/ent"
	"openxdr/server/ent/aipolicy"
	"openxdr/server/ent/aiskill"
	"openxdr/server/internal/airuntime"
)

const reloadSubject = "openxdr.ai.surface.reload"

// Manager 管理 L1' 组织防御策略（ai_policies）与 L2/L3 安全排查 Skill（ai_skills）。
// 以 PostgreSQL 为真相源，启动及变更时将启用的 Skill 物化到本地 SOLARIS_DATA_DIR/skills 目录，
// 刷新 Solaris SkillLoader 并经 UpdateSurface 免重启热生效；多节点部署下经 NATS 广播同步。
type Manager struct {
	DB        *ent.Client
	Runtime   *airuntime.Runtime
	SkillsDir string
	NodeID    string

	mu     sync.Mutex
	closed bool
	loader *solarisagent.SkillLoader
	nc     *nats.Conn
	sub    *nats.Subscription

	policyMu      sync.RWMutex
	groupPolicies map[uuid.UUID]string
}

// New 创建策略与 Skill 热管理服务，并初始化 Solaris SkillLoader 挂载到统一 Runtime。
func New(ctx context.Context, db *ent.Client, rt *airuntime.Runtime, natsURL string) (*Manager, error) {
	if db == nil || rt == nil {
		return nil, errors.New("aiskills: DB 与 Runtime 不能为空")
	}
	skillsDir := filepath.Join(rt.DataDir(), "skills")
	if err := os.MkdirAll(skillsDir, 0o755); err != nil {
		return nil, fmt.Errorf("aiskills: 创建 skills 目录失败: %w", err)
	}
	m := &Manager{
		DB:            db,
		Runtime:       rt,
		SkillsDir:     skillsDir,
		NodeID:        rt.Accessor().NodeID(),
		groupPolicies: make(map[uuid.UUID]string),
	}

	if err := m.EnsureDefaults(ctx); err != nil {
		slog.Warn("初始化默认 AI 策略与内置 Skill 失败", "err", err)
	}
	if err := m.materializeSkills(ctx); err != nil {
		slog.Warn("物化 AI Skill 目录失败", "err", err)
	}

	loader, err := solarisagent.CreateSkillLoader(solarisagent.SkillLoaderOptions{
		Roots: []string{skillsDir},
		DiscoverOptions: solarisagent.DiscoverSkillsOptions{
			IDStrategy:  solarisagent.SkillIDStrategyRelativePath,
			Validation:  solarisagent.SkillValidationLenient,
			OnDuplicate: solarisagent.SkillDuplicateLastWins,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("aiskills: 创建 Solaris SkillLoader 失败: %w", err)
	}
	m.loader = loader
	rt.SetSkillLoader(loader)

	if err := m.applyDefenseScope(ctx); err != nil {
		slog.Warn("加载 L1' 组织防御策略失败", "err", err)
	}

	if strings.TrimSpace(natsURL) != "" {
		if nc, nErr := nats.Connect(
			natsURL,
			nats.Name("openxdr-ai-skills-"+m.NodeID),
			nats.MaxReconnects(-1),
			nats.ReconnectWait(time.Second),
			// core pub/sub 不持久：断线期间别的节点发的重载广播收不到，重连后主动对一次库
			nats.ReconnectHandler(func(*nats.Conn) { go m.reloadAsync("NATS 重连后") }),
		); nErr != nil {
			slog.Warn("aiskills 连接 NATS 失败，仅本节点热重载", "err", nErr)
		} else {
			m.nc = nc
			if sub, sErr := nc.Subscribe(reloadSubject, func(msg *nats.Msg) {
				if strings.TrimSpace(string(msg.Data)) == m.NodeID {
					return
				}
				go m.reloadAsync("收到 NATS 广播后")
			}); sErr != nil {
				slog.Warn("aiskills 订阅 NATS 重载广播失败", "err", sErr)
			} else {
				m.sub = sub
				_ = nc.FlushTimeout(5 * time.Second)
			}
		}
	}
	return m, nil
}

// EnsureDefaults 幂等补齐默认全局 L1' 组织防御策略与内置 L2 安全排查 Skill（不覆盖管理员已修改版本）。
func (m *Manager) EnsureDefaults(ctx context.Context) error {
	if m == nil || m.DB == nil {
		return nil
	}
	existsPolicy, err := m.DB.AIPolicy.Query().Where(aipolicy.ScopeKeyEQ("global")).Exist(ctx)
	if err != nil {
		return err
	}
	if !existsPolicy {
		if _, err := m.DB.AIPolicy.Create().
			SetScopeKey("global").
			SetTitle("全局组织防御策略（defense-scope.md）").
			SetContent(DefaultDefenseScopeMarkdown).
			SetVersion(1).
			SetUpdatedBy("system").
			Save(ctx); err != nil && !ent.IsConstraintError(err) {
			return err
		}
	}

	for _, seed := range BuiltinSkills() {
		exists, err := m.DB.AISkill.Query().Where(aiskill.SkillIDEQ(seed.SkillID)).Exist(ctx)
		if err != nil {
			return err
		}
		if exists {
			continue
		}
		if _, err := m.DB.AISkill.Create().
			SetSkillID(seed.SkillID).
			SetName(seed.Name).
			SetDescription(seed.Description).
			SetWhenToUse(seed.WhenToUse).
			SetMarkdown(seed.Markdown).
			SetBuiltin(true).
			SetEnabled(true).
			SetVersion(1).
			SetUpdatedBy("system").
			Save(ctx); err != nil && !ent.IsConstraintError(err) {
			return err
		}
	}
	return nil
}

func (m *Manager) reloadAsync(reason string) {
	rctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := m.ReloadLocal(rctx); err != nil {
		slog.Warn(reason+"热重载 AI 策略与 Skill 失败", "err", err)
	}
}

// ReloadAndBroadcast 立即在本节点物化并热重载 Solaris SkillLoader + UpdateSurface，同时经 NATS 通知集群其余节点。
// 库已提交才会走到这里，库是事实源：本节点重载失败也照常广播，不让其余节点停在旧版本。
func (m *Manager) ReloadAndBroadcast(ctx context.Context) error {
	err := m.ReloadLocal(ctx)
	if m.nc != nil {
		_ = m.nc.Publish(reloadSubject, []byte(m.NodeID))
		_ = m.nc.FlushTimeout(3 * time.Second)
	}
	return err
}

// ReloadLocal 仅在当前节点执行：物化启用的 Skill、刷新 SkillLoader、更新 L1' 防御策略并调用 UpdateSurface 热生效。
func (m *Manager) ReloadLocal(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}

	if err := m.materializeSkills(ctx); err != nil {
		return err
	}
	if m.loader != nil && !m.loader.IsClosed() {
		if _, err := m.loader.Reload(ctx); err != nil {
			return fmt.Errorf("SkillLoader.Reload 失败: %w", err)
		}
	}
	if err := m.applyDefenseScope(ctx); err != nil {
		return err
	}
	return m.Runtime.SyncSurface(ctx)
}

// GroupPolicy 返回指定资产组的 L1' 组级防御策略正文（未配置或为空时返回空串）。
// 严格按 groupID 精确隔离，绝不跨组回退或混入其他资产组策略。
func (m *Manager) GroupPolicy(groupID uuid.UUID) string {
	if m == nil || groupID == uuid.Nil {
		return ""
	}
	m.policyMu.RLock()
	defer m.policyMu.RUnlock()
	return m.groupPolicies[groupID]
}

func (m *Manager) applyDefenseScope(ctx context.Context) error {
	rows, err := m.DB.AIPolicy.Query().All(ctx)
	if err != nil {
		return err
	}
	globalMD := DefaultDefenseScopeMarkdown
	foundGlobal := false
	nextGroups := make(map[uuid.UUID]string)
	for _, row := range rows {
		content := strings.TrimSpace(row.Content)
		if row.ScopeKey == "global" {
			foundGlobal = true
			globalMD = content
			continue
		}
		if rawGID, ok := strings.CutPrefix(row.ScopeKey, "group:"); ok && content != "" {
			if gid, pErr := uuid.Parse(strings.TrimSpace(rawGID)); pErr == nil && gid != uuid.Nil {
				nextGroups[gid] = content
			}
		} else if row.GroupID != nil && *row.GroupID != uuid.Nil && content != "" {
			nextGroups[*row.GroupID] = content
		}
	}
	if !foundGlobal {
		globalMD = DefaultDefenseScopeMarkdown
	}
	m.policyMu.Lock()
	m.groupPolicies = nextGroups
	m.policyMu.Unlock()
	m.Runtime.SetDefenseScope(globalMD)
	return nil
}

// materializeSkills 将数据库中 enabled=true 的 Skill 原子同步到本地目录，先写新版本再移除已删除/禁用项，避免清空窗口。
func (m *Manager) materializeSkills(ctx context.Context) error {
	rows, err := m.DB.AISkill.Query().Where(aiskill.EnabledEQ(true)).All(ctx)
	if err != nil {
		return err
	}
	cleanRoot := filepath.Clean(m.SkillsDir)
	desiredFiles := make(map[string]struct{}, len(rows))
	desiredDirs := map[string]struct{}{cleanRoot: {}}

	for _, row := range rows {
		if !solarisagent.IsValidSkillID(row.SkillID) {
			slog.Warn("跳过非法 Skill ID", "skill_id", row.SkillID)
			continue
		}
		targetDir := filepath.Clean(filepath.Join(cleanRoot, filepath.FromSlash(row.SkillID)))
		if !strings.HasPrefix(targetDir, cleanRoot+string(os.PathSeparator)) {
			continue
		}
		if err := os.MkdirAll(targetDir, 0o755); err != nil {
			return err
		}
		content := EnsureFrontmatter(row.SkillID, row.Name, row.Description, row.WhenToUse, row.Markdown)
		targetFile := filepath.Join(targetDir, "SKILL.md")
		tmpFile := filepath.Join(targetDir, ".SKILL.md.tmp")
		if err := os.WriteFile(tmpFile, []byte(content), 0o644); err != nil {
			return err
		}
		if err := os.Rename(tmpFile, targetFile); err != nil {
			_ = os.Remove(tmpFile)
			return err
		}
		desiredFiles[targetFile] = struct{}{}
		for d := targetDir; d != cleanRoot && strings.HasPrefix(d, cleanRoot+string(os.PathSeparator)); d = filepath.Dir(d) {
			desiredDirs[d] = struct{}{}
		}
	}

	// 清理已禁用/已删除的 SKILL.md 与空目录
	var staleDirs []string
	_ = filepath.WalkDir(cleanRoot, func(p string, d os.DirEntry, wErr error) error {
		if wErr != nil || p == cleanRoot {
			return nil
		}
		cleanP := filepath.Clean(p)
		if d.IsDir() {
			if _, ok := desiredDirs[cleanP]; !ok {
				staleDirs = append(staleDirs, cleanP)
			}
			return nil
		}
		if _, ok := desiredFiles[cleanP]; !ok {
			_ = os.Remove(cleanP)
		}
		return nil
	})
	for i := len(staleDirs) - 1; i >= 0; i-- {
		_ = os.RemoveAll(staleDirs[i])
	}
	return nil
}

// EnsureFrontmatter 确保写入磁盘的 SKILL.md 符合 Solaris SkillLoader Frontmatter 规范。
func EnsureFrontmatter(skillID, name, description, whenToUse, body string) string {
	normalized := strings.ReplaceAll(body, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	trimmed := strings.TrimSpace(normalized)
	if strings.HasPrefix(trimmed, "---\n") {
		return trimmed + "\n"
	}
	shortName := cmp.Or(strings.TrimSpace(name), filepath.Base(skillID))
	// Solaris skill name 须为合法短名；若含中文，使用 skillID 最后一段作 frontmatter name 并将中文写入正文标题。
	fmName := filepath.Base(skillID)
	desc := strings.ReplaceAll(strings.ReplaceAll(cmp.Or(strings.TrimSpace(description), shortName), "\r", " "), "\n", " ")
	var b strings.Builder
	b.WriteString("---\n")
	fmt.Fprintf(&b, "name: %s\n", fmName)
	fmt.Fprintf(&b, "description: %s\n", strconv.Quote(desc))
	if w := strings.TrimSpace(whenToUse); w != "" {
		wClean := strings.ReplaceAll(strings.ReplaceAll(w, "\r", " "), "\n", " ")
		fmt.Fprintf(&b, "when_to_use: %s\n", strconv.Quote(wClean))
	}
	b.WriteString("---\n\n")
	b.WriteString(trimmed)
	b.WriteString("\n")
	return b.String()
}

// ValidateSkillMarkdown 在入库前用 Solaris 原生解析器校验 Skill ID 与 Markdown 格式。
func ValidateSkillMarkdown(skillID, name, description, whenToUse, body string) error {
	if !solarisagent.IsValidSkillID(skillID) {
		return fmt.Errorf("非法的 Skill ID %q（需为小写字母/数字/连字符与斜杠路径，如 custom/my-playbook）", skillID)
	}
	if strings.TrimSpace(body) == "" {
		return errors.New("Skill Markdown 正文不能为空")
	}
	content := EnsureFrontmatter(skillID, name, description, whenToUse, body)
	res, err := solarisagent.ParseSkillMarkdown([]byte(content), solarisagent.ParseSkillOptions{
		Validation: solarisagent.SkillValidationLenient,
	})
	if err != nil {
		return fmt.Errorf("Skill Markdown 格式校验失败: %w", err)
	}
	for _, d := range res.Diagnostics {
		if d.Severity == solarisagent.SkillDiagnosticError {
			return fmt.Errorf("Skill 校验错误: %s", d.Message)
		}
	}
	return nil
}

// LoadedStatus 返回 Solaris SkillLoader 当前内存态的已加载 Skill 摘要与诊断信息。
func (m *Manager) LoadedStatus() ([]solarisagent.SkillSummary, []solarisagent.SkillDiscoveryDiagnostic) {
	if m == nil || m.loader == nil {
		return nil, nil
	}
	summaries, _ := m.loader.Skills("")
	return summaries, m.loader.Diagnostics()
}

// Close 释放 NATS 订阅与 Solaris SkillLoader。
func (m *Manager) Close(ctx context.Context) {
	if m == nil {
		return
	}
	if m.sub != nil {
		_ = m.sub.Unsubscribe()
	}
	if m.nc != nil {
		m.nc.Close()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	if m.loader != nil && !m.loader.IsClosed() {
		_ = m.loader.Close(ctx)
	}
}
