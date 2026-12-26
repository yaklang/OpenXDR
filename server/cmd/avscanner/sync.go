package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	maxRuleContentBytes           = 256 << 10 // 单条规则内容上限 256 KiB（与服务端一致）
	maxPlatformRulesResponseBytes = 8 << 20   // 平台规则响应上限（服务端总内容上限 4 MiB + JSON 包装）
	maxUpstreamRuleBytes          = 1 << 20   // 单个上游 YARA 规则文件上限 1 MiB
	// 平台规则的临时文件后缀。ClamAV 目录与 freshclam 共用，清理时只认自己的，不碰它下载中的文件
	tmpSuffix = ".openxdr.tmp"
)

type platformRule struct {
	Engine    string `json:"engine"`
	Name      string `json:"name"`
	Version   int    `json:"version"`
	SHA256    string `json:"sha256"`
	Content   string `json:"content"`
	UpdatedAt string `json:"updatedAt"`
}

type platformRulesResponse struct {
	Rules       []platformRule `json:"rules"`
	GeneratedAt string         `json:"generatedAt"`
}

// fetchPlatformRules 调用 GET /api/integration/v1/av/rules（Bearer OPENXDR_TOKEN）。
func (a *app) fetchPlatformRules(ctx context.Context) ([]platformRule, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	u := a.cfg.openxdrURL + "/api/integration/v1/av/rules"
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+a.cfg.token)
	req.Header.Set("Accept", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("连接平台失败: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPlatformRulesResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("读取平台响应失败: %w", err)
	}
	if len(body) > maxPlatformRulesResponseBytes {
		return nil, fmt.Errorf("平台规则响应超过 %d MiB", maxPlatformRulesResponseBytes>>20)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("平台返回 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out platformRulesResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("平台规则响应 JSON 无效: %w", err)
	}
	return out.Rules, nil
}

// ruleKey 规则在本地状态中的唯一键。
func ruleKey(engine, name string) string { return engine + "/" + name }

// safeRuleName 只允许服务端约定的字符集，避免路径穿越；服务端已校验，这里再兜底一次。
func safeRuleName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for _, r := range name {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return name != "." && name != ".." && !strings.Contains(name, "..")
}

// platformFilePath 返回平台规则在本地目录中的目标文件名。
func (a *app) platformFilePath(engine, name string) string {
	switch engine {
	case "clamav":
		// name 带 .ldb 后缀则保持（逻辑签名），带 .ndb 或其它则按 .ndb 字节签名落盘
		if strings.HasSuffix(name, ".ldb") || strings.HasSuffix(name, ".ndb") {
			return filepath.Join(a.cfg.clamavDBDir, name)
		}
		return filepath.Join(a.cfg.clamavDBDir, name+".ndb")
	case "yara":
		if strings.HasSuffix(name, ".yar") {
			return filepath.Join(a.cfg.rulesDir, "yara", name)
		}
		return filepath.Join(a.cfg.rulesDir, "yara", name+".yar")
	}
	return ""
}

// aggregateDigest 把某引擎已落盘的规则按 name:version:sha256 排序后求摘要，作为引擎状态展示值。
func (a *app) aggregateDigest(engine string) (version int, digest string) {
	lines := []string{}
	for key, r := range a.applied {
		if name, ok := strings.CutPrefix(key, engine+"/"); ok {
			version = max(version, r.version)
			lines = append(lines, fmt.Sprintf("%s:%d:%s", name, r.version, r.sha256))
		}
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return version, hex.EncodeToString(sum[:])
}

// writeFileAtomic 先写同目录临时文件再 rename，避免半截文件被扫描器读到。
func writeFileAtomic(dst string, data []byte) error {
	tmp := dst + tmpSuffix
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// validateYaraFile 用 `yara -w <tmp> /dev/null` 做编译校验：退出码 0 才算编译通过。
func (a *app) validateYaraFile(ctx context.Context, file string) error {
	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(runCtx, a.cfg.yara, "-w", file, os.DevNull).CombinedOutput()
	if err != nil {
		return fmt.Errorf("yara 编译校验失败: %w: %s", err, truncate(strings.TrimSpace(string(out)), 300))
	}
	return nil
}

// validateClamavRule 用 clamscan 只加载这一个规则文件试扫空文件。坏规则进了签名目录，clamd 重载或重启都会失败，
// 连官方库一起不可用，所以写入前必须先过这一关。clamscan 按扩展名认格式，临时文件要保持原扩展名。
func (a *app) validateClamavRule(ctx context.Context, dst string, content []byte) error {
	dir, err := os.MkdirTemp(a.cfg.cacheDir, "clamav-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	rule, empty := filepath.Join(dir, "rule"+filepath.Ext(dst)), filepath.Join(dir, "empty")
	if err := os.WriteFile(rule, content, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		return err
	}
	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(runCtx, a.cfg.clamscan, "--no-summary", "-d", rule, empty).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ClamAV 规则校验失败: %w: %s", err, truncate(strings.TrimSpace(string(out)), 300))
	}
	return nil
}

// reloadClamd 通知 clamd 重新加载签名；失败只记录，不删除已写入的规则文件。
func (a *app) reloadClamd(ctx context.Context) error {
	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(runCtx, a.cfg.clamdscan, "--reload").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// applyPlatformRules 把平台规则差异下发到本地目录，并更新引擎状态与 /healthz。
func (a *app) applyPlatformRules(ctx context.Context, rules []platformRule, now time.Time) {
	desired := map[string]platformRule{}
	clamavRules := []platformRule{}
	yaraRules := []platformRule{}
	// foo 与 foo.yar 落到同一个文件：只认排在前面的，另一条报错，不让它们每轮互相覆盖
	owner, conflict := map[string]string{}, map[string]string{}
	rules = slices.SortedFunc(slices.Values(rules), func(x, y platformRule) int { return strings.Compare(x.Name, y.Name) })
	for _, r := range rules {
		if !safeRuleName(r.Name) || (r.Engine != "clamav" && r.Engine != "yara") {
			slog.Warn("忽略非法平台规则", "engine", r.Engine, "name", r.Name)
			continue
		}
		if len(r.Content) > maxRuleContentBytes {
			slog.Warn("忽略超过大小上限的平台规则", "engine", r.Engine, "name", r.Name, "bytes", len(r.Content))
			continue
		}
		dst := a.platformFilePath(r.Engine, r.Name)
		if first, ok := owner[dst]; ok {
			conflict[r.Engine] = fmt.Sprintf("规则 %s 与 %s 对应同一个文件，未下发", r.Name, first)
			slog.Warn("平台规则文件名冲突", "engine", r.Engine, "name", r.Name, "kept", first)
			continue
		}
		owner[dst] = r.Name
		desired[ruleKey(r.Engine, r.Name)] = r
		if r.Engine == "clamav" {
			clamavRules = append(clamavRules, r)
		} else {
			yaraRules = append(yaraRules, r)
		}
	}

	// clamav：逐条校验写入后统一 --reload，校验失败保留旧文件
	clamavChanged := false
	clamavErr := conflict["clamav"]
	for _, r := range clamavRules {
		key := ruleKey(r.Engine, r.Name)
		dst := a.platformFilePath(r.Engine, r.Name)
		if prev, ok := a.applied[key]; ok && prev.version == r.Version && prev.sha256 == r.SHA256 && prev.file == dst {
			if _, err := os.Stat(dst); err == nil {
				continue
			}
		}
		if err := a.validateClamavRule(ctx, dst, []byte(r.Content)); err != nil {
			clamavErr = fmt.Sprintf("规则 %s 校验失败: %v", r.Name, err)
			slog.Error("ClamAV 规则校验失败，保留旧版本", "name", r.Name, "err", err)
			continue
		}
		if err := writeFileAtomic(dst, []byte(r.Content)); err != nil {
			clamavErr = fmt.Sprintf("写入规则 %s 失败: %v", r.Name, err)
			slog.Error("写入 ClamAV 规则失败", "name", r.Name, "err", err)
			// 保留旧记录，下一轮重试
			continue
		}
		a.applied[key] = appliedRule{version: r.Version, sha256: r.SHA256, file: dst}
		clamavChanged = true
	}
	// 删除平台已不存在的旧 clamav 文件；有文件被删同样需要重载 clamd
	if a.removeStale(a.cfg.clamavDBDir, "clamav", desired) {
		clamavChanged = true
	}
	a.clamavReload = a.clamavReload || clamavChanged
	if a.clamavReload {
		if err := a.reloadClamd(ctx); err != nil {
			if clamavErr == "" {
				clamavErr = "clamdscan --reload 失败: " + err.Error()
			}
			slog.Error("通知 clamd 重载失败（规则文件已保留，下一轮重试）", "err", err)
		} else {
			a.clamavReload = false
		}
	}

	// yara：写前编译校验，失败保留旧文件
	yaraChanged := false
	yaraErr := conflict["yara"]
	for _, r := range yaraRules {
		key := ruleKey(r.Engine, r.Name)
		dst := a.platformFilePath(r.Engine, r.Name)
		if prev, ok := a.applied[key]; ok && prev.version == r.Version && prev.sha256 == r.SHA256 && prev.file == dst {
			if _, err := os.Stat(dst); err == nil {
				continue
			}
		}
		tmp := dst + tmpSuffix
		if err := os.WriteFile(tmp, []byte(r.Content), 0o644); err != nil {
			yaraErr = fmt.Sprintf("写入规则 %s 失败: %v", r.Name, err)
			slog.Error("写入 YARA 规则临时文件失败", "name", r.Name, "err", err)
			continue
		}
		if err := a.validateYaraFile(ctx, tmp); err != nil {
			_ = os.Remove(tmp)
			yaraErr = fmt.Sprintf("规则 %s 编译校验失败: %v", r.Name, err)
			slog.Error("YARA 规则编译校验失败，保留旧版本", "name", r.Name, "err", err)
			continue
		}
		if err := os.Rename(tmp, dst); err != nil {
			_ = os.Remove(tmp)
			yaraErr = fmt.Sprintf("替换规则 %s 失败: %v", r.Name, err)
			slog.Error("替换 YARA 规则失败", "name", r.Name, "err", err)
			continue
		}
		a.applied[key] = appliedRule{version: r.Version, sha256: r.SHA256, file: dst}
		yaraChanged = true
	}
	if a.removeStale(filepath.Join(a.cfg.rulesDir, "yara"), "yara", desired) {
		yaraChanged = true
	}

	// 更新引擎状态：版本与摘要按实际落盘的规则算，校验没过的不算
	a.mu.Lock()
	defer a.mu.Unlock()
	a.clamavState.Error, a.yaraState.Error = clamavErr, yaraErr
	if clamavChanged {
		a.clamavState.Version, a.clamavState.SHA256 = a.aggregateDigest("clamav")
		a.clamavState.UpdatedAt = &now
	}
	if yaraChanged {
		a.yaraState.Version, a.yaraState.SHA256 = a.aggregateDigest("yara")
		a.yaraState.UpdatedAt = &now
	}
}

// removeStale 删除平台规则集合中已不存在的本地文件（只处理平台管理的子目录）。
// ClamAV 目录与 freshclam 官方库共用，因此只清理平台规则形态的文件（.ndb/.ldb 与自己的临时文件），
// 不碰官方库（.cvd/.cld/.dat 等）。
func (a *app) removeStale(dir, engine string, desired map[string]platformRule) bool {
	removed := false
	dir = filepath.Clean(dir)
	want := map[string]bool{}
	for _, r := range desired {
		if r.Engine == engine {
			want[filepath.Base(a.platformFilePath(engine, r.Name))] = true
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return removed
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasSuffix(name, tmpSuffix) {
			if os.Remove(filepath.Join(dir, name)) == nil {
				removed = true
			}
			continue
		}
		if !want[name] && managedRuleFile(engine, name) {
			if os.Remove(filepath.Join(dir, name)) == nil {
				removed = true
			}
		}
	}
	// 清理 applied 中不再存在的规则
	for key, ap := range a.applied {
		if strings.HasPrefix(key, engine+"/") {
			name := strings.TrimPrefix(key, engine+"/")
			if _, ok := desired[ruleKey(engine, name)]; !ok {
				delete(a.applied, key)
			} else if filepath.Dir(ap.file) != dir {
				delete(a.applied, key)
			}
		}
	}
	return removed
}

// managedRuleFile 判断目录中的文件是否属于平台下发的规则形态。
func managedRuleFile(engine, name string) bool {
	switch engine {
	case "clamav":
		return strings.HasSuffix(name, ".ndb") || strings.HasSuffix(name, ".ldb")
	case "yara":
		return strings.HasSuffix(name, ".yar")
	}
	return false
}

// upstreamName 从上游 URL 推导稳定的本地文件名（去扩展名、字符净化）。
func upstreamName(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "upstream"
	}
	base := path.Base(strings.TrimSuffix(u.Path, "/"))
	base = strings.TrimSuffix(base, ".yar")
	var b strings.Builder
	for _, r := range base {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	name := strings.Trim(b.String(), "._")
	if name == "" {
		sum := sha256.Sum256([]byte(rawURL))
		name = "yara-" + hex.EncodeToString(sum[:4])
	}
	if len(name) > 80 {
		name = name[:80]
	}
	return name
}

// syncUpstream 拉取各上游 YARA 规则源；单源失败保留旧文件并记录错误。
func (a *app) syncUpstream(ctx context.Context) {
	now := time.Now().UTC()
	used := map[string]string{}
	for i, raw := range a.cfg.yaraUpstreamURLs {
		st := a.fetchUpstreamOne(ctx, i, raw, used, now)
		a.mu.Lock()
		if i < len(a.upstream) {
			a.upstream[i] = st
		}
		a.mu.Unlock()
	}
	a.mu.Lock()
	a.upstreamLastSyncAt = &now
	a.mu.Unlock()
}

func (a *app) fetchUpstreamOne(ctx context.Context, idx int, raw string, used map[string]string, now time.Time) upstreamSourceState {
	name := upstreamName(raw)
	// 同名不同源时追加 URL 摘要，避免互相覆盖
	if prev, ok := used[name]; ok && prev != raw {
		sum := sha256.Sum256([]byte(raw))
		name = name + "-" + hex.EncodeToString(sum[:4])
	}
	used[name] = raw

	a.mu.Lock()
	st := upstreamSourceState{URL: raw, Name: name}
	if idx < len(a.upstream) {
		st.SHA256 = a.upstream[idx].SHA256
		st.UpdatedAt = a.upstream[idx].UpdatedAt
	}
	a.mu.Unlock()
	dst := filepath.Join(a.cfg.yaraRulesDir, name+".yar")

	reqCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, raw, nil)
	if err != nil {
		st.Error = err.Error()
		return st
	}
	if etag := a.upstreamETags[raw]; etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := a.upstreamClient.Do(req)
	if err != nil {
		st.Error = "拉取失败: " + err.Error()
		slog.Warn("拉取上游 YARA 规则失败，保留旧文件", "url", raw, "err", err)
		return st
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		st.Error = ""
		if _, err := os.Stat(dst); err != nil {
			// 本地文件丢了但上游 304：清掉 ETag 让下一轮重新下载
			delete(a.upstreamETags, raw)
			st.Error = "本地文件缺失，下一轮重新下载"
		}
		return st
	}
	if resp.StatusCode != http.StatusOK {
		st.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		slog.Warn("上游 YARA 规则返回非 200，保留旧文件", "url", raw, "status", resp.StatusCode)
		return st
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamRuleBytes+1))
	if err != nil {
		st.Error = "读取失败: " + err.Error()
		return st
	}
	if len(body) > maxUpstreamRuleBytes {
		st.Error = "规则文件超过 1 MiB"
		return st
	}
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])
	if existing, err := os.ReadFile(dst); err == nil {
		oldSum := sha256.Sum256(existing)
		if hex.EncodeToString(oldSum[:]) == digest {
			if etag := resp.Header.Get("ETag"); etag != "" {
				a.upstreamETags[raw] = etag
			}
			st.SHA256 = digest
			if st.UpdatedAt == nil {
				t := now
				st.UpdatedAt = &t
			}
			st.Error = ""
			return st
		}
	}
	// 写前编译校验：坏规则不替换旧文件，ETag 也不更新，下一轮继续尝试
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, body, 0o644); err != nil {
		st.Error = "写入临时文件失败: " + err.Error()
		slog.Error("写入上游 YARA 临时文件失败", "url", raw, "err", err)
		return st
	}
	if err := a.validateYaraFile(ctx, tmp); err != nil {
		_ = os.Remove(tmp)
		st.Error = "编译校验失败: " + err.Error()
		slog.Warn("上游 YARA 规则编译校验失败，保留旧文件", "url", raw, "err", err)
		return st
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		st.Error = "替换失败: " + err.Error()
		slog.Error("替换上游 YARA 规则失败，保留旧文件", "url", raw, "err", err)
		return st
	}
	if etag := resp.Header.Get("ETag"); etag != "" {
		a.upstreamETags[raw] = etag
	}
	st.SHA256 = digest
	st.UpdatedAt = &now
	st.Error = ""
	slog.Info("上游 YARA 规则已更新", "url", raw, "file", dst, "sha256", digest)
	return st
}
