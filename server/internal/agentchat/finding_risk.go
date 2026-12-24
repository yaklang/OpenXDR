package agentchat

import (
	"context"
	"encoding/json"
	"errors"
	"math/bits"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"openxdr/server/ent"
	"openxdr/server/ent/asset"
	"openxdr/server/ent/command"
	"openxdr/server/internal/clockskew"
	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/findings"
)

// findingRisk 仅读取固定探针的完整回执；目标由平台绑定，模型标题和级别不构成风险证据。
func (s *Service) findingRisk(ctx context.Context, session *ent.AgentSession, f *ent.Finding, ids []uuid.UUID) (string, time.Time, error) {
	return s.findingRiskWithDB(ctx, s.DB, session, f, ids)
}

func (s *Service) findingRiskWithDB(ctx context.Context, db *ent.Client, session *ent.AgentSession, f *ent.Finding, ids []uuid.UUID) (string, time.Time, error) {
	if f.GroupID != session.GroupID {
		return "", time.Time{}, errors.New("风险待办不属于当前组")
	}
	var work findings.Work
	if len(f.Work) > 0 && json.Unmarshal(f.Work, &work) != nil {
		return "", time.Time{}, errors.New("风险目标计划损坏")
	}
	if work.RiskTarget == nil {
		return "", time.Time{}, nil
	}
	if work.RiskTarget.AssetID != f.AssetID {
		return "", time.Time{}, errors.New("风险目标不属于当前主机或组")
	}
	probe, err := findingRiskProbe(work.RiskTarget)
	if err != nil {
		return "", time.Time{}, err
	}
	if probe == "" {
		return "", time.Time{}, nil
	}
	current, err := db.Asset.Query().Where(asset.IDEQ(f.AssetID), asset.GroupIDEQ(session.GroupID)).Exist(ctx)
	if err != nil {
		return "", time.Time{}, err
	}
	if !current {
		return "", time.Time{}, errors.New("风险主机已移出本组")
	}
	if len(ids) > 5 {
		return "", time.Time{}, errors.New("风险探针最多引用五条本轮指令")
	}
	now, err := clockskew.DBNow(ctx, db)
	if err != nil {
		return "", time.Time{}, err
	}
	seen := make(map[uuid.UUID]bool, len(ids))
	kind := ""
	var observed time.Time
	for _, id := range ids {
		if id == uuid.Nil || seen[id] {
			return "", time.Time{}, errors.New("风险探针指令编号无效或重复")
		}
		seen[id] = true
		c, err := db.Command.Query().Where(command.IDEQ(id), command.AssetIDEQ(f.AssetID)).Only(ctx)
		if err != nil {
			return "", time.Time{}, errors.New("风险探针不存在或不属该主机")
		}
		if c.CreatedAt.Before(session.CreatedAt.Add(-clockskew.Max)) || c.CreatedAt.After(now.Add(clockskew.Max)) || session.CreatedAt.After(now.Add(clockskew.Max)) {
			return "", time.Time{}, errors.New("风险探针不属于本轮有效时间范围")
		}
		if c.Kind != "exec" || c.Cmd == nil || *c.Cmd != probe {
			continue
		}
		if c.Status != "succeeded" || c.ExitCode == nil || *c.ExitCode != 0 || c.CompletedAt == nil || c.CompletedAt.Before(c.CreatedAt) || c.CompletedAt.After(now.Add(clockskew.Max)) || c.CompletedAt.Before(now.Add(-10*time.Minute)) || c.Truncated || c.Stdout == nil || strings.TrimSpace(*c.Stdout) == "" || len(*c.Stdout) > 8192 || c.Stderr != nil && strings.TrimSpace(*c.Stderr) != "" {
			return "", time.Time{}, errors.New("风险探针须为新鲜、完整、无错误的成功回执")
		}
		var measured string
		switch work.RiskTarget.Kind {
		case "disk_root":
			measured, err = parseFindingDiskRisk(*c.Stdout)
		case "memory":
			measured, err = parseFindingMemoryRisk(*c.Stdout)
		case "thin_pool":
			measured, err = parseFindingThinPoolRisk(*c.Stdout)
		}
		if err != nil {
			return "", time.Time{}, err
		}
		if c.CompletedAt.Equal(observed) && measured != kind {
			return "", time.Time{}, errors.New("同刻风险探针相互矛盾，不能据此判断恢复")
		}
		if observed.IsZero() || c.CompletedAt.After(observed) {
			kind, observed = measured, *c.CompletedAt
		}
	}
	// 不允许只挑旧危急样本，忽略平台已知的更新探针或仍未确认的探测。
	if !observed.IsZero() {
		newer, err := db.Command.Query().Where(
			command.AssetIDEQ(f.AssetID), command.KindEQ("exec"), command.CmdEQ(probe), command.IDNotIn(ids...),
			command.Or(command.CompletedAtGT(observed), command.And(command.StatusIn("pending", "sent", "unknown"), command.CreatedAtGT(observed))),
		).Exist(ctx)
		if err != nil {
			return "", time.Time{}, err
		}
		if newer {
			return "", time.Time{}, errors.New("存在未引用的更新风险探针，旧样本不能代表当前状态")
		}
	}
	// 查询期间转组的旧回执不能用于新的风险判断。
	current, err = db.Asset.Query().Where(asset.IDEQ(f.AssetID), asset.GroupIDEQ(session.GroupID)).Exist(ctx)
	if err != nil {
		return "", time.Time{}, err
	}
	if !current {
		return "", time.Time{}, errors.New("风险主机已移出本组")
	}
	if kind == "" {
		return "", time.Time{}, nil
	}
	return kind, observed, nil
}

func findingProbeLines(out string) []string {
	var lines []string
	for _, line := range strings.Split(out, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func findingProbeUint(s string) (uint64, error) {
	if s == "" {
		return 0, errors.New("风险探针数值缺失")
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, errors.New("风险探针数值无效")
		}
	}
	return strconv.ParseUint(s, 10, 64)
}

func parseFindingDiskRisk(out string) (string, error) {
	bad := errors.New("根磁盘探针格式、容量或挂载不一致")
	lines := findingProbeLines(out)
	if len(lines) != 2 || strings.Join(strings.Fields(lines[0]), " ") != "Filesystem 1024-blocks Used Available Capacity Mounted on" {
		return "", bad
	}
	row := strings.Fields(lines[1])
	if len(row) != 6 || row[5] != "/" || !strings.HasSuffix(row[4], "%") {
		return "", bad
	}
	total, e1 := findingProbeUint(row[1])
	used, e2 := findingProbeUint(row[2])
	available, e3 := findingProbeUint(row[3])
	percent, e4 := findingProbeUint(strings.TrimSuffix(row[4], "%"))
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || total == 0 || used > total || available > total-used || used+available == 0 || percent > 100 {
		return "", bad
	}
	// POSIX df 容量按 used/(used+available) 向上取整；保留块不包含在 available 中。
	hi, lo := bits.Mul64(used, 100)
	calculated, remainder := bits.Div64(hi, lo, used+available)
	if remainder != 0 {
		calculated++
	}
	if calculated != percent {
		return "", bad
	}
	if percent >= 95 {
		return "disk_pressure", nil
	}
	return "disk_ok", nil
}

func parseFindingMemoryRisk(out string) (string, error) {
	bad := errors.New("内存探针必须包含唯一且完整的字节容量行")
	lines := findingProbeLines(out)
	if len(lines) != 3 || strings.Join(strings.Fields(lines[0]), " ") != "total used free shared buff/cache available" {
		return "", bad
	}
	mem, swap := strings.Fields(lines[1]), strings.Fields(lines[2])
	if len(mem) != 7 || mem[0] != "Mem:" || len(swap) != 4 || swap[0] != "Swap:" {
		return "", bad
	}
	m := make([]uint64, 6)
	v := make([]uint64, 3)
	for i := range m {
		value, err := findingProbeUint(mem[i+1])
		if err != nil {
			return "", bad
		}
		m[i] = value
	}
	for i := range v {
		value, err := findingProbeUint(swap[i+1])
		if err != nil {
			return "", bad
		}
		v[i] = value
	}
	if m[0] == 0 || v[1] > v[0] || v[2] != v[0]-v[1] {
		return "", bad
	}
	for _, value := range m[1:] {
		if value > m[0] {
			return "", bad
		}
	}
	lowMemory := m[5] <= m[0]/10 && m[5] <= 2<<30
	// 分段计算 95% 的向上取整阈值，避免 uint64 乘法溢出。
	threshold := v[0]/100*95 + (v[0]%100*95+99)/100
	if lowMemory && v[0] > 0 && v[1] >= threshold {
		return "memory_pressure", nil
	}
	if !lowMemory || v[0] > 0 {
		return "memory_ok", nil
	}
	// 没有 swap 且可用内存仍低，不把“无法满足该探针条件”冒充恢复。
	return "", nil
}

func findingRiskProbe(target *findings.RiskTarget) (string, error) {
	if target == nil {
		return "", nil
	}
	switch target.Kind {
	case "disk_root":
		if target.Mount != "/" || target.Pool != "" {
			return "", errors.New("根磁盘风险目标必须精确为根挂载")
		}
		return "df -P /", nil
	case "memory":
		if target.Mount != "" || target.Pool != "" {
			return "", errors.New("内存风险目标不能包含挂载路径或存储池")
		}
		return "free -b", nil
	case "thin_pool":
		if target.Mount != "" || !commandgate.ValidThinPool(target.Pool) {
			return "", errors.New("thin 池风险目标必须精确为合法的 VG/LV")
		}
		probe, _ := commandgate.ThinPoolProbeCommand(target.Pool)
		return probe, nil
	default:
		return "", nil
	}
}

func parseFindingThinPoolRisk(out string) (string, error) {
	reading, err := findings.ParseThinPoolProbe(out)
	if err != nil {
		return "", err
	}
	if reading.Pressure {
		return "thin_pool_pressure", nil
	}
	return "thin_pool_ok", nil
}
