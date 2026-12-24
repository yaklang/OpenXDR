package agentchat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"openxdr/server/ent"
	"openxdr/server/ent/finding"
	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/findings"
)

// conflictingRiskTargetFinding 查询同组同主机是否已有另一条未结待办绑定同一 risk_target，返回其 key。
func conflictingRiskTargetFinding(ctx context.Context, db *ent.Client, groupID, assetID, excludeID uuid.UUID, target findings.RiskTarget) (string, error) {
	if db == nil {
		return "", nil
	}
	rows, err := db.Finding.Query().
		Where(finding.GroupIDEQ(groupID), finding.AssetIDEQ(assetID), finding.StatusEQ("open"), finding.WorkNotNil(), finding.IDNEQ(excludeID)).
		Order(ent.Asc(finding.FieldFirstSeen), ent.Asc(finding.FieldID)).
		All(ctx)
	if err != nil {
		return "", err
	}
	for _, row := range rows {
		var w findings.Work
		if json.Unmarshal(row.Work, &w) != nil || w.RiskTarget == nil {
			continue
		}
		if *w.RiskTarget == target {
			return row.Key, nil
		}
	}
	return "", nil
}

// applyFindingRiskTargetWithDB 校验并由平台绑定风险目标到当前资产；目标一经绑定不可变更，
// 且同组同主机同一目标已有未结待办时拒绝重复绑定并给出已有待办的 key。
func applyFindingRiskTargetWithDB(ctx context.Context, db *ent.Client, f *ent.Finding, w *findings.Work, input *findingRiskTargetInput) error {
	if input == nil {
		if f.Status != "open" && w.RiskTarget != nil {
			existingKey, err := conflictingRiskTargetFinding(ctx, db, f.GroupID, f.AssetID, f.ID, *w.RiskTarget)
			if err != nil {
				return err
			}
			if existingKey != "" {
				return fmt.Errorf("该主机同一风险目标已有未结待办（key=%s），请直接更新该待办，不要重复重开", existingKey)
			}
		}
		return nil
	}
	var want findings.RiskTarget
	switch input.Kind {
	case "disk_root":
		if input.Pool != "" {
			return errors.New("disk_root 风险目标不能包含存储池")
		}
		want = findings.RiskTarget{Kind: "disk_root", Mount: "/", AssetID: f.AssetID}
	case "memory":
		if input.Pool != "" {
			return errors.New("memory 风险目标不能包含存储池")
		}
		want = findings.RiskTarget{Kind: "memory", AssetID: f.AssetID}
	case "thin_pool":
		if !commandgate.ValidThinPool(input.Pool) {
			return errors.New("thin_pool 风险目标 pool 必须为合法的 VG/LV")
		}
		want = findings.RiskTarget{Kind: "thin_pool", Pool: input.Pool, AssetID: f.AssetID}
	default:
		return errors.New("不支持的风险目标类型")
	}
	if w.RiskTarget != nil && *w.RiskTarget != want {
		return errors.New("风险目标已绑定，不可变更")
	}
	existingKey, err := conflictingRiskTargetFinding(ctx, db, f.GroupID, f.AssetID, f.ID, want)
	if err != nil {
		return err
	}
	if existingKey != "" {
		return fmt.Errorf("该主机同一风险目标已有未结待办（key=%s），请直接更新该待办，不要重复登记", existingKey)
	}
	w.RiskTarget = &want
	return nil
}

// 风险类别只作探针路由；是否紧急始终由实际回执数值和持续时间决定。
// 同组同主机已有未结待办绑定同一目标时，按标题自动绑定静默跳过，避免重复绑定。
func bindFindingRiskTargetWithDB(ctx context.Context, db *ent.Client, f *ent.Finding, w *findings.Work) error {
	if w.RiskTarget != nil {
		return nil
	}
	original := strings.ToLower(w.OriginalTitle + " " + w.OriginalProblem)
	if original == " " {
		original = strings.ToLower(f.Title + " " + f.Detail)
	}
	var candidate *findings.RiskTarget
	switch {
	case strings.Contains(original, "根分区") || strings.Contains(original, "根盘") || strings.Contains(original, "root filesystem"):
		candidate = &findings.RiskTarget{Kind: "disk_root", Mount: "/", AssetID: f.AssetID}
	case strings.Contains(original, "内存") || strings.Contains(original, "swap") || strings.Contains(original, "memory"):
		candidate = &findings.RiskTarget{Kind: "memory", AssetID: f.AssetID}
	default:
		return nil
	}
	existingKey, err := conflictingRiskTargetFinding(ctx, db, f.GroupID, f.AssetID, f.ID, *candidate)
	if err != nil {
		return err
	}
	if existingKey != "" {
		return nil
	}
	w.RiskTarget = candidate
	return nil
}

func (s *Service) updateFindingRisk(ctx context.Context, session *ent.AgentSession, f *ent.Finding, w *findings.Work, ids []uuid.UUID) (bool, error) {
	return s.updateFindingRiskWithDB(ctx, s.DB, session, f, w, ids)
}

func (s *Service) updateFindingRiskWithDB(ctx context.Context, db *ent.Client, session *ent.AgentSession, f *ent.Finding, w *findings.Work, ids []uuid.UUID) (bool, error) {
	if len(ids) == 0 {
		return false, nil
	}
	if err := bindFindingRiskTargetWithDB(ctx, db, f, w); err != nil {
		return false, err
	}
	snapshot := *f
	snapshot.Work = findings.EncodeWork(*w)
	kind, observed, err := s.findingRiskWithDB(ctx, db, session, &snapshot, ids)
	if err != nil {
		return false, err
	}
	if kind == "" {
		return false, nil
	}
	if w.RiskObservedAt != nil && !observed.After(*w.RiskObservedAt) {
		return false, nil
	}
	if kind == "disk_ok" || kind == "memory_ok" || kind == "thin_pool_ok" {
		w.RiskKind = ""
		w.RiskSince = nil
		w.RiskObservedAt = &observed
		w.EscalatedAt = nil
		w.EscalationNotifiedAt = nil
		w.RiskNotifiedAt = nil
		return false, nil
	}
	if w.RiskSince == nil || w.RiskKind != kind || w.RiskObservedAt == nil || observed.Sub(*w.RiskObservedAt) > 2*time.Hour {
		// 观测断档超 2 小时重起算压力起始时刻时，同步清旧升级标记避免卡死；
		// 若同压力此前已通知且尚未恢复，保留 RiskNotifiedAt 以在 24 小时冷却期内避免复查刷屏。
		if w.RiskKind == kind && w.EscalationNotifiedAt != nil && (w.RiskNotifiedAt == nil || w.EscalationNotifiedAt.After(*w.RiskNotifiedAt)) {
			t := *w.EscalationNotifiedAt
			w.RiskNotifiedAt = &t
		}
		if w.RiskKind != "" && w.RiskKind != kind {
			w.RiskNotifiedAt = nil
		}
		w.RiskSince = &observed
		w.EscalatedAt = nil
		w.EscalationNotifiedAt = nil
	}
	w.RiskKind = kind
	w.RiskObservedAt = &observed
	if w.EscalatedAt == nil && (w.RiskNotifiedAt == nil || observed.Sub(*w.RiskNotifiedAt) >= findings.RiskNotifyCooldown) && observed.Sub(*w.RiskSince) >= 10*time.Minute {
		w.EscalatedAt = &observed
		return true, nil
	}
	return false, nil
}

// verifyFindingRiskResolvedWithDB 结案前核验已绑定风险目标的固定探针读数已恢复，并复用 updateFindingRiskWithDB 清理风险与升级标记。
func (s *Service) verifyFindingRiskResolvedWithDB(ctx context.Context, db *ent.Client, session *ent.AgentSession, f *ent.Finding, w *findings.Work, ids []uuid.UUID) error {
	if w.RiskTarget == nil {
		return nil
	}
	probe, err := findingRiskProbe(w.RiskTarget)
	if err != nil {
		return err
	}
	if probe == "" {
		return nil
	}
	snapshot := *f
	snapshot.Work = findings.EncodeWork(*w)
	kind, _, err := s.findingRiskWithDB(ctx, db, session, &snapshot, ids)
	if err != nil {
		return fmt.Errorf("已绑定风险目标的固定探针复核未通过（请执行 %s）：%w", probe, err)
	}
	if kind == "" {
		return fmt.Errorf("已绑定风险目标，结案须附固定探针的正常回执，请先执行：%s", probe)
	}
	if kind != "disk_ok" && kind != "memory_ok" && kind != "thin_pool_ok" {
		return fmt.Errorf("固定探针（%s）显示风险仍处于压力状态，不能结案；请确认恢复后重新执行 %s 再提交", probe, probe)
	}
	if _, err := s.updateFindingRiskWithDB(ctx, db, session, f, w, ids); err != nil {
		return err
	}
	if w.RiskKind != "" || w.RiskSince != nil || w.EscalatedAt != nil || w.EscalationNotifiedAt != nil || w.RiskNotifiedAt != nil {
		return fmt.Errorf("结案引用的探针不晚于上次风险观测，请重新执行 %s 后再结案", probe)
	}
	return nil
}

func readFindingWork(f *ent.Finding) findings.Work {
	var w findings.Work
	_ = json.Unmarshal(f.Work, &w)
	return w
}
