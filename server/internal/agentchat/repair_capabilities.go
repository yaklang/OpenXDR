package agentchat

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/google/uuid"
	"openxdr/server/ent"
	"openxdr/server/ent/finding"
	"openxdr/server/internal/findings"
	"openxdr/server/internal/piruntime"
	"openxdr/server/internal/repaircmd"
	"time"
)

var repairCapabilitiesTool = piruntime.Tool{Name: "repair_capabilities", Description: "只读查询ops-followup封闭自动维修模板、维护范围、冷却/窗口和固定探针。它不代表管理员委托对话的全部能力；对话按operator_decision和commandgate/AI审计执行。此查询不授予权限，不消耗预算。command为完整精确命令。", Parameters: json.RawMessage(`{"type":"object","properties":{"finding_id":{"type":"string","format":"uuid"},"command":{"type":"string","maxLength":512},"mount":{"type":"string","maxLength":256}},"required":["finding_id"],"additionalProperties":false}`)}

func (s *Service) repairCapabilities(ctx context.Context, session *ent.AgentSession, args json.RawMessage) (string, error) {
	var body struct {
		FindingID uuid.UUID `json:"finding_id"`
		Command   string    `json:"command"`
		Mount     string    `json:"mount"`
	}
	decoder := json.NewDecoder(bytes.NewReader(args))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		return "", err
	}
	if len(body.Command) > 512 || len(body.Mount) > 256 || body.Mount != "" && !repaircmd.Mount(body.Mount) {
		return "", errors.New("修复命令或挂载点无效")
	}
	f, err := s.DB.Finding.Query().Where(finding.IDEQ(body.FindingID), finding.GroupIDEQ(session.GroupID)).Only(ctx)
	if err != nil {
		return "", err
	}
	if s.FindingRepairCapabilities == nil {
		return "", errors.New("未配置可信能力查询")
	}
	state, err := s.FindingRepairCapabilities(ctx, session, f, body.Command, body.Mount)
	if err != nil {
		return "", err
	}
	return marshal(state)
}

type findingRiskTargetInput struct {
	Kind string `json:"kind"`
	Pool string `json:"pool,omitempty"`
}

type findingPlanOptions struct {
	RepairCommand string                  `json:"repair_command"`
	RepairMount   string                  `json:"repair_mount"`
	DependsOn     *[]uuid.UUID            `json:"depends_on"`
	WakeAt        *time.Time              `json:"wake_at"`
	RiskTarget    *findingRiskTargetInput `json:"risk_target"`
}

// planTarget 说明这份待办在保存计划时是否已经落库：两种语义走不同的能力查询入口，
// 不靠 f.ID 是否为空之类隐式特征推断。调用点直接写出 planDraft / planPersisted。
type planTarget bool

const (
	// planPersisted 已落库的待办：能力查询按 ID 回库重读真实行，模型给的字段改变不了结论。
	planPersisted planTarget = false
	// planDraft 本次校验通过后才插入的新登记草稿：能力查询核对组与资产归属后以草稿为准。
	planDraft planTarget = true
)

// draftForCapabilities 供草稿能力查询使用的一份副本：字段与草稿相同，只把 Work 换成
// 「本次已校验的计划」（含刚写入的 DependsOn / DependencyFingerprint / RepairMount 等）。
//
// 新登记时草稿自带的 Work 只有 initWork，不含本次提交的 depends_on；若直接把它交给能力查询，
// 依赖核对整段会被跳过，结论落到 policy_required，与随后落库的真实依赖状态自相矛盾。
//
// 只动副本、不动 f：saveFindingPlanWith 在插入后用 findings.Snapshot(f) 做 CAS 更新，
// 就地改写 f.Work 会让快照与库内行不符，并发预留检测与人工备注保护都挂在这条 CAS 上。
func draftForCapabilities(f *ent.Finding, w *findings.Work) *ent.Finding {
	copied := *f
	copied.Work = findings.EncodeWork(*w)
	return &copied
}

type evaluatedPlanConditions struct {
	OldDep findings.DependencyEval
	Dep    findings.DependencyEval
	State  *findings.RepairCapabilities
}

// evaluatePlanConditionsInTx 在计划写事务内（已持有组锁与目标/直接上游行锁）统一求值依赖与能力快照。
// prior 按本次提交的命令/挂载/唤醒/依赖就地更新，f 本身保持原状以保护后续 Snapshot CAS。
func (s *Service) evaluatePlanConditionsInTx(
	ctx context.Context,
	txDB *ent.Client,
	session *ent.AgentSession,
	f *ent.Finding,
	prior *findings.Work,
	opts findingPlanOptions,
	target planTarget,
	now time.Time,
) (evaluatedPlanConditions, error) {
	if len(opts.RepairCommand) > 512 {
		return evaluatedPlanConditions{}, errors.New("精确修复命令最多512字节")
	}
	if opts.RepairMount != "" && !repaircmd.Mount(opts.RepairMount) {
		return evaluatedPlanConditions{}, errors.New("repair_mount 必须是规范挂载点")
	}
	if opts.WakeAt != nil {
		if opts.WakeAt.Before(now.Add(5*time.Minute)) || opts.WakeAt.After(now.Add(30*24*time.Hour)) {
			return evaluatedPlanConditions{}, errors.New("wake_at 须在5分钟至30天内，只安排只读重评估，不表示维护授权")
		}
		prior.WakeAt = opts.WakeAt
	}
	if opts.RepairCommand != "" {
		prior.RepairCommand = opts.RepairCommand
	}
	if opts.RepairMount != "" {
		prior.RepairMount = opts.RepairMount
	}

	// 先对旧依赖求值：上游已删除或转组的记为 DepMissing（按未恢复处理，不报错，续标与补证据照常写入；
	// 显式提交 depends_on 可去掉失效的边）。旧依赖本身损坏时保守视作 DepPending（绝不把失证当恢复）。
	oldDep, oldDepErr := findings.EvaluateDependencies(ctx, txDB, session.GroupID, f.ID, prior.DependsOn)
	if oldDepErr != nil {
		oldDep = findings.DependencyEval{Status: findings.DepPending}
	}

	dep := oldDep
	if opts.DependsOn != nil {
		if err := findings.ValidateDependencies(ctx, txDB, session.GroupID, f.ID, *opts.DependsOn); err != nil {
			return evaluatedPlanConditions{}, err
		}
		gotDep, err := findings.EvaluateDependencies(ctx, txDB, session.GroupID, f.ID, *opts.DependsOn)
		if err != nil {
			return evaluatedPlanConditions{}, err
		}
		dep = gotDep
		prior.DependsOn = *opts.DependsOn
		prior.DependencyFingerprint = dep.Fingerprint
	} else if len(prior.DependsOn) > 0 {
		if oldDepErr != nil {
			return evaluatedPlanConditions{}, oldDepErr
		}
		prior.DependencyFingerprint = dep.Fingerprint
	}

	// 构造供能力查询使用的候选副本：
	// 若旧阻塞是结构化 external_dependency 且旧依赖已全部恢复，清空候选副本上的旧 Blocker，
	// 使能力查询按本轮新 DependsOn 与精确命令给出真实结论（避免清空 depends_on 后误判成非结构化依赖）。
	candidateWork := *prior
	if candidateWork.Blocker == "external_dependency" && oldDep.Status == findings.DepResolved {
		candidateWork.Blocker = ""
	}
	candidate := draftForCapabilities(f, &candidateWork)

	var state *findings.RepairCapabilities
	switch {
	case s.FindingPlanCapabilitiesTx != nil:
		if target == planDraft && s.FindingRepairCapabilities != nil && s.FindingDraftRepairCapabilities == nil {
			return evaluatedPlanConditions{}, errors.New("未配置新登记草稿的可信能力查询，拒绝登记")
		}
		got, err := s.FindingPlanCapabilitiesTx(ctx, txDB, session, candidate, prior.RepairCommand, prior.RepairMount, target == planDraft)
		if err != nil {
			return evaluatedPlanConditions{}, err
		}
		state = &got
	case target == planDraft:
		if s.FindingDraftRepairCapabilities == nil {
			if s.FindingRepairCapabilities == nil {
				break
			}
			return evaluatedPlanConditions{}, errors.New("未配置新登记草稿的可信能力查询，拒绝登记")
		}
		got, err := s.FindingDraftRepairCapabilities(ctx, session, candidate, prior.RepairCommand, prior.RepairMount)
		if err != nil {
			return evaluatedPlanConditions{}, err
		}
		state = &got
	default:
		if s.FindingRepairCapabilities == nil {
			break
		}
		got, err := s.FindingRepairCapabilities(ctx, session, f, prior.RepairCommand, prior.RepairMount)
		if err != nil {
			return evaluatedPlanConditions{}, err
		}
		// 仅兼容未注入 FindingPlanCapabilitiesTx 的测试桩：外部桩按旧行读取看不到本次新提交的 depends_on。
		if opts.DependsOn != nil && prior.RepairCommand != "" && dep.Status == findings.DepPending &&
			got.Status != "manual_business_decision" && got.Status != "legacy_decommission_confirm" {
			got.Status, got.Reason = "external_dependency", "登记的上游依赖尚未确认恢复或已重新打开"
			got.Probe, got.ProbeID, got.RetryAt = "", nil, nil
		}
		state = &got
	}

	if state != nil {
		prior.PolicyFingerprint = state.PolicyFingerprint
	}
	return evaluatedPlanConditions{
		OldDep: oldDep,
		Dep:    dep,
		State:  state,
	}, nil
}
func (s *Service) recordRepairBlocker(ctx context.Context, session *ent.AgentSession, f *ent.Finding, cmd string, cause error) error {
	var denied *findings.RepairError
	if !errors.As(cause, &denied) || !findings.MachineBlocker(denied.State.Status) && denied.State.Status != "maintenance_window_required" {
		return nil
	}
	var w findings.Work
	if len(f.Work) > 0 {
		if err := json.Unmarshal(f.Work, &w); err != nil {
			return err
		}
	}
	if f.WorkOwner == "human" || w.Blocker == "manual_business_decision" || w.Blocker == "legacy_decommission_confirm" || w.Blocker == "external_dependency" {
		return nil
	}
	return s.saveFindingPlan(ctx, session, f, "", denied.State.Status, nil, findingPlanOptions{RepairCommand: cmd})
}
