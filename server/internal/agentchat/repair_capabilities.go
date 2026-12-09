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

type findingPlanOptions struct {
	RepairCommand string       `json:"repair_command"`
	RepairMount   string       `json:"repair_mount"`
	DependsOn     *[]uuid.UUID `json:"depends_on"`
	WakeAt        *time.Time   `json:"wake_at"`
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

func (s *Service) preparePlanConditions(ctx context.Context, session *ent.AgentSession, f *ent.Finding, w *findings.Work, opts findingPlanOptions, target planTarget) (*findings.RepairCapabilities, error) {
	if len(opts.RepairCommand) > 512 {
		return nil, errors.New("精确修复命令最多512字节")
	}
	if opts.RepairMount != "" && !repaircmd.Mount(opts.RepairMount) {
		return nil, errors.New("repair_mount 必须是规范挂载点")
	}
	if opts.RepairCommand != "" {
		w.RepairCommand = opts.RepairCommand
	}
	if opts.RepairMount != "" {
		w.RepairMount = opts.RepairMount
	}
	if opts.WakeAt != nil {
		now := time.Now()
		if opts.WakeAt.Before(now.Add(5*time.Minute)) || opts.WakeAt.After(now.Add(30*24*time.Hour)) {
			return nil, errors.New("wake_at 须在5分钟至30天内，只安排只读重评估，不表示维护授权")
		}
		w.WakeAt = opts.WakeAt
	}
	if opts.DependsOn != nil {
		if err := findings.ValidateDependencies(ctx, s.DB, session.GroupID, f.ID, *opts.DependsOn); err != nil {
			return nil, err
		}
		fp, _, err := findings.DependencyState(ctx, s.DB, session.GroupID, f.ID, *opts.DependsOn)
		if err != nil {
			return nil, err
		}
		w.DependsOn = *opts.DependsOn
		w.DependencyFingerprint = fp
	}
	var state findings.RepairCapabilities
	switch target {
	case planDraft:
		if s.FindingDraftRepairCapabilities == nil {
			// 已落库入口装上了、草稿入口没有：装配不完整。此刻拿不到草稿的前置条件，
			// 就不能假装新待办没有约束，更不能拿别的入口凑。
			if s.FindingRepairCapabilities == nil {
				return nil, nil
			}
			return nil, errors.New("未配置新登记草稿的可信能力查询，拒绝登记")
		}
		got, err := s.FindingDraftRepairCapabilities(ctx, session, draftForCapabilities(f, w), w.RepairCommand, w.RepairMount)
		if err != nil {
			return nil, err
		}
		state = got
	default:
		if s.FindingRepairCapabilities == nil {
			return nil, nil
		}
		got, err := s.FindingRepairCapabilities(ctx, session, f, w.RepairCommand, w.RepairMount)
		if err != nil {
			return nil, err
		}
		state = got
	}
	if opts.DependsOn != nil && w.RepairCommand != "" && len(*opts.DependsOn) > 0 &&
		state.Status != "manual_business_decision" && state.Status != "legacy_decommission_confirm" {
		// 依赖结论必须以本次提交的 depends_on 为准。已落库入口按契约回库重读，读到的是本事务
		// 写入之前的旧 Work：本次新提交的依赖还没进库，依赖核对被整段跳过，结论会落到
		// policy_required，与落库后该行真实的依赖状态自相矛盾（草稿入口同理，多一道冗余核对）。
		// 这里用刚校验过的依赖状态收紧结论。依赖未全部恢复时 repairpolicy 的既有判定先于授权、
		// 维护窗口与动作分类，所以覆盖成 external_dependency 只会收敛、不会放宽任何放行条件。
		//
		// 人工业务决定与退役确认一律不覆盖：repairpolicy 把这两类判定排在依赖判定之前，
		// 它们比依赖更根本。覆盖会把 BlockerDetail（人工阻塞的解释文字）清掉，等于放宽。
		_, all, err := findings.DependencyState(ctx, s.DB, session.GroupID, f.ID, *opts.DependsOn)
		if err != nil {
			return nil, err
		}
		if !all {
			state.Status, state.Reason = "external_dependency", "登记的上游依赖尚未确认恢复或已重新打开"
			state.Probe, state.ProbeID = "", nil
			// 新分类不来自原来那个维护窗口：留着旧 RetryAt 会把 WorkNextCheckAt 提前到窗口开始时刻，
			// 让依赖阻塞按错误的节奏重查。清空后按 external_dependency 的正常退避计算。
			state.RetryAt = nil
		}
	}
	w.PolicyFingerprint = state.PolicyFingerprint
	if state.RetryAt != nil {
		w.RetryAt = state.RetryAt
	} else if state.Status != "action_required" {
		w.RetryAt = nil
	}
	return &state, nil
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
