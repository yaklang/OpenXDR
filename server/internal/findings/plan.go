package findings

import (
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// BlockerIntent 显式区分调用方对 blocker 字段的三种意图，避免用空串把「省略」和「解除」混在一起。
type BlockerIntent int

const (
	// BlockerOmitted 调用方未提交 blocker（沿用或复核既有状态）。
	BlockerOmitted BlockerIntent = iota
	// BlockerClear 调用方显式提交 blocker="none"（请求解除阻塞）。
	BlockerClear
	// BlockerExplicit 调用方显式提交具体结构化阻塞分类。
	BlockerExplicit
)

// ParseBlockerIntent 把工具参数里的 blocker 字符串解析为三态意图。
func ParseBlockerIntent(raw string) (BlockerIntent, string) {
	switch raw {
	case "":
		return BlockerOmitted, ""
	case "none":
		return BlockerClear, ""
	default:
		return BlockerExplicit, raw
	}
}

// ValidBlocker 判断是否为受支持的结构化阻塞分类（不含 none / 空串）。
func ValidBlocker(code string) bool {
	switch code {
	case "policy_required", "maintenance_window_required", "manual_business_decision",
		"legacy_decommission_confirm", "external_dependency", "permission", "unsupported",
		"cooldown", "probe_invalid", "action_unsupported", "budget_exhausted":
		return true
	}
	return false
}

// PlanBlockerInput 是 ResolvePlanBlocker 的唯一权威输入快照（全部事实均来自同一事务内锁定行）。
type PlanBlockerInput struct {
	OldWork   Work
	WorkOwner string

	Intent          BlockerIntent
	Requested       string
	DependsOnPassed bool
	EffectiveDeps   []uuid.UUID
	RepairCommand   string

	OldDep               DependencyEval
	Dep                  DependencyEval
	Capabilities         *RepairCapabilities
	DecisionAcknowledged bool
	HasQuestion          bool
	QuestionRef          string
	RepairAvailable      *bool

	// CheckEvidence 仅在当前分支确实需要本轮只读证据时调用。
	CheckEvidence func(blocker string) error
}

// PlanBlockerOutcome 是本次计划写入的权威阻塞裁决结果。
type PlanBlockerOutcome struct {
	Blocker       string
	BlockerDetail string
	Owner         string
	RetryAt       *time.Time
	Question      string
}

// ResolvePlanBlocker 是待办阻塞分类的单一裁决入口：
// 综合可信旧 Work、本轮意图、已核实依赖三态与服务端能力观察，返回一致的最终阻塞结论或可执行的拒绝原因。
func ResolvePlanBlocker(in PlanBlockerInput) (PlanBlockerOutcome, error) {
	oldBlocker := in.OldWork.Blocker
	intent := in.Intent

	if intent == BlockerExplicit && !ValidBlocker(in.Requested) {
		return PlanBlockerOutcome{}, errors.New("不支持的结构化阻塞原因")
	}
	// 对无旧阻塞的待办提交 blocker=none 保持幂等。
	if intent == BlockerClear && oldBlocker == "" {
		intent = BlockerOmitted
	}

	checkEvidence := func(code string) error {
		if in.CheckEvidence == nil {
			return nil
		}
		return in.CheckEvidence(code)
	}
	ownerFor := func(blocker string) string {
		if in.WorkOwner == "human" {
			return "human"
		}
		if blocker == "permission" || blocker == "unsupported" {
			return "human"
		}
		if blocker == "" {
			if in.WorkOwner == "" {
				return "ai"
			}
			return in.WorkOwner
		}
		return "ai"
	}
	detailFor := func(blocker string, preserveOld bool) string {
		if blocker == "" {
			return ""
		}
		if in.Capabilities != nil && in.Capabilities.Status == blocker && in.Capabilities.Reason != "" {
			return in.Capabilities.Reason
		}
		if preserveOld && oldBlocker == blocker {
			return in.OldWork.BlockerDetail
		}
		return ""
	}

	// 1. 禁止通过清空或替换 depends_on 绕过仍处于未恢复状态的既有上游依赖阻塞。
	//    已失效（上游删除或转组）的边可以去掉：去掉后依赖仍按无法核实处理，external_dependency 转为非结构化保留。
	if len(in.OldWork.DependsOn) > 0 && in.DependsOnPassed {
		if in.OldDep.Status == DepPending && oldBlocker != "" && !in.Dep.Unrecovered() {
			return PlanBlockerOutcome{}, errors.New("既有上游依赖尚未确认恢复，不能通过清空或替换 depends_on 解除阻塞")
		}
		if oldBlocker == "external_dependency" && len(in.EffectiveDeps) == 0 && in.OldDep.Status != DepMissing &&
			(intent == BlockerOmitted || (intent == BlockerExplicit && in.Requested == "external_dependency")) {
			return PlanBlockerOutcome{}, errors.New("不能在清空 depends_on 后保留或声明 external_dependency；若上游依赖已恢复，请按当前服务端核对结果显式更新 blocker 或提交 blocker=none")
		}
	}

	// 2. 保护人工业务决策、退役确认及人工权限/不支持阻塞（优先级高于依赖与机器前置条件）。
	humanLocked := oldBlocker == "permission" || oldBlocker == "unsupported" ||
		(!in.DecisionAcknowledged && (oldBlocker == "manual_business_decision" || oldBlocker == "legacy_decommission_confirm"))
	if humanLocked {
		if intent == BlockerClear {
			return PlanBlockerOutcome{}, errors.New("不能由模型解除业务决策、退役、人工或上游依赖阻塞")
		}
		if intent == BlockerExplicit && in.Requested != oldBlocker {
			return PlanBlockerOutcome{}, errors.New("业务决策、退役或人工阻塞不能由模型改写为其他分类")
		}
	}

	// 3. 保护仍未确认恢复的旧上游依赖阻塞（含无结构化 depends_on 的手工外部依赖）；
	//    一旦结构化 depends_on 全部确认 resolved，允许转为当前真实阻塞或 none，避免卡死。
	oldDepStillBlocked := oldBlocker == "external_dependency" && in.OldDep.Status != DepResolved
	if oldDepStillBlocked {
		if intent == BlockerClear {
			return PlanBlockerOutcome{}, errors.New("不能由模型解除业务决策、退役、人工或上游依赖阻塞")
		}
		if intent == BlockerExplicit && in.Requested != "external_dependency" {
			return PlanBlockerOutcome{}, errors.New("上游依赖阻塞不能通过换分类解除")
		}
	}

	// 4. 显式解除阻塞（blocker="none"）。
	if intent == BlockerClear {
		if in.Dep.Unrecovered() {
			return PlanBlockerOutcome{}, errors.New("登记的上游依赖尚未确认恢复，不能解除阻塞")
		}
		if in.WorkOwner == "human" {
			return PlanBlockerOutcome{}, errors.New("当前待办由人工持有，不能由模型直接解除阻塞，请待人工处理或交回 AI 跟进")
		}
		if in.DecisionAcknowledged {
			if err := checkEvidence("none"); err != nil {
				return PlanBlockerOutcome{}, err
			}
			return PlanBlockerOutcome{
				Blocker:  "",
				Owner:    ownerFor(""),
				Question: in.OldWork.Question,
			}, nil
		}
		dependencyRecovered := oldBlocker == "external_dependency" && in.OldDep.Status == DepResolved && !in.Dep.Unrecovered()
		if !MachineBlocker(oldBlocker) && oldBlocker != "maintenance_window_required" && !dependencyRecovered {
			return PlanBlockerOutcome{}, errors.New("不能由模型解除业务决策、退役、人工或上游依赖阻塞")
		}
		if dependencyRecovered && in.RepairCommand == "" {
			return PlanBlockerOutcome{
				Blocker:  "",
				Owner:    ownerFor(""),
				Question: in.OldWork.Question,
			}, nil
		}
		if in.Capabilities == nil || in.Capabilities.Status != "ready" {
			if dependencyRecovered && in.Capabilities != nil && in.RepairCommand != "" && ValidBlocker(in.Capabilities.Status) {
				return PlanBlockerOutcome{}, fmt.Errorf("上游依赖已恢复，但服务端核对当前动作状态为 %s（%s），不能标为 none；请按当前结论提交 blocker=%s 或先补齐前置条件", in.Capabilities.Status, in.Capabilities.Reason, in.Capabilities.Status)
			}
			return PlanBlockerOutcome{}, errors.New("服务端尚未确认精确动作前置条件可用")
		}
		return PlanBlockerOutcome{
			Blocker:  "",
			Owner:    ownerFor(""),
			Question: in.OldWork.Question,
		}, nil
	}

	// 5. 省略 blocker：无旧阻塞保持未阻塞；有旧阻塞时必须验证继承值与当前事实一致。
	if intent == BlockerOmitted {
		switch oldBlocker {
		case "":
			return PlanBlockerOutcome{
				Blocker:  "",
				Owner:    ownerFor(""),
				RetryAt:  nil,
				Question: in.OldWork.Question,
			}, nil
		case "manual_business_decision", "legacy_decommission_confirm":
			return PlanBlockerOutcome{
				Blocker:       oldBlocker,
				BlockerDetail: detailFor(oldBlocker, true),
				Owner:         ownerFor(oldBlocker),
				Question:      in.OldWork.Question,
			}, nil
		case "permission", "unsupported":
			return PlanBlockerOutcome{
				Blocker:       oldBlocker,
				BlockerDetail: detailFor(oldBlocker, true),
				Owner:         "human",
				Question:      in.OldWork.Question,
			}, nil
		case "external_dependency":
			if in.Dep.Status == DepResolved {
				if in.Capabilities != nil && in.RepairCommand != "" {
					if in.Capabilities.Status == "ready" {
						return PlanBlockerOutcome{}, errors.New("登记的上游依赖均已恢复，不能省略 blocker 沿用旧的 external_dependency；服务端核对当前动作已就绪，请提交 blocker=none 解除阻塞")
					}
					if ValidBlocker(in.Capabilities.Status) {
						return PlanBlockerOutcome{}, fmt.Errorf("登记的上游依赖均已恢复，不能省略 blocker 沿用旧的 external_dependency；服务端当前核对结论为 %s（%s），请显式提交 blocker=%s 更新计划", in.Capabilities.Status, in.Capabilities.Reason, in.Capabilities.Status)
					}
				}
				return PlanBlockerOutcome{}, errors.New("登记的上游依赖均已恢复，不能省略 blocker 沿用旧的 external_dependency；请提交 blocker=none 解除阻塞或按最新核对结果显式更新 blocker")
			}
			return PlanBlockerOutcome{
				Blocker:       "external_dependency",
				BlockerDetail: detailFor("external_dependency", true),
				Owner:         ownerFor("external_dependency"),
				Question:      in.OldWork.Question,
			}, nil
		default:
			// 旧阻塞为机器分类或维护窗口：必须与当前服务端结论及依赖状态一致。
			if in.Capabilities != nil && in.RepairCommand != "" {
				if in.Capabilities.Status != oldBlocker {
					return PlanBlockerOutcome{}, formatCapabilityMismatch(in.Capabilities)
				}
			} else if in.Dep.Unrecovered() {
				return PlanBlockerOutcome{}, fmt.Errorf("存在未恢复的上游依赖，不能沿用 %s；请附本轮只读证据提交 blocker=external_dependency", oldBlocker)
			}
			var retryAt *time.Time
			if oldBlocker == "maintenance_window_required" || oldBlocker == "cooldown" {
				// 没有精确命令时能力查询不针对具体动作，其 RetryAt 不能代表本待办的窗口，沿用旧值。
				if in.Capabilities != nil && in.RepairCommand != "" {
					retryAt = in.Capabilities.RetryAt
				} else {
					retryAt = in.OldWork.RetryAt
				}
			}
			return PlanBlockerOutcome{
				Blocker:       oldBlocker,
				BlockerDetail: detailFor(oldBlocker, true),
				Owner:         ownerFor(oldBlocker),
				RetryAt:       retryAt,
				Question:      in.OldWork.Question,
			}, nil
		}
	}

	// 6. 显式指定 blocker。
	req := in.Requested
	switch req {
	case "manual_business_decision":
		question := in.OldWork.Question
		if oldBlocker != req || question == "" {
			if !in.HasQuestion || in.QuestionRef == "" {
				return PlanBlockerOutcome{}, errors.New("需要业务决定前先用 ask_controller 带 finding_id 提问总控：总控答得出就按依据继续，答不了进入待答问题后再标 manual_business_decision")
			}
			question = in.QuestionRef
		}
		if err := checkEvidence(req); err != nil {
			return PlanBlockerOutcome{}, err
		}
		return PlanBlockerOutcome{
			Blocker:       req,
			BlockerDetail: detailFor(req, true),
			Owner:         ownerFor(req),
			Question:      question,
		}, nil

	case "legacy_decommission_confirm":
		if err := checkEvidence(req); err != nil {
			return PlanBlockerOutcome{}, err
		}
		return PlanBlockerOutcome{
			Blocker:       req,
			BlockerDetail: detailFor(req, true),
			Owner:         ownerFor(req),
			Question:      in.OldWork.Question,
		}, nil

	case "permission", "unsupported":
		if err := checkEvidence(req); err != nil {
			return PlanBlockerOutcome{}, err
		}
		return PlanBlockerOutcome{
			Blocker:       req,
			BlockerDetail: detailFor(req, true),
			Owner:         "human",
			Question:      in.OldWork.Question,
		}, nil

	case "external_dependency":
		if err := checkEvidence(req); err != nil {
			return PlanBlockerOutcome{}, err
		}
		if len(in.EffectiveDeps) == 0 {
			if in.RepairCommand != "" {
				return PlanBlockerOutcome{}, errors.New("声明上游依赖阻塞须用 depends_on 指明哪些待办尚未恢复")
			}
			// 无精确修复命令且无结构化 depends_on：允许凭有效只读证据记录非结构化外部依赖。
			return PlanBlockerOutcome{
				Blocker:       req,
				BlockerDetail: detailFor(req, true),
				Owner:         ownerFor(req),
				Question:      in.OldWork.Question,
			}, nil
		}
		if in.Dep.Status == DepResolved {
			if in.Capabilities != nil && in.RepairCommand != "" {
				if in.Capabilities.Status == "ready" {
					if oldBlocker == "external_dependency" {
						return PlanBlockerOutcome{}, errors.New("登记的上游依赖均已恢复，不能继续记为依赖阻塞；服务端核对当前动作已就绪，请显式提交 blocker=none 解除阻塞")
					}
					return PlanBlockerOutcome{}, errors.New("登记的上游依赖均已恢复，不能记为依赖阻塞；服务端核对当前动作已就绪，请去掉 external_dependency 或提交 blocker=none")
				}
				if ValidBlocker(in.Capabilities.Status) {
					if oldBlocker == "external_dependency" {
						return PlanBlockerOutcome{}, fmt.Errorf("登记的上游依赖均已恢复，不能继续记为依赖阻塞；服务端当前核对结论为 %s（%s），请显式提交 blocker=%s 更新计划", in.Capabilities.Status, in.Capabilities.Reason, in.Capabilities.Status)
					}
					return PlanBlockerOutcome{}, fmt.Errorf("登记的上游依赖均已恢复，不能记为依赖阻塞；服务端当前核对结论为 %s（%s），请按当前结论提交 blocker=%s 或去掉无效声明后重试", in.Capabilities.Status, in.Capabilities.Reason, in.Capabilities.Status)
				}
			}
			if oldBlocker == "external_dependency" {
				return PlanBlockerOutcome{}, errors.New("登记的上游依赖均已恢复，不能继续记为依赖阻塞；请提交 blocker=none 解除阻塞或按最新核对结果更新计划")
			}
			return PlanBlockerOutcome{}, errors.New("登记的上游依赖均已恢复，不能记为依赖阻塞；请去掉无效的 external_dependency 声明后当轮重试")
		}
		return PlanBlockerOutcome{
			Blocker:       req,
			BlockerDetail: detailFor(req, false),
			Owner:         ownerFor(req),
			Question:      in.OldWork.Question,
		}, nil

	case "maintenance_window_required":
		if in.Capabilities != nil {
			if in.RepairCommand == "" {
				return PlanBlockerOutcome{}, errors.New("请先指定精确修复命令再记录维护窗口，不能用窗口掩盖不支持的动作")
			}
			if in.Capabilities.Status != req {
				return PlanBlockerOutcome{}, formatCapabilityMismatch(in.Capabilities)
			}
			if in.Capabilities.RetryAt == nil {
				if err := checkEvidence(req); err != nil {
					return PlanBlockerOutcome{}, err
				}
			}
			return PlanBlockerOutcome{
				Blocker:       req,
				BlockerDetail: in.Capabilities.Reason,
				Owner:         ownerFor(req),
				RetryAt:       in.Capabilities.RetryAt,
				Question:      in.OldWork.Question,
			}, nil
		}
		if in.Dep.Unrecovered() {
			return PlanBlockerOutcome{}, errors.New("存在未恢复的上游依赖，阻塞原因应为 external_dependency")
		}
		if err := checkEvidence(req); err != nil {
			return PlanBlockerOutcome{}, err
		}
		return PlanBlockerOutcome{
			Blocker:  req,
			Owner:    ownerFor(req),
			Question: in.OldWork.Question,
		}, nil

	case "policy_required":
		if in.Capabilities != nil {
			if in.RepairCommand == "" {
				return PlanBlockerOutcome{}, errors.New("请先查询精确修复动作能力，不能笼统宣称缺授权")
			}
			if in.Capabilities.Status != req {
				return PlanBlockerOutcome{}, formatCapabilityMismatch(in.Capabilities)
			}
			return PlanBlockerOutcome{
				Blocker:       req,
				BlockerDetail: in.Capabilities.Reason,
				Owner:         ownerFor(req),
				Question:      in.OldWork.Question,
			}, nil
		}
		if in.Dep.Unrecovered() {
			return PlanBlockerOutcome{}, errors.New("存在未恢复的上游依赖，阻塞原因应为 external_dependency")
		}
		if in.RepairAvailable == nil {
			return PlanBlockerOutcome{}, errors.New("未配置可信维护范围查询，不能宣称缺授权")
		}
		if *in.RepairAvailable {
			return PlanBlockerOutcome{}, errors.New("资产已有维护范围，须核对具体动作，不能笼统记为缺授权")
		}
		return PlanBlockerOutcome{
			Blocker:  req,
			Owner:    ownerFor(req),
			Question: in.OldWork.Question,
		}, nil

	case "cooldown", "probe_invalid", "action_unsupported", "budget_exhausted":
		if in.Capabilities == nil || in.RepairCommand == "" {
			return PlanBlockerOutcome{}, errors.New("此阻塞必须由服务端核对精确动作，不能由模型猜测")
		}
		if in.Capabilities.Status != req {
			return PlanBlockerOutcome{}, formatCapabilityMismatch(in.Capabilities)
		}
		var retryAt *time.Time
		if req == "cooldown" {
			retryAt = in.Capabilities.RetryAt
		}
		return PlanBlockerOutcome{
			Blocker:       req,
			BlockerDetail: in.Capabilities.Reason,
			Owner:         ownerFor(req),
			RetryAt:       retryAt,
			Question:      in.OldWork.Question,
		}, nil

	default:
		return PlanBlockerOutcome{}, errors.New("不支持的结构化阻塞原因")
	}
}

// formatCapabilityMismatch 把服务端能力核对结论转成可执行提示，绝不引导模型填写非枚举值（如 ready / action_required）。
func formatCapabilityMismatch(cap *RepairCapabilities) error {
	switch {
	case cap == nil:
		return errors.New("服务端尚未确认精确动作前置条件可用")
	case cap.Status == "ready":
		if cap.Reason != "" {
			return fmt.Errorf("服务端核对当前动作已就绪（%s），请显式提交 blocker=none 解除阻塞", cap.Reason)
		}
		return errors.New("服务端核对当前动作已就绪，请显式提交 blocker=none 解除阻塞")
	case cap.Status == "action_required":
		if cap.Reason != "" {
			return fmt.Errorf("请先提供精确的 repair_command 再核对前置条件：%s", cap.Reason)
		}
		return errors.New("请先提供精确的 repair_command 再核对前置条件")
	case ValidBlocker(cap.Status):
		return fmt.Errorf("阻塞原因应为 %s：%s", cap.Status, cap.Reason)
	default:
		return fmt.Errorf("服务端核对当前动作状态为 %s（%s），请核对前置条件后重新提交计划", cap.Status, cap.Reason)
	}
}
