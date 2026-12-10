package findings

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestResolvePlanBlocker(t *testing.T) {
	depID := uuid.New()
	win := time.Now().Add(30 * time.Minute)
	noErrEvidence := func(string) error { return nil }
	failEvidence := func(string) error { return errors.New("缺少复查证据") }

	t.Run("Bug1_省略blocker且上游已恢复时拒绝沿用旧external_dependency并指明可达路线", func(t *testing.T) {
		in := PlanBlockerInput{
			OldWork: Work{
				Blocker:       "external_dependency",
				BlockerDetail: "已登记的上游依赖尚未确认恢复",
				DependsOn:     []uuid.UUID{depID},
				RepairCommand: "apt-get clean",
			},
			WorkOwner:     "ai",
			Intent:        BlockerOmitted,
			EffectiveDeps: []uuid.UUID{depID},
			RepairCommand: "apt-get clean",
			OldDep:        DependencyEval{Status: DepResolved, Fingerprint: "fp"},
			Dep:           DependencyEval{Status: DepResolved, Fingerprint: "fp"},
			Capabilities:  &RepairCapabilities{Status: "policy_required", Reason: "当前没有有效维护授权"},
		}
		_, err := ResolvePlanBlocker(in)
		if err == nil || !strings.Contains(err.Error(), "policy_required") {
			t.Fatalf("期望拒绝并指向 policy_required，实际: %v", err)
		}

		// 按指引显式提交 policy_required 必须可达并成功
		in.Intent = BlockerExplicit
		in.Requested = "policy_required"
		out, err := ResolvePlanBlocker(in)
		if err != nil {
			t.Fatalf("上游已恢复后转为 policy_required 应当成功: %v", err)
		}
		if out.Blocker != "policy_required" || out.BlockerDetail != "当前没有有效维护授权" || out.RetryAt != nil {
			t.Fatalf("意外结果: %+v", out)
		}
	})

	t.Run("Bug2_清空最后一个depends_on时禁止保留external_dependency", func(t *testing.T) {
		for _, status := range []DependencyStatus{DepPending, DepResolved} {
			for _, intent := range []BlockerIntent{BlockerOmitted, BlockerExplicit} {
				in := PlanBlockerInput{
					OldWork: Work{
						Blocker:   "external_dependency",
						DependsOn: []uuid.UUID{depID},
					},
					WorkOwner:       "ai",
					Intent:          intent,
					Requested:       "external_dependency",
					DependsOnPassed: true,
					EffectiveDeps:   []uuid.UUID{},
					OldDep:          DependencyEval{Status: status, Fingerprint: "fp"},
					Dep:             DependencyEval{Status: DepUnstructured},
					CheckEvidence:   noErrEvidence,
				}
				if _, err := ResolvePlanBlocker(in); err == nil {
					t.Fatalf("status=%v intent=%v 清空 depends_on 却保留了 external_dependency", status, intent)
				}
			}
		}
	})

	t.Run("禁止通过清空depends_on解除仍未恢复的上游阻塞", func(t *testing.T) {
		in := PlanBlockerInput{
			OldWork: Work{
				Blocker:       "external_dependency",
				DependsOn:     []uuid.UUID{depID},
				RepairCommand: "apt-get clean",
			},
			WorkOwner:       "ai",
			Intent:          BlockerExplicit,
			Requested:       "policy_required",
			DependsOnPassed: true,
			EffectiveDeps:   []uuid.UUID{},
			RepairCommand:   "apt-get clean",
			OldDep:          DependencyEval{Status: DepPending, Fingerprint: "fp"},
			Dep:             DependencyEval{Status: DepUnstructured},
			Capabilities:    &RepairCapabilities{Status: "policy_required", Reason: "无授权"},
		}
		if _, err := ResolvePlanBlocker(in); err == nil {
			t.Fatal("上游未恢复时清空 depends_on 换分类应当被拒")
		}
	})

	t.Run("Bug3_无repair_command但有已恢复结构化depends_on时拒绝external_dependency", func(t *testing.T) {
		in := PlanBlockerInput{
			OldWork:       Work{},
			WorkOwner:     "ai",
			Intent:        BlockerExplicit,
			Requested:     "external_dependency",
			EffectiveDeps: []uuid.UUID{depID},
			OldDep:        DependencyEval{Status: DepUnstructured},
			Dep:           DependencyEval{Status: DepResolved, Fingerprint: "fp"},
			CheckEvidence: noErrEvidence,
		}
		_, err := ResolvePlanBlocker(in)
		if err == nil || strings.Contains(err.Error(), "后续跟进") {
			t.Fatalf("草稿无 repair_command 且上游已恢复应拒绝且不能误导等后续跟进: %v", err)
		}
	})

	t.Run("非结构化external_dependency无repair_command有证据仍允许并受保护", func(t *testing.T) {
		in := PlanBlockerInput{
			OldWork:       Work{},
			WorkOwner:     "ai",
			Intent:        BlockerExplicit,
			Requested:     "external_dependency",
			OldDep:        DependencyEval{Status: DepUnstructured},
			Dep:           DependencyEval{Status: DepUnstructured},
			CheckEvidence: noErrEvidence,
		}
		out, err := ResolvePlanBlocker(in)
		if err != nil || out.Blocker != "external_dependency" || out.RetryAt != nil {
			t.Fatalf("非结构化 external_dependency 应允许: %+v %v", out, err)
		}

		// 非结构化 external_dependency 不能由模型直接改为 policy_required 或 none
		in.OldWork.Blocker = "external_dependency"
		in.Intent = BlockerClear
		in.Requested = ""
		in.Capabilities = &RepairCapabilities{Status: "ready"}
		if _, err := ResolvePlanBlocker(in); err == nil {
			t.Fatal("模型解除了非结构化 external_dependency")
		}
	})

	t.Run("Bug6_external_dependency绝不继承或携带维护窗口RetryAt", func(t *testing.T) {
		in := PlanBlockerInput{
			OldWork: Work{
				Blocker:   "maintenance_window_required",
				DependsOn: []uuid.UUID{depID},
				RetryAt:   &win,
			},
			WorkOwner:     "ai",
			Intent:        BlockerExplicit,
			Requested:     "external_dependency",
			EffectiveDeps: []uuid.UUID{depID},
			RepairCommand: "apt-get clean",
			OldDep:        DependencyEval{Status: DepPending, Fingerprint: "fp"},
			Dep:           DependencyEval{Status: DepPending, Fingerprint: "fp"},
			Capabilities:  &RepairCapabilities{Status: "external_dependency", Reason: "依赖未恢复", RetryAt: &win},
			CheckEvidence: noErrEvidence,
		}
		out, err := ResolvePlanBlocker(in)
		if err != nil {
			t.Fatalf("应允许转为 external_dependency: %v", err)
		}
		if out.Blocker != "external_dependency" || out.RetryAt != nil {
			t.Fatalf("external_dependency 不得携带 RetryAt: %+v", out)
		}
	})

	t.Run("上游恢复且无repair_command时允许用none解除", func(t *testing.T) {
		in := PlanBlockerInput{
			OldWork: Work{
				Blocker:   "external_dependency",
				DependsOn: []uuid.UUID{depID},
			},
			WorkOwner:     "ai",
			Intent:        BlockerClear,
			EffectiveDeps: []uuid.UUID{depID},
			OldDep:        DependencyEval{Status: DepResolved, Fingerprint: "fp"},
			Dep:           DependencyEval{Status: DepResolved, Fingerprint: "fp"},
			Capabilities:  &RepairCapabilities{Status: "action_required"},
		}
		out, err := ResolvePlanBlocker(in)
		if err != nil || out.Blocker != "" {
			t.Fatalf("纯依赖阻塞恢复后应允许 none 解除: %+v %v", out, err)
		}
	})

	t.Run("人工业务阻塞优先级高于未恢复依赖且保留BlockerDetail与human归属", func(t *testing.T) {
		in := PlanBlockerInput{
			OldWork: Work{
				Blocker:       "manual_business_decision",
				BlockerDetail: "等人决定",
				Question:      "Q-1",
			},
			WorkOwner:     "human",
			Intent:        BlockerOmitted,
			EffectiveDeps: []uuid.UUID{depID},
			OldDep:        DependencyEval{Status: DepUnstructured},
			Dep:           DependencyEval{Status: DepPending, Fingerprint: "fp"},
			Capabilities:  &RepairCapabilities{Status: "manual_business_decision", Reason: "业务决定尚未解除"},
			CheckEvidence: failEvidence,
		}
		out, err := ResolvePlanBlocker(in)
		if err != nil {
			t.Fatalf("省略 blocker 沿用人工阻塞不应失败: %v", err)
		}
		if out.Blocker != "manual_business_decision" || out.BlockerDetail == "" || out.Owner != "human" || out.Question != "Q-1" {
			t.Fatalf("人工阻塞状态损坏: %+v", out)
		}
	})

	t.Run("none对空旧阻塞幂等", func(t *testing.T) {
		in := PlanBlockerInput{
			OldWork:   Work{},
			WorkOwner: "ai",
			Intent:    BlockerClear,
		}
		out, err := ResolvePlanBlocker(in)
		if err != nil || out.Blocker != "" || out.Owner != "ai" {
			t.Fatalf("none 幂等失败: %+v %v", out, err)
		}
	})

	t.Run("permission与unsupported禁止被模型改写或解除", func(t *testing.T) {
		for _, old := range []string{"permission", "unsupported"} {
			for _, next := range []string{"policy_required", "external_dependency", "maintenance_window_required"} {
				in := PlanBlockerInput{
					OldWork:       Work{Blocker: old, BlockerDetail: "宿主无权限"},
					WorkOwner:     "human",
					Intent:        BlockerExplicit,
					Requested:     next,
					RepairCommand: "apt-get clean",
					Capabilities:  &RepairCapabilities{Status: next, Reason: "stub"},
					CheckEvidence: noErrEvidence,
				}
				if _, err := ResolvePlanBlocker(in); err == nil {
					t.Fatalf("旧阻塞 %s 不应被模型改写为 %s", old, next)
				}
			}
			// 即使调用方误传 DecisionAcknowledged=true 也不允许清除 permission/unsupported
			inClear := PlanBlockerInput{
				OldWork:              Work{Blocker: old},
				WorkOwner:            "ai",
				Intent:               BlockerClear,
				DecisionAcknowledged: true,
				CheckEvidence:        noErrEvidence,
			}
			if _, err := ResolvePlanBlocker(inClear); err == nil {
				t.Fatalf("旧阻塞 %s 不应允许被模型清除", old)
			}
		}
	})

	t.Run("DecisionAcknowledged不能绕过未恢复的DepPending", func(t *testing.T) {
		in := PlanBlockerInput{
			OldWork:              Work{Blocker: "manual_business_decision", DependsOn: []uuid.UUID{depID}},
			WorkOwner:            "ai",
			Intent:               BlockerClear,
			EffectiveDeps:        []uuid.UUID{depID},
			OldDep:               DependencyEval{Status: DepPending, Fingerprint: "fp"},
			Dep:                  DependencyEval{Status: DepPending, Fingerprint: "fp"},
			DecisionAcknowledged: true,
			CheckEvidence:        noErrEvidence,
		}
		if _, err := ResolvePlanBlocker(in); err == nil {
			t.Fatal("上游依赖未恢复时即使有人工决定也不应直接标 none")
		}
	})

	t.Run("人工持有待办禁止直接none清阻塞形成孤儿waiting", func(t *testing.T) {
		in := PlanBlockerInput{
			OldWork:       Work{Blocker: "external_dependency", DependsOn: []uuid.UUID{depID}},
			WorkOwner:     "human",
			Intent:        BlockerClear,
			EffectiveDeps: []uuid.UUID{depID},
			OldDep:        DependencyEval{Status: DepResolved, Fingerprint: "fp"},
			Dep:           DependencyEval{Status: DepResolved, Fingerprint: "fp"},
		}
		if _, err := ResolvePlanBlocker(in); err == nil {
			t.Fatal("WorkOwner=human 时不能由模型直接清成未阻塞 waiting")
		}
	})

	t.Run("能力核对为ready时错误指引为blocker=none而非非法枚举ready", func(t *testing.T) {
		in := PlanBlockerInput{
			OldWork:       Work{Blocker: "policy_required", RepairCommand: "apt-get clean"},
			WorkOwner:     "ai",
			Intent:        BlockerOmitted,
			RepairCommand: "apt-get clean",
			Capabilities:  &RepairCapabilities{Status: "ready", Reason: "已放行"},
		}
		_, err := ResolvePlanBlocker(in)
		if err == nil {
			t.Fatal("旧 policy_required 与当前 ready 不一致应当报错")
		}
		if strings.Contains(err.Error(), "阻塞原因应为 ready") || !strings.Contains(err.Error(), "blocker=none") {
			t.Fatalf("应指引 blocker=none 而非非法枚举 ready，实际: %v", err)
		}
	})

	t.Run("无旧阻塞省略blocker时始终清空RetryAt", func(t *testing.T) {
		in := PlanBlockerInput{
			OldWork:      Work{RetryAt: &win},
			WorkOwner:    "ai",
			Intent:       BlockerOmitted,
			Capabilities: &RepairCapabilities{Status: "action_required", RetryAt: &win},
		}
		out, err := ResolvePlanBlocker(in)
		if err != nil || out.Blocker != "" || out.RetryAt != nil {
			t.Fatalf("未阻塞待办不应携带 RetryAt: %+v %v", out, err)
		}
	})
}

// 没有精确命令时能力查询不针对具体动作：省略 blocker 沿用维护窗口时保留旧 RetryAt，不借用别的授权窗口
func TestResolvePlanBlockerWindowWithoutCommandKeepsOldRetry(t *testing.T) {
	old := time.Now().Add(2 * time.Hour)
	other := time.Now().Add(10 * time.Minute)
	out, err := ResolvePlanBlocker(PlanBlockerInput{
		OldWork:      Work{Blocker: "maintenance_window_required", RetryAt: &old},
		WorkOwner:    "ai",
		Intent:       BlockerOmitted,
		Capabilities: &RepairCapabilities{Status: "action_required", RetryAt: &other},
	})
	if err != nil || out.RetryAt == nil || !out.RetryAt.Equal(old) {
		t.Fatalf("应沿用旧 RetryAt: %+v %v", out, err)
	}
}
