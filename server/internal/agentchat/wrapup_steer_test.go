package agentchat

import (
	"strings"
	"testing"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
)

// findBehavior 取第一条指定 type 的行为。指令集里同类行为只会有一条，多条即视为装配错误。
func findBehavior(behaviors []solarisagent.DirectiveBehavior, kind string) (solarisagent.DirectiveBehavior, int) {
	found := -1
	var hit solarisagent.DirectiveBehavior
	for i, b := range behaviors {
		if b.Type == kind {
			if found >= 0 {
				return solarisagent.DirectiveBehavior{}, -1 // 重复
			}
			found, hit = i, b
		}
	}
	return hit, found
}

// 收尾 Steer 必须同时收窄工具与替换 instructions：
// task 收窄到只剩 report，chat 清空全部业务工具（不含 report）；同时系统提示里的
// 「改用 query」「去主机取证」与 chat 的 report 引导句全部摘除，与工具表严格一致。
func TestWrapUpSteerBehaviorsAlignsInstructionsWithTools(t *testing.T) {
	const base = "基础提示。" + chatReportPromptHint + taskReportPromptHint + execUnavailableWithQueryHint + "其余提示"
	for _, kind := range []string{"chat", "task"} {
		t.Run(kind, func(t *testing.T) {
			behaviors := wrapUpSteerBehaviors(kind, base)

			// task 收窄到只剩 report；chat 清空全部业务工具（非 nil 空切片）
			tools, idx := findBehavior(behaviors, "tools")
			if idx < 0 {
				t.Fatal("收尾指令缺少 tools 行为")
			}
			list, ok := tools.Tools.Value()
			if !ok {
				t.Fatal("tools 行为没有携带列表")
			}
			if kind == "task" {
				if len(list) != 1 || list[0] != "report" {
					t.Fatalf("task 收尾工具没收窄到只剩 report：%v", list)
				}
			} else {
				if list == nil || len(list) != 0 {
					t.Fatalf("chat 收尾工具应清空为非 nil 空切片，实际：%#v", list)
				}
			}

			// instructions 必须是收尾口径：原能力提示被摘掉，chat 同时摘掉常规 report 引导句
			inst, iIdx := findBehavior(behaviors, "instructions")
			if iIdx < 0 {
				t.Fatal("收尾指令没有同步替换 instructions，系统提示仍指向不可用的工具")
			}
			prompt, ok := inst.Instructions.Value()
			if !ok {
				t.Fatal("instructions 行为没有携带文本")
			}
			if strings.Contains(prompt, execUnavailableWithQueryHint) || strings.Contains(prompt, "改用 query") {
				t.Errorf("收尾 prompt 还留着「改用 query」：%q", prompt)
			}
			// 收尾口径与会话类型一致：task 要交报告、chat 只给文字，且不暗示还能调工具
			wantInst := reportOnlyInstruction(kind)
			if !strings.Contains(prompt, wantInst) {
				t.Errorf("收尾 prompt 与 %s 的收尾口径不一致：%q", kind, prompt)
			}
			if kind == "task" {
				if !strings.Contains(prompt, "调用 report 提交最终报告") {
					t.Errorf("task 收尾必须要求调用 report：%q", prompt)
				}
			} else {
				if strings.Contains(prompt, "整理成报告") || strings.Contains(prompt, "提交最终报告") ||
					strings.Contains(prompt, taskReportPromptHint) || strings.Contains(prompt, chatReportPromptHint) {
					t.Errorf("chat 收尾不该残留 report 要求或引导：%q", prompt)
				}
				if !strings.Contains(prompt, "直接用文字给出最终总结") {
					t.Errorf("chat 收尾应当要求直接给文字总结：%q", prompt)
				}
			}
			// 原有基础提示不能被整段丢掉
			if !strings.HasPrefix(prompt, "基础提示") || !strings.Contains(prompt, "其余提示") {
				t.Errorf("收尾 prompt 丢掉了原有提示：%q", prompt)
			}

			// 禁止继续对话式追问
			if ask, _ := findBehavior(behaviors, "allowAskUser"); ask.AllowAskUser == nil || *ask.AllowAskUser {
				t.Error("收尾阶段仍允许 ask_user")
			}

			// msg 一定被看到，收尾原因与要求也必须在里面
			msg, mIdx := findBehavior(behaviors, "message")
			if mIdx < 0 || msg.Content == nil {
				t.Fatal("收尾指令缺少 message")
			}
			if !strings.Contains(*msg.Content, wrapUpPrompts[stopTimeout]) {
				t.Errorf("message 缺收尾原因：%q", *msg.Content)
			}
			if !strings.Contains(*msg.Content, "不要再调用 exec、query") {
				t.Errorf("message 缺「不要再调用」要求：%q", *msg.Content)
			}
		})
	}
}

// chat 与 task 的 message 差异必须保留：对话只要文字总结，任务必须交 report。
func TestWrapUpSteerBehaviorsKeepsTaskChatDifference(t *testing.T) {
	prompt := "基础提示"
	chatMsg, _ := findBehavior(wrapUpSteerBehaviors("chat", prompt), "message")
	taskMsg, _ := findBehavior(wrapUpSteerBehaviors("task", prompt), "message")
	if chatMsg.Content == nil || taskMsg.Content == nil {
		t.Fatal("message 缺失")
	}
	if !strings.Contains(*chatMsg.Content, "直接用文字给出最终总结") {
		t.Errorf("chat 收尾应要求直接给出总结：%q", *chatMsg.Content)
	}
	if strings.Contains(*chatMsg.Content, "必须调用 report") {
		t.Errorf("chat 收尾不该强制交报告：%q", *chatMsg.Content)
	}
	if !strings.Contains(*taskMsg.Content, "必须调用 report 提交最终报告") {
		t.Errorf("task 收尾必须要求交报告：%q", *taskMsg.Content)
	}
	if *chatMsg.Content == *taskMsg.Content {
		t.Error("task 与 chat 的收尾要求被合并成同一条")
	}
}

// dispatchTurn 必须**自己**把收尾提示换掉：这是与 Steer 并列的另一条收尾入口，
// 只证明「Steer 与 helper 一致」证明不了它——早先移除 dispatchTurn 里的替换后本测试仍然通过。
// 这里直接校验纯函数的输出，不依赖 Steer 那一侧。
func TestDispatchTurnSystemPromptReplacesHint(t *testing.T) {
	const base = "你是助手。" + execUnavailableNoQueryHint + "其余提示"
	for _, kind := range []string{"chat", "task"} {
		t.Run(kind, func(t *testing.T) {
			// 正常轮次：原样返回，一个字都不动
			if got := dispatchTurnSystemPrompt(kind, base, false); got != base {
				t.Fatalf("非收尾轮次不该改动提示：%q", got)
			}
			// 收尾轮次：必须换掉
			got := dispatchTurnSystemPrompt(kind, base, true)
			if got == base {
				t.Fatal("收尾轮次没有替换系统提示，dispatchTurn 这一侧漏了")
			}
			if strings.Contains(got, execUnavailableNoQueryHint) || strings.Contains(got, "改用 query") {
				t.Errorf("收尾轮次仍留着能力提示：%q", got)
			}
			if want := withReportOnlyHint(kind, base); got != want {
				t.Fatalf("dispatchTurn 的收尾提示与统一口径不一致：\n got=%q\nwant=%q", got, want)
			}
			if !strings.Contains(got, reportOnlyInstruction(kind)) {
				t.Errorf("收尾提示缺 %s 的收尾口径：%q", kind, got)
			}
		})
	}
}

// chat 与 task 在**两种收尾入口**下必须各自自洽，且互不相同。
// 这条把「同一请求里 instructions 让交报告、message 让给文字」的冲突钉死。
func TestWrapUpPromptsSelfConsistentAcrossKinds(t *testing.T) {
	const base = "基础提示"
	for _, kind := range []string{"chat", "task"} {
		t.Run(kind, func(t *testing.T) {
			inst, _ := findBehavior(wrapUpSteerBehaviors(kind, base), "instructions")
			steerPrompt, _ := inst.Instructions.Value()
			msg, _ := findBehavior(wrapUpSteerBehaviors(kind, base), "message")
			dispatchPrompt := dispatchTurnSystemPrompt(kind, base, true)

			// 两个入口给模型的提示必须一致
			if steerPrompt != dispatchPrompt {
				t.Errorf("%s 的两个收尾入口提示不一致：steer=%q dispatch=%q", kind, steerPrompt, dispatchPrompt)
			}
			// instructions 与 message 不能互相矛盾：都要求 report，或都不要求
			asksReportInst := strings.Contains(steerPrompt, "调用 report")
			asksReportMsg := strings.Contains(*msg.Content, "必须调用 report")
			if asksReportInst != asksReportMsg {
				t.Errorf("%s 的 instructions 与 message 对是否交报告不一致：inst=%v msg=%v\ninst=%q\nmsg=%q",
					kind, asksReportInst, asksReportMsg, steerPrompt, *msg.Content)
			}
			// chat 两边都不得要求交报告；task 两边都必须要求
			if kind == "chat" && (asksReportInst || asksReportMsg) {
				t.Errorf("chat 收尾要求了交报告：inst=%v msg=%v", asksReportInst, asksReportMsg)
			}
			if kind == "task" && (!asksReportInst || !asksReportMsg) {
				t.Errorf("task 收尾没要求交报告：inst=%v msg=%v", asksReportInst, asksReportMsg)
			}
		})
	}
}

// 收尾口径与 dispatchTurn 的 reportOnly 分支必须完全一致：两条路径各自拼提示会出现
// 「Steer 一套、下一轮 dispatchTurn 又一套」的漂移。这里比对两者的输出逐字相同。
func TestWrapUpSteerBehaviorsMatchesDispatchTurnPrompt(t *testing.T) {
	const base = "你是助手。" + execUnavailableNoQueryHint + "其余提示"
	for _, kind := range []string{"chat", "task"} {
		t.Run(kind, func(t *testing.T) {
			inst, idx := findBehavior(wrapUpSteerBehaviors(kind, base), "instructions")
			if idx < 0 {
				t.Fatal("缺少 instructions")
			}
			steerPrompt, _ := inst.Instructions.Value()
			// dispatchTurn 在 reportOnly 时用的就是 dispatchTurnSystemPrompt
			if want := dispatchTurnSystemPrompt(kind, base, true); steerPrompt != want {
				t.Fatalf("Steer 与 dispatchTurn 的收尾提示不一致：\n got=%q\nwant=%q", steerPrompt, want)
			}
		})
	}
}

// 空系统提示也要给出收尾口径，而不是下发空的 instructions。
func TestWrapUpSteerBehaviorsWithEmptyPrompt(t *testing.T) {
	inst, idx := findBehavior(wrapUpSteerBehaviors("chat", ""), "instructions")
	if idx < 0 {
		t.Fatal("空提示时不该省略 instructions：模型会继续用原提示")
	}
	prompt, ok := inst.Instructions.Value()
	if !ok || strings.TrimSpace(prompt) == "" {
		t.Fatal("空提示下发了空的 instructions")
	}
	if !strings.Contains(prompt, reportOnlyInstruction("chat")) {
		t.Errorf("空提示时收尾口径缺失：%q", prompt)
	}
}

// 行为顺序稳定：先收窄工具与追问，再换提示，最后给消息。
// 顺序本身不影响 SDK 语义，但固定下来便于审阅与后续断言。
func TestWrapUpSteerBehaviorsOrder(t *testing.T) {
	behaviors := wrapUpSteerBehaviors("task", "基础提示")
	var kinds []string
	for _, b := range behaviors {
		kinds = append(kinds, b.Type)
	}
	want := []string{"tools", "allowAskUser", "instructions", "message"}
	if strings.Join(kinds, ",") != strings.Join(want, ",") {
		t.Fatalf("行为顺序为 %v，期望 %v", kinds, want)
	}
}
