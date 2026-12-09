package agentchat

import (
	"strings"
	"testing"

	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/response"
)

// 响应开关关闭时（含 Gate / Hub 缺失）必须说清 exec 不可用，并给出 query 与报告两条出路，
// 否则模型只能拿只读巡检命令反复试探，最后把「exec 被拒」误报成「整台主机都取不到证」。
func TestExecCapabilityHintUnavailable(t *testing.T) {
	for name, s := range map[string]*Service{
		"Gate 为 nil": {},
		"Hub 为 nil":  {Gate: &commandgate.Gate{}},
		"响应开关已关闭":    {Gate: &commandgate.Gate{Hub: &response.Hub{Enabled: false}}},
	} {
		t.Run(name, func(t *testing.T) {
			hint := s.execCapabilityHint(true)
			if !strings.Contains(hint, "exec 本轮不可用") {
				t.Errorf("没说清 exec 不可用：%q", hint)
			}
			if !strings.Contains(hint, "query") {
				t.Errorf("没把可用的 query 指出来：%q", hint)
			}
			if !strings.Contains(hint, "未验证") {
				t.Errorf("没要求把办不到的事标成未验证：%q", hint)
			}
			// 开头一个换行紧跟既有提示，结尾不留换行，保证拼进 SystemPrompt 既不断行也不留空行
			if !strings.HasPrefix(hint, "\n") || strings.HasSuffix(hint, "\n") || strings.Contains(hint, "\n\n") {
				t.Errorf("换行会拼出空行或挤掉上一条提示：%q", hint)
			}
			if n := strings.Count(hint, "exec 本轮不可用"); n != 1 {
				t.Errorf("提示重复了 %d 次：%q", n, hint)
			}
		})
	}
}

// 组没开通只读身份时 query 根本没注册，不能把模型指向一个不存在的工具。
func TestExecCapabilityHintWithoutQuery(t *testing.T) {
	s := &Service{Gate: &commandgate.Gate{Hub: &response.Hub{Enabled: false}}}
	hint := s.execCapabilityHint(false)
	if !strings.Contains(hint, "exec 本轮不可用") || !strings.Contains(hint, "未验证") {
		t.Errorf("缺 query 时仍须说清 exec 不可用并标注未验证：%q", hint)
	}
	if strings.Contains(hint, "query") {
		t.Errorf("组未开通只读查询，不该让模型去调 query：%q", hint)
	}
}

// 开关打开时一个字符都不追加：既不加噪声，也不削弱模型对 exec 的信任。
func TestExecCapabilityHintAvailable(t *testing.T) {
	s := &Service{Gate: &commandgate.Gate{Hub: &response.Hub{Enabled: true}}}
	if hint := s.execCapabilityHint(true); hint != "" {
		t.Errorf("exec 可用时不该追加任何提示：%q", hint)
	}
}

// 判据取自当轮读取的 Hub.Enabled，不在别处缓存快照：开关状态变了，下一轮提示跟着变。
func TestExecCapabilityHintFollowsGateState(t *testing.T) {
	hub := &response.Hub{Enabled: false}
	s := &Service{Gate: &commandgate.Gate{Hub: hub}}
	if hint := s.execCapabilityHint(true); hint == "" {
		t.Fatal("关闭时应给出提示")
	}
	hub.Enabled = true
	if hint := s.execCapabilityHint(true); hint != "" {
		t.Errorf("打开后应立即不再提示：%q", hint)
	}
}

// mentionsQueryTool 只认「改用 query」这个动作短语，避免 rule_titles、queryrole 等词干扰。
func mentionsQueryTool(systemPrompt string) bool {
	return strings.Contains(systemPrompt, "改用 query")
}

// mentionsExecUnavailable 认提示里那句明确的「exec 本轮不可用」。
func mentionsExecUnavailable(systemPrompt string) bool {
	return strings.Contains(systemPrompt, "exec 本轮不可用")
}

// 收尾阶段只剩 report：原提示里按闸门状态生成的能力说明必须被摘掉，换成只谈 report 的说明，
// 否则模型会照着原文去调一个本轮已经不存在的工具，再把这次拒绝当成新证据。
func TestWithReportOnlyHint(t *testing.T) {
	for _, prompt := range []string{
		"基础提示" + execUnavailableWithQueryHint + "其余提示",
		"基础提示" + execUnavailableNoQueryHint + "其余提示",
		"干净提示",
	} {
		got := withReportOnlyHint("task", prompt)
		if strings.Contains(got, execUnavailableWithQueryHint) || strings.Contains(got, execUnavailableNoQueryHint) {
			t.Errorf("收尾提示里还留着 exec 不可用的原说明：%q", got)
		}
		if strings.Contains(got, "改用 query") {
			t.Errorf("收尾时不该再建议改用 query：%q", got)
		}
		if !strings.Contains(got, reportOnlyInstruction("task")) {
			t.Errorf("收尾提示没说清收尾口径：%q", got)
		}
		if n := strings.Count(got, reportOnlyInstruction("task")); n != 1 {
			t.Errorf("收尾说明应只出现一次，实际 %d 次：%q", n, got)
		}
		// 原有提示不能被整体替换掉，只该在末尾追加
		if !strings.HasPrefix(got, "基础提示") && strings.HasPrefix(prompt, "基础提示") {
			t.Errorf("收尾说明不该丢掉原有提示：%q", got)
		}
	}
}
