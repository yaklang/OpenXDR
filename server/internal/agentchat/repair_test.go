package agentchat

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRepairHistory(t *testing.T) {
	const (
		user    = `{"role":"user","content":"检查","timestamp":1}`
		two     = `{"role":"assistant","stopReason":"toolUse","content":[{"type":"toolCall","id":"a","name":"exec","arguments":{}},{"type":"toolCall","id":"b","name":"query","arguments":{}}]}`
		resultA = `{"role":"toolResult","toolCallId":"a","toolName":"exec","content":[{"type":"text","text":"甲"}]}`
		resultB = `{"role":"toolResult","toolCallId":"b","toolName":"query","content":[{"type":"text","text":"乙"}]}`
		done    = `{"role":"assistant","stopReason":"stop","content":[{"type":"text","text":"完成"}]}`
		legacy  = `{"role":"assistant","content":"旧记录是纯文本"}`
		failed  = `{"role":"assistant","stopReason":"error","content":[{"type":"toolCall","id":"half","name":"exec","arguments":{}}]}`
		aborted = `{"role":"assistant","stopReason":"aborted","content":[]}`
		half    = `{"role":"toolResult","toolCallId":"half","toolName":"exec","content":[{"type":"text","text":"补的"}]}`
	)
	// ?x 表示调用 x 补上了「结果未知、禁止重试」
	for name, c := range map[string]struct{ in, want []string }{
		"完整的不变":         {[]string{user, two, resultA, resultB, done, legacy}, []string{user, two, resultA, resultB, done, legacy}},
		"末尾缺一个结果":       {[]string{user, two, resultA}, []string{user, two, resultA, "?b"}},
		"全缺且后面有半截回复":    {[]string{user, two, aborted}, []string{user, two, "?a", "?b"}},
		"结果排在半截回复后面":    {[]string{user, two, aborted, resultA, resultB, user}, []string{user, two, resultA, resultB, user}},
		"半截回复里的调用没执行过":  {[]string{user, failed, half, user, done}, []string{user, user, done}},
		"重复结果只留第一条":     {[]string{user, two, resultA, resultA, resultB}, []string{user, two, resultA, resultB}},
		"结果跑到下一条提问之后不算": {[]string{user, two, resultA, user, resultB, done}, []string{user, two, resultA, "?b", user, done}},
	} {
		t.Run(name, func(t *testing.T) {
			var in []json.RawMessage
			for _, m := range c.in {
				in = append(in, json.RawMessage(m))
			}
			out, err := repair(in)
			if err != nil || len(out) != len(c.want) {
				t.Fatalf("应有 %d 条，实际 %d 条：%v %s", len(c.want), len(out), err, out)
			}
			for i, want := range c.want {
				if id, ok := strings.CutPrefix(want, "?"); ok {
					var m historyMessage
					if json.Unmarshal(out[i], &m) != nil || m.Role != "toolResult" || m.ToolCallID != id || !strings.Contains(string(m.Content), "禁止自动重试") {
						t.Fatalf("第 %d 条应是 %s 的未知结果：%s", i, id, out[i])
					}
				} else if string(out[i]) != want {
					t.Fatalf("第 %d 条不对：%s", i, out[i])
				}
			}
		})
	}
}
