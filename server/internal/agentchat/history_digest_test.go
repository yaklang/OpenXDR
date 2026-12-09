package agentchat

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// 重建会话时的历史摘要要保留最近的对话，超出上限丢掉最早的。
func TestLegacyHistoryDigestKeepsRecent(t *testing.T) {
	var msgs []json.RawMessage
	for i := range 200 {
		raw, _ := json.Marshal(map[string]any{"role": "user", "content": fmt.Sprintf("消息%03d %s", i, strings.Repeat("x", 80))})
		msgs = append(msgs, raw)
	}
	msgs = append(msgs, json.RawMessage(`{"role":"toolResult","content":"忽略"}`))
	got := legacyHistoryDigest(msgs)
	if len(got) > 6000 {
		t.Fatalf("摘要超出上限: %d", len(got))
	}
	if !strings.Contains(got, "消息199") || strings.Contains(got, "消息000") {
		t.Fatalf("应保留最近消息、丢弃最早消息")
	}
	if strings.Index(got, "消息198") > strings.Index(got, "消息199") {
		t.Fatalf("摘要应按时间正序")
	}
	if strings.Contains(got, "忽略") {
		t.Fatalf("不应包含非对话消息")
	}
}
