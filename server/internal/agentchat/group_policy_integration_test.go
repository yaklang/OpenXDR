//go:build integration

package agentchat

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/piruntime"
	"openxdr/server/internal/testdb"
)

// 组 L1' 策略必须经真实的请求组装路径（Service.request）注入：组 A 的会话带组 A 策略并真正送到模型，
// 组 B 的会话从请求到模型都看不到组 A 的策略。
func TestGroupPolicyInjectedThroughRequest(t *testing.T) {
	ctx, db := testdb.New(t)
	groupA := db.Group.Create().SetName("policy-a").SaveX(ctx)
	groupB := db.Group.Create().SetName("policy-b").SaveX(ctx)
	const sentinel = "GROUP_A_ONLY_SENTINEL_RULE"

	var mu sync.Mutex
	var sysPrompts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capReq, err := decodeCapturedWireRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		sysPrompts = append(sysPrompts, capReq.SystemPrompt)
		mu.Unlock()
		writeChatSSE(w, "已完成核查。", nil, "stop", 120, 15, 0, 0)
	}))
	defer srv.Close()

	rt := newTestChatRuntime(t, "node-a", airuntime.Config{
		BaseURL:  srv.URL,
		PiModel:  "chat-policy",
		APIKey:   "sk-policy",
		Protocol: airuntime.ProtocolChatCompletions,
	}, nil)
	svc := &Service{
		DB:        db,
		AIRuntime: rt,
		GroupPolicy: func(gid uuid.UUID) string {
			if gid == groupA.ID {
				return sentinel
			}
			return ""
		},
	}

	run := func(groupID uuid.UUID) piruntime.Request {
		t.Helper()
		session := db.AgentSession.Create().SetKind("chat").SetGroupID(groupID).SetInitiator("alice").
			SetModel("chat-policy").SetStatus("running").SetTitle("").SaveX(ctx)
		req, err := svc.request(ctx, session, "你好", nil)
		if err != nil {
			t.Fatalf("组装请求失败: %v", err)
		}
		var seq int
		if _, err := svc.runWithSolaris(ctx, session, req,
			func(context.Context, string, json.RawMessage) (string, error) { return `{}`, nil },
			func(context.Context, piruntime.Event) error { return nil }, &seq); err != nil {
			t.Fatalf("运行失败: %v", err)
		}
		return req
	}

	reqA := run(groupA.ID)
	reqB := run(groupB.ID)
	if !strings.Contains(reqA.SystemPrompt, sentinel) {
		t.Fatalf("组 A 的请求没有注入组 A 策略：%s", reqA.SystemPrompt)
	}
	if strings.Contains(reqB.SystemPrompt, sentinel) {
		t.Fatalf("组 B 的请求泄露了组 A 策略：%s", reqB.SystemPrompt)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(sysPrompts) != 2 {
		t.Fatalf("期望 2 次模型请求，实际 %d", len(sysPrompts))
	}
	if !strings.Contains(sysPrompts[0], sentinel) {
		t.Error("组 A 的模型请求没有带上组 A 策略")
	}
	if strings.Contains(sysPrompts[1], sentinel) {
		t.Error("组 B 的模型请求泄露了组 A 策略")
	}
}
