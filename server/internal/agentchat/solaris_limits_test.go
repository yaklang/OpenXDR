package agentchat

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/piruntime"
)

// 大组委派时子巡检员必须保持 xdr-task-worker 画像的 30 次模型调用上限：
// 会话级限额覆盖会连带抬高同会话子对话的限额，主运行不能为根对话写覆盖。
func TestSolarisLargeTaskWorkerKeepsProfileLimits(t *testing.T) {
	var rootStep, workerCalls atomic.Int32
	var spawnedCID atomic.Value
	hostID := uuid.New()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []map[string]any `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		sysMsg, _ := req.Messages[0]["content"].(string)
		if strings.Contains(sysMsg, "只读分片子巡检员（xdr-task-worker）") {
			// 子巡检员永远不收尾，只能靠轮次限额停下
			workerCalls.Add(1)
			args, _ := json.Marshal(map[string]any{"host": hostID.String(), "cmd": "df -h"})
			writeChatSSE(w, "", []testSSECall{{ID: "w" + uuid.NewString()[:8], Name: "exec", Args: string(args)}}, "tool_calls", 50, 10, 0, 0)
			return
		}
		for _, m := range req.Messages {
			if m["role"] == "tool" {
				content, _ := m["content"].(string)
				var res map[string]any
				if json.Unmarshal([]byte(content), &res) == nil {
					if cid, ok := res["conversationId"].(string); ok && cid != "" {
						spawnedCID.Store(cid)
					}
				}
			}
		}
		switch rootStep.Add(1) {
		case 1:
			writeChatSSE(w, "", []testSSECall{{ID: "r_spawn", Name: "conversation_spawn", Args: `{"profileId":"xdr-task-worker","prompt":"检查分片磁盘"}`}}, "tool_calls", 100, 20, 0, 0)
		case 2:
			cid, _ := spawnedCID.Load().(string)
			args, _ := json.Marshal(map[string]any{"conversationIds": []string{cid}, "wait": true})
			writeChatSSE(w, "", []testSSECall{{ID: "r_obs", Name: "conversation_observe", Args: string(args)}}, "tool_calls", 100, 20, 0, 0)
		default:
			writeChatSSE(w, "子巡检员已按限额停下。", nil, "stop", 100, 20, 0, 0)
		}
	}))
	defer srv.Close()

	rt := newTestChatRuntime(t, "node-a", airuntime.Config{
		BaseURL:  srv.URL,
		PiModel:  "task-large-limit",
		APIKey:   "sk-limit",
		Protocol: airuntime.ProtocolChatCompletions,
	}, nil)
	svc := &Service{
		AIRuntime:                rt,
		TaskDelegationMinAssets:  fixed(10),
		activeAssetCountOverride: func(uuid.UUID) int { return 12 },
		assetOSOverride:          func(uuid.UUID) string { return "linux" },
	}
	sessRow := &ent.AgentSession{ID: uuid.New(), Kind: "task", GroupID: uuid.New(), Initiator: "system", Model: "task-large-limit", Status: "running"}

	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	var seq int
	res, err := svc.runWithSolaris(ctx, sessRow, piruntime.Request{
		Model:        "task-large-limit",
		SystemPrompt: "你是 OpenXDR 定时巡检协调者。",
		Prompt:       "执行巡检。",
		MaxTurns:     500,
		Tools:        []piruntime.Tool{{Name: "query"}, {Name: "exec"}, {Name: "report"}},
	}, func(context.Context, string, json.RawMessage) (string, error) {
		return `{"exit_code":0,"stdout":"ok"}`, nil
	}, func(context.Context, piruntime.Event) error { return nil }, &seq)
	if err != nil {
		t.Fatalf("大组任务失败: %v", err)
	}
	if res.StopReason != "stop" {
		t.Fatalf("主协调者应正常收尾: %+v", res)
	}
	if got := workerCalls.Load(); got != 30 {
		t.Fatalf("子巡检员应在画像上限 30 次模型调用处停下，实际 %d 次", got)
	}
}

// 故障切换开新轮次后 Solaris 每轮计数清零，总额必须跨切换累计：
// 主模型用掉 1 次后故障，备用模型只剩 1 次额度，再要调用就以 max_turns 收尾。
func TestSolarisModelCallBudgetSpansFailover(t *testing.T) {
	var primaryOK, backupHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Model string `json:"model"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Model == "pi-budget-bad" {
			if primaryOK.Add(1) == 1 {
				writeChatSSE(w, "", []testSSECall{{ID: "p1", Name: "query", Args: `{"sql":"SELECT 1"}`}}, "tool_calls", 100, 20, 0, 0)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusPaymentRequired)
			_, _ = w.Write([]byte(`{"error":{"message":"quota exceeded"}}`))
			return
		}
		backupHits.Add(1)
		writeChatSSE(w, "", []testSSECall{{ID: "b" + uuid.NewString()[:8], Name: "query", Args: `{"sql":"SELECT 2"}`}}, "tool_calls", 100, 20, 0, 0)
	}))
	defer srv.Close()

	rt := newTestChatRuntime(t, "node-a", airuntime.Config{
		BaseURL:        srv.URL,
		PiModel:        "pi-budget-bad",
		APIKey:         "sk-budget",
		Protocol:       airuntime.ProtocolChatCompletions,
		FallbackModels: "pi-budget-good",
	}, nil)
	svc := &Service{AIRuntime: rt}
	sessRow := &ent.AgentSession{ID: uuid.New(), Kind: "chat", GroupID: uuid.New(), Initiator: "alice", Model: "pi-budget-bad", Status: "running"}

	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	var seq int
	res, err := svc.runWithSolaris(ctx, sessRow, piruntime.Request{
		Model:        "pi-budget-bad",
		SystemPrompt: "你是助手。",
		Prompt:       "查一下",
		MaxTurns:     2,
		Tools:        []piruntime.Tool{{Name: "query"}},
	}, func(context.Context, string, json.RawMessage) (string, error) { return `{}`, nil },
		func(context.Context, piruntime.Event) error { return nil }, &seq)
	if err != nil {
		t.Fatalf("运行失败: %v", err)
	}
	if res.StopReason != "max_turns" {
		t.Fatalf("总额用完应以 max_turns 收尾: %+v", res)
	}
	if got := backupHits.Load(); got != 1 {
		t.Fatalf("备用模型只应拿到剩余的 1 次额度，实际调用 %d 次", got)
	}
	if res.Turns != 2 {
		t.Fatalf("Turns 应累计主备两次调用，实际 %d", res.Turns)
	}
}

// 用户手动纠偏只能注入在途轮次：轮次已结束（或尚未派发）时明确拒绝，不拉起幽灵轮次。
func TestLiveSteerRequiresActiveTurn(t *testing.T) {
	live := newLiveChatSession(&ent.AgentSession{ID: uuid.New(), GroupID: uuid.New()}, "chat-x", "m", nil, nil)
	if err := live.steer(t.Context(), "改查 host-b"); !errors.Is(err, errSteerTurnEnded) {
		t.Fatalf("空闲时纠偏应返回 errSteerTurnEnded，实际 %v", err)
	}
	live.setTurnActive(true)
	if err := live.steer(t.Context(), "改查 host-b"); err == nil || errors.Is(err, errSteerTurnEnded) {
		t.Fatalf("在途轮次但对话未就绪时应报未就绪，实际 %v", err)
	}
	live.setTurnActive(false)
	if err := live.steer(t.Context(), "改查 host-b"); !errors.Is(err, errSteerTurnEnded) {
		t.Fatalf("轮次结束后纠偏应返回 errSteerTurnEnded，实际 %v", err)
	}
}

// 收尾触发早于首次派发时，用户这条消息必须和收尾提示一起发出；已经发出过就只发收尾提示。
func TestWrapUpDispatchPromptKeepsUndispatchedMessage(t *testing.T) {
	wrap := wrapUpPromptForKind("chat", wrapUpPrompts[stopTimeout])
	got := wrapUpDispatchPrompt("chat", "用户的原始问题", false)
	if !strings.HasPrefix(got, "用户的原始问题") || !strings.HasSuffix(got, wrap) {
		t.Fatalf("未派发的原消息被丢弃或收尾提示缺失：%q", got)
	}
	if got := wrapUpDispatchPrompt("chat", "模型已自动切换至备用端点", true); got != wrap {
		t.Fatalf("已派发过时应只发收尾提示：%q", got)
	}
}
