//go:build integration

package triage

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/incidentstate"
	"openxdr/server/internal/testdb"
)

// 工具调用研判闭环：模型第一轮要求 query_events，server 真查库并把结果
// 喂回去，第二轮模型给出结论。验证工具执行、消息回传、verdict 落库全链路。
func TestInvestigateWithTools(t *testing.T) {
	ctx, client := testdb.New(t)
	host := client.Asset.Create().SetHostname("investigation-host").SaveX(ctx)

	// 库里放一条含目标 IP 的事件，工具查询应能带回它
	if err := client.Event.Create().
		SetAssetID(host.ID).SetTs(time.Now()).SetClassUID(4001).SetSource("sensor").
		SetRaw(json.RawMessage(`{"dst_endpoint":{"ip":"6.6.6.6","port":443}}`)).
		Exec(ctx); err != nil {
		t.Fatal(err)
	}

	var turns int
	var sawToolResult string
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []Message `json:"messages"`
			Tools    []Tool    `json:"tools"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("请求体解析失败: %v", err)
		}
		turns++
		switch turns {
		case 1:
			if len(req.Tools) != 7 {
				t.Errorf("第一轮应带 7 个工具，实际 %d", len(req.Tools))
			}
			// 模型要求调查 6.6.6.6
			w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"",
				"tool_calls":[{"id":"call-1","type":"function",
				"function":{"name":"query_events","arguments":"{\"keyword\":\"6.6.6.6\"}"}}]}}]}`))
		default:
			// 工具结果后附服务端台账；两者都必须保留。
			for _, msg := range req.Messages {
				if msg.Role == "tool" && msg.ToolCallID == "call-1" {
					sawToolResult = msg.Content
				}
			}
			last := req.Messages[len(req.Messages)-1]
			if last.Role != "system" || !strings.Contains(last.Content, `"id":"query-1"`) || !strings.Contains(last.Content, `"event_id"`) {
				t.Errorf("第二轮应有服务端事件台账，实际 %+v", last)
			}
			w.Write([]byte(`{"choices":[{"message":{"role":"assistant",
				"content":"{\"verdict\":\"malicious\",\"action_codes\":[\"monitor\"],\"confidence\":90,\"summary\":\"C2 外连\",\"evidence_claims\":[{\"evidence_id\":\"query-1\",\"field\":\"status\",\"value\":\"ok\"}]}"}}]}`))
		}
	}))
	t.Cleanup(llmSrv.Close)

	e := scopedToolEngine(ctx, client, host.ID)
	e.LLM = NewLLM(llmSrv.URL, "test-model", "", 10*time.Second)
	answer, err := e.investigate(ctx, "# 事件: 可疑外连")
	if err != nil {
		t.Fatal(err)
	}
	if turns != 2 {
		t.Fatalf("应恰好两轮对话，实际 %d", turns)
	}
	if !strings.Contains(sawToolResult, "6.6.6.6") {
		t.Errorf("工具结果应包含库里的事件，实际 %s", sawToolResult)
	}
	var v struct {
		Verdict  string          `json:"verdict"`
		Evidence []queryEvidence `json:"query_evidence"`
	}
	if err := json.Unmarshal(parseVerdict("t", answer), &v); err != nil || v.Verdict != "malicious" {
		t.Errorf("最终结论解析失败：%s", answer)
	}
	if len(v.Evidence) != 1 || len(v.Evidence[0].Records) != 1 {
		t.Fatalf("结论缺少查询与事件台账: %s", answer)
	}
}

// 模型不调用工具时一轮出结论——不支持 tool calling 的模型走同一条路径。
func TestInvestigateWithoutTools(t *testing.T) {
	ctx, client := testdb.New(t)

	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"{\"verdict\":\"benign\",\"action_codes\":[\"monitor\"],\"confidence\":80,\"summary\":\"例行维护\"}"}}]}`))
	}))
	t.Cleanup(llmSrv.Close)

	e := &Engine{DB: client, LLM: NewLLM(llmSrv.URL, "m", "", 10*time.Second)}
	answer, err := e.investigate(ctx, "ctx")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(answer, "benign") {
		t.Errorf("应直接返回结论：%s", answer)
	}
}

// batch 主循环端到端：open 状态 incident → 研判 → verdict 落库、状态推进 triaged、
// OnVerdict 钩子触发；重新研判会覆盖旧 verdict。
func TestBatchTriagesAndPersistsVerdict(t *testing.T) {
	ctx, client := testdb.New(t)

	inc, err := client.Incident.Create().
		SetStatus("open").SetGraph(json.RawMessage(`{"nodes":[]}`)).Save(ctx)
	if err != nil {
		t.Fatal(err)
	}

	var onVerdict atomic.Int32
	e := &Engine{DB: client}
	e.LLM = oneShotLLM(t, `{"action_codes":["monitor"],"verdict":"malicious","confidence":88,"summary":"确认外连"}`)
	e.OnVerdict = func(_ context.Context, id uuid.UUID, v json.RawMessage) {
		onVerdict.Add(1)
	}

	if err := e.batch(ctx); err != nil {
		t.Fatal(err)
	}

	got, err := client.Incident.Get(ctx, inc.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "triaged" {
		t.Errorf("status 应为 triaged，实际 %q", got.Status)
	}
	if onVerdict.Load() != 1 {
		t.Errorf("OnVerdict 应触发 1 次，实际 %d", onVerdict.Load())
	}
	var v struct {
		Verdict string `json:"verdict"`
	}
	if err := json.Unmarshal(got.AiVerdict, &v); err != nil || v.Verdict != "malicious" {
		t.Errorf("ai_verdict 落库异常: %s (%v)", got.AiVerdict, err)
	}

	// 二次 batch 不应再处理已 triaged 的 incident（状态过滤 open）
	if err := e.batch(ctx); err != nil {
		t.Fatal(err)
	}
	got2, _ := client.Incident.Get(ctx, inc.ID)
	if got2.Status != "triaged" {
		t.Errorf("已研判的 incident 不应被重复处理，status = %q", got2.Status)
	}
}

// 重研判比原来严重才清推送标记重新决定；变轻、不变的不动。降级说明随旧结论一起被覆盖
func TestBatchVerdictFlipClearsNotified(t *testing.T) {
	ctx, client := testdb.New(t)
	now := time.Now()
	for _, tc := range []struct {
		name, prev, next string        // next 可带 response_tier，如 suspicious/contain
		urgent, notified time.Duration // 距今多久；urgent 为 0 表示没有升级类证据
		rearm            bool
	}{
		{"良性→恶意", `{"verdict":"benign"}`, "malicious", 0, time.Hour, true},
		{"良性→可疑", `{"verdict":"benign"}`, "suspicious", 0, time.Hour, true},
		{"可疑→恶意", `{"verdict":"suspicious"}`, "malicious", 0, time.Hour, true},
		{"恶意被降级后又确认恶意", `{"verdict":"suspicious","downgraded_from":"malicious","downgrade_reason":"证据不足"}`, "malicious", 0, time.Hour, true},
		{"没有结论时推过→恶意", ``, "malicious", 0, time.Hour, true},
		{"没有结论时推过→可疑", ``, "suspicious", 0, time.Hour, false},
		{"升级后没等到结论先推了→恶意", `{"verdict":"malicious"}`, "malicious", time.Hour, time.Minute, true},
		{"良性升级后没等到结论先推了→可疑", `{"verdict":"benign"}`, "suspicious", time.Hour, time.Minute, false},
		{"良性升级后没等到结论先推了→恶意", `{"verdict":"benign"}`, "malicious", time.Hour, time.Minute, true},
		{"升级前已按恶意推过→恶意", `{"verdict":"malicious"}`, "malicious", time.Minute, time.Hour, false},
		{"可疑→要求遏制", `{"verdict":"suspicious"}`, "suspicious/contain", 0, time.Hour, true},
		{"没有结论时推过→要求隔离", ``, "suspicious/isolate", 0, time.Hour, true},
		{"遏制→隔离", `{"verdict":"suspicious","response_tier":"contain"}`, "suspicious/isolate", 0, time.Hour, false},
		{"隔离→遏制", `{"verdict":"suspicious","response_tier":"isolate"}`, "suspicious/contain", 0, time.Hour, false},
		{"恶意→可疑", `{"verdict":"malicious"}`, "suspicious", 0, time.Hour, false},
		{"可疑→良性", `{"verdict":"suspicious"}`, "benign", 0, time.Hour, false},
		{"仍判良性", `{"verdict":"benign"}`, "benign", 0, time.Hour, false},
		{"仍判可疑", `{"verdict":"suspicious"}`, "suspicious", 0, time.Hour, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := client.Incident.Create().SetStatus("triaged").SetGraph(json.RawMessage(`{"nodes":[]}`)).
				SetTriagedAt(now.Add(-2 * time.Hour)).SetNotifiedAt(now.Add(-tc.notified)).SetEvidenceAt(now.Add(-90 * time.Minute))
			if tc.prev != "" {
				c.SetAiVerdict(json.RawMessage(tc.prev))
			}
			if tc.urgent > 0 {
				c.SetUrgentAt(now.Add(-tc.urgent))
			}
			inc := c.SaveX(ctx)
			next, tier, _ := strings.Cut(tc.next, "/")
			e := &Engine{DB: client, LLM: oneShotLLM(t, `{"action_codes":["monitor"],"verdict":"`+next+`","response_tier":"`+tier+`","confidence":90,"summary":"重研判","downgraded_from":"malicious"}`)}
			if err := e.triageOne(ctx, inc); err != nil {
				t.Fatal(err)
			}
			got := client.Incident.GetX(ctx, inc.ID)
			if verdictLabel(got.AiVerdict) != next || (got.NotifiedAt == nil) != tc.rearm {
				t.Errorf("结论=%s 推送标记=%v，应清标记=%v", got.AiVerdict, got.NotifiedAt, tc.rearm)
			}
			if strings.Contains(string(got.AiVerdict), "downgrade") {
				t.Errorf("未降级的新结论不应带降级说明：%s", got.AiVerdict)
			}
		})
	}
}

// 人工重开后重研判：旧结论推过的不为同一结论重推，结案静默、重开或升级后才落标记的不算推过
func TestReopenedIncidentRearm(t *testing.T) {
	ctx, client := testdb.New(t)
	now := time.Now()
	ago := func(minutes int) time.Time { return now.Add(-time.Duration(minutes) * time.Minute) }
	// 100 分钟前研判，60 分钟前结案，30 分钟前重开
	for _, tc := range []struct {
		name, prev, next string
		notified, urgent int // 几分钟前；urgent 为 0 表示没有升级类证据
		history, rearm   bool
	}{
		{"恶意已推过→恶意", "malicious", "malicious", 90, 0, true, false},
		{"可疑已推过→恶意", "suspicious", "malicious", 90, 0, true, true},
		{"恶意没推就结案→恶意", "malicious", "malicious", 59, 0, true, true},
		{"恶意没推、重开后没等到结论先推了→恶意", "malicious", "malicious", 20, 0, true, true},
		{"恶意没推、重开后没等到结论先推了→可疑", "malicious", "suspicious", 20, 0, true, false},
		{"良性没推就结案→可疑", "benign", "suspicious", 59, 0, true, true},
		{"结案前升级、没等到结论先推了→恶意", "malicious", "malicious", 70, 80, true, true},
		{"没有状态变更记录→恶意", "malicious", "malicious", 90, 0, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := client.Incident.Create().SetStatus("open").SetGraph(json.RawMessage(`{"nodes":[]}`)).
				SetAiVerdict(json.RawMessage(`{"verdict":"` + tc.prev + `"}`)).SetTriagedAt(ago(100)).SetNotifiedAt(ago(tc.notified)).
				SetIntegrationRevision(2)
			if tc.urgent > 0 {
				c.SetUrgentAt(ago(tc.urgent))
			}
			inc := c.SaveX(ctx)
			if tc.history {
				for i, minutes := range []int{60, 30} {
					client.IntegrationEvent.Create().SetIncidentID(inc.ID).SetRevision(int64(i + 1)).SetKind(incidentstate.StatusChanged).
						SetOccurredAt(ago(minutes)).SetGroupIds([]string{}).SetPayload(json.RawMessage(`{}`)).ExecX(ctx)
				}
			}
			e := &Engine{DB: client, LLM: oneShotLLM(t, `{"action_codes":["monitor"],"verdict":"`+tc.next+`","confidence":90,"summary":"重研判"}`)}
			if err := e.triageOne(ctx, inc); err != nil {
				t.Fatal(err)
			}
			if got := client.Incident.GetX(ctx, inc.ID); verdictLabel(got.AiVerdict) != tc.next || (got.NotifiedAt == nil) != tc.rearm {
				t.Errorf("结论=%s 推送标记=%v，应清标记=%v", got.AiVerdict, got.NotifiedAt, tc.rearm)
			}
		})
	}
}

// toolProcessLineage：按 process_guid 追祖先链与直接子进程。
func TestToolProcessLineage(t *testing.T) {
	ctx, client := testdb.New(t)
	host := client.Asset.Create().SetHostname("lineage-host").SaveX(ctx)
	grandparent := uuid.New()
	parent := uuid.New()
	child := uuid.New()
	// 超过列表摘录上限的祖先命令行要完整给出
	longCmd := "bash -c " + strings.Repeat("x", 2*eventExcerptBytes)

	// 祖先链：child → parent → grandparent
	if err := client.Event.Create().
		SetAssetID(host.ID).SetTs(time.Now()).SetClassUID(1007).SetSource("agent").
		SetProcessGUID(grandparent).SetRaw(json.RawMessage(`{"process":{"name":"init"}}`)).
		Exec(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Event.Create().
		SetAssetID(host.ID).SetTs(time.Now()).SetClassUID(1007).SetSource("agent").
		SetProcessGUID(parent).SetParentProcessGUID(grandparent).
		SetRaw(json.RawMessage(`{"process":{"name":"bash","cmd_line":"` + longCmd + `","parent_process":{"name":"init-dup"}}}`)).Save(ctx); err != nil {
		t.Fatal(err)
	}
	// 两个子进程指向 parent
	if _, err := client.Event.Create().
		SetAssetID(host.ID).SetTs(time.Now()).SetClassUID(1007).SetSource("agent").
		SetProcessGUID(child).SetParentProcessGUID(parent).
		SetRaw(json.RawMessage(`{"process":{"name":"evil"}}`)).Save(ctx); err != nil {
		t.Fatal(err)
	}

	e := scopedToolEngine(ctx, client, host.ID)
	out, err := e.toolProcessLineage(ctx, `{"process_guid":"`+child.String()+`"}`)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(out)
	s := string(got)

	// self_and_ancestors 应含 child，parent，grandparent 三级（以进程名断言）
	for _, want := range []string{"evil", "bash", "init"} {
		if !strings.Contains(s, want) {
			t.Errorf("血缘链应含 %s，实际 %s", want, s)
		}
	}

	if !strings.Contains(s, longCmd) || strings.Contains(s, "init-dup") {
		t.Errorf("祖先应给去掉 parent_process 的完整原文，实际 %s", s)
	}

	// 非法 UUID → 错误
	if _, err := e.toolProcessLineage(ctx, `{"process_guid":"not-a-uuid"}`); err == nil {
		t.Error("非法 UUID 应返回错误")
	}
}

// toolHostAlerts：按 asset 查告警，规则标题回填。
func TestToolHostAlerts(t *testing.T) {
	ctx, client := testdb.New(t)
	asset, err := client.Asset.Create().SetHostname("web01").Save(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Alert.Create().
		SetTs(time.Now()).SetRuleID("r-1").SetSeverity(4).SetAssetID(asset.ID).
		Save(ctx); err != nil {
		t.Fatal(err)
	}

	e := scopedToolEngine(ctx, client, asset.ID)
	out, err := e.toolHostAlerts(ctx, `{"asset_id":"`+asset.ID.String()+`"}`)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(out)
	if !strings.Contains(string(got), "r-1") {
		t.Errorf("告警历史应含 rule r-1：%s", got)
	}
	if !strings.Contains(string(got), `"host":"web01"`) {
		t.Errorf("告警历史应带主机名：%s", got)
	}
	// 非法 asset id → 错误
	if _, err := e.toolHostAlerts(ctx, `{"asset_id":"nope"}`); err == nil {
		t.Error("非法 asset id 应返回错误")
	}
}

func oneShotLLM(t *testing.T, content string) *LLM {
	t.Helper()
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp, _ := json.Marshal(map[string]any{"choices": []map[string]any{
			{"message": map[string]any{"role": "assistant", "content": content}},
		}})
		w.Write(resp)
	}))
	t.Cleanup(llmSrv.Close)
	return NewLLM(llmSrv.URL, "m", "", 10*time.Second)
}
