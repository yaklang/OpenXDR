package airuntime

import (
	"context"
	"io"
	"reflect"
	"strings"
	"testing"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
)

// recordProtocol 记下真正发出的请求，按脚本回放事件
type recordProtocol struct {
	sent   []solarisagent.ModelRequest
	events []solarisagent.ModelEvent
}

func (p *recordProtocol) Stream(_ context.Context, req solarisagent.ModelRequest) (solarisagent.ModelStream, error) {
	p.sent = append(p.sent, req)
	return &replayStream{events: p.events}, nil
}

type replayStream struct{ events []solarisagent.ModelEvent }

func (s *replayStream) Next(context.Context) (solarisagent.ModelEvent, error) {
	if len(s.events) == 0 {
		return solarisagent.ModelEvent{}, io.EOF
	}
	ev := s.events[0]
	s.events = s.events[1:]
	return ev, nil
}

func (s *replayStream) Close() error { return nil }

func probeRequest(baseURL string) solarisagent.ModelRequest {
	return solarisagent.ModelRequest{
		Provider:   map[string]any{"type": ProtocolChatCompletions, "baseUrl": baseURL},
		System:     "系统提示",
		Messages:   []map[string]any{{"role": "user", "content": "证据"}, {"role": "assistant", "content": "结论"}, {"role": "user", "content": "请自检"}},
		Tools:      []solarisagent.ModelTool{{Name: "query"}},
		ToolChoice: "none",
		ResponseFormat: map[string]any{"type": "json_schema", "json_schema": map[string]any{
			"name": "gate", "strict": true, "schema": map[string]any{"type": "object", "required": []string{"pass"}},
		}},
	}
}

func TestPrefixCacheProtocolKeepsDeepSeekPrefix(t *testing.T) {
	rec := &recordProtocol{}
	req := probeRequest("https://api.deepseek.com/v1")
	if _, err := (prefixCacheProtocol{rec}).Stream(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	got := rec.sent[0]
	if got.ToolChoice != "" || got.ResponseFormat != nil {
		t.Fatalf("会打断前缀的字段没去掉: tool_choice=%q response_format=%v", got.ToolChoice, got.ResponseFormat)
	}
	if got.System != req.System || !reflect.DeepEqual(got.Tools, req.Tools) || !reflect.DeepEqual(got.Messages[:2], req.Messages[:2]) {
		t.Fatal("系统提示、工具定义与历史消息必须原样，否则前缀仍会断")
	}
	last, _ := got.Messages[2]["content"].(string)
	if !strings.HasPrefix(last, "请自检") || !strings.Contains(last, `"required":["pass"]`) {
		t.Fatalf("schema 应写进最后一条消息: %q", last)
	}
	if req.Messages[2]["content"] != "请自检" {
		t.Fatal("不得改动调用方的消息")
	}
}

func TestPrefixCacheProtocolLeavesOthersAlone(t *testing.T) {
	cases := map[string]func(*solarisagent.ModelRequest){
		"其他供应商":    func(r *solarisagent.ModelRequest) { r.Provider["baseUrl"] = "https://llm.example.com/v1" },
		"仿冒域名":     func(r *solarisagent.ModelRequest) { r.Provider["baseUrl"] = "https://notdeepseek.com/v1" },
		"模型条目改了地址": func(r *solarisagent.ModelRequest) { r.Entry = map[string]any{"baseUrl": "http://10.0.0.1/v1"} },
		"其他协议":     func(r *solarisagent.ModelRequest) { r.Provider["type"] = ProtocolAnthropicMessages },
		"正常轮次":     func(r *solarisagent.ModelRequest) { r.ToolChoice = "" },
		"没有工具":     func(r *solarisagent.ModelRequest) { r.Tools = nil },
		"schema 写不进去": func(r *solarisagent.ModelRequest) {
			r.Messages[2]["content"] = []any{map[string]any{"type": "text", "text": "请自检"}}
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			rec := &recordProtocol{}
			req := probeRequest("https://api.deepseek.com")
			change(&req)
			if _, err := (prefixCacheProtocol{rec}).Stream(t.Context(), req); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(rec.sent[0], req) {
				t.Fatalf("请求被改动: %+v", rec.sent[0])
			}
		})
	}
}

func TestPrefixCacheProtocolRejectsToolCalls(t *testing.T) {
	call := solarisagent.ModelToolCall{ID: "c1", Name: "query", Arguments: "{}"}
	for name, ev := range map[string]solarisagent.ModelEvent{
		"工具调用事件": {Kind: solarisagent.EventToolCall, ToolCall: &call},
		"完成事件":   {Kind: solarisagent.EventDone, StopReason: "tools", ToolCalls: []solarisagent.ModelToolCall{call}},
	} {
		t.Run(name, func(t *testing.T) {
			rec := &recordProtocol{events: []solarisagent.ModelEvent{ev}}
			stream, err := (prefixCacheProtocol{rec}).Stream(t.Context(), probeRequest("https://api.deepseek.com"))
			if err != nil {
				t.Fatal(err)
			}
			_, err = stream.Next(t.Context())
			want := solarisagent.InvalidStreamError("disallowed-tool-call")
			if err == nil || err.Error() != want.Error() {
				t.Fatalf("工具调用应按 SDK 口径拒收，得到 %v", err)
			}
		})
	}
}

// 端到端：真实会话跑一轮后做带 schema 的探针，发出去的请求必须以上一轮的请求为前缀，结果仍经本地校验
func TestSettleShapedProbeExtendsMainTurnPrefix(t *testing.T) {
	text := func(s string) []solarisagent.ModelEvent {
		return []solarisagent.ModelEvent{
			{Kind: solarisagent.EventTextDelta, Text: s},
			{Kind: solarisagent.EventDone, Text: s, StopReason: "stop", Blocks: []map[string]any{{"type": "text", "text": s}}},
		}
	}
	rec := &recordProtocol{events: text("已查完")}
	rt, err := New(Options{DataDir: t.TempDir(), Protocol: rec, Config: func(context.Context) Config {
		return Config{BaseURL: "https://api.deepseek.com", Protocol: ProtocolChatCompletions, APIKey: "sk-test", Model: "deepseek-flash", ContextWindow: 65536, MaxOutputTokens: 16384}
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })
	if err := rt.RegisterTools(&solarisagent.ToolDefinition{Name: "query", Description: "测试工具",
		Parameters: map[string]any{"type": "object", "properties": map[string]any{}},
		Execute:    func(context.Context, any, solarisagent.ToolContext) (any, error) { return "ok", nil }}); err != nil {
		t.Fatal(err)
	}
	if err := rt.RegisterProfile(ProfileSpec{ID: "p", Instructions: "测试助手", Tools: []string{"query"}, Retention: solarisagent.RetentionPersistent}); err != nil {
		t.Fatal(err)
	}
	srv, _, err := rt.ensureServer(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := srv.CreateSession(t.Context(), solarisagent.CreateSessionOptions{SessionID: "s1", ProfileID: "p", Model: PrimaryProviderID + "/deepseek-flash", HasModel: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess.Close(context.Background()) })
	if _, err := sess.Directive(t.Context(), solarisagent.RootConversationID, solarisagent.DirectiveOptions{
		Control: solarisagent.DirectiveFollowUp, Behaviors: []solarisagent.DirectiveBehavior{solarisagent.BehaviorMessage("研判这个事件")}}); err != nil {
		t.Fatal(err)
	}
	if err := sess.WhenConversationIdle(t.Context(), solarisagent.RootConversationID); err != nil {
		t.Fatal(err)
	}

	schema := map[string]any{"type": "object", "properties": map[string]any{"pass": map[string]any{"type": "boolean"}}, "required": []string{"pass"}, "additionalProperties": false}
	probe := func(reply string) (*solarisagent.SidebandResult, error) {
		rec.events = text(reply)
		return sess.RunProbe(t.Context(), solarisagent.RootConversationID, solarisagent.ProbeOptions{
			Prompt: "请自检", OutputSchema: schema, ToolsMode: solarisagent.SidebandToolsInherit})
	}
	res, err := probe(`{"pass": true}`)
	if err != nil {
		t.Fatal(err)
	}
	if out, _ := res.Output.ParsedOutput.(map[string]any); out["pass"] != true {
		t.Fatalf("结构化结果没解析出来: %+v", res)
	}
	turn, side := rec.sent[0], rec.sent[1]
	if side.ToolChoice != turn.ToolChoice || side.ResponseFormat != nil || side.System != turn.System ||
		!reflect.DeepEqual(side.Tools, turn.Tools) || !reflect.DeepEqual(side.Messages[:len(turn.Messages)], turn.Messages) {
		t.Fatalf("探针没有延续主会话前缀:\n主轮 %+v\n探针 %+v", turn, side)
	}
	if _, err := probe(`{"pass": "yes"}`); err == nil {
		t.Fatal("不合 schema 的输出必须被本地校验拒绝")
	}
}
