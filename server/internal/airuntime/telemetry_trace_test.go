package airuntime

import (
	"runtime/debug"
	"strings"
	"testing"
	"time"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
	"github.com/google/uuid"
)

func TestTelemetryHubGroupIsolationAndEvents(t *testing.T) {
	hub := NewTelemetryHub()
	g1 := uuid.New()
	g2 := uuid.New()

	snapAdmin, chAdmin, unsubAdmin := hub.Subscribe(true, nil)
	defer unsubAdmin()
	snapG1, chG1, unsubG1 := hub.Subscribe(false, []uuid.UUID{g1})
	defer unsubG1()

	if snapAdmin.ActiveCount != 0 || snapG1.ActiveCount != 0 {
		t.Fatalf("初始应无在跑任务: admin=%d g1=%d", snapAdmin.ActiveCount, snapG1.ActiveCount)
	}

	tr1 := hub.BeginRun(TelemetryMeta{
		SessionID:  "triage-g1",
		Kind:       "triage",
		Stage:      "triage",
		EntityKind: "incident",
		EntityID:   uuid.NewString(),
		GroupID:    &g1,
		Title:      "g1-incident",
		Model:      "glm-test",
	})
	tr2 := hub.BeginRun(TelemetryMeta{
		SessionID:  "triage-g2",
		Kind:       "triage",
		Stage:      "triage",
		EntityKind: "incident",
		EntityID:   uuid.NewString(),
		GroupID:    &g2,
		Title:      "g2-incident",
		Model:      "glm-test",
	})
	trAdminOnly := hub.BeginRun(TelemetryMeta{
		SessionID:  "triage-ungrouped",
		Kind:       "triage",
		Stage:      "triage",
		EntityKind: "incident",
		EntityID:   uuid.NewString(),
		GroupID:    nil,
		Title:      "ungrouped-incident",
	})

	if got := hub.Snapshot(true, nil).ActiveCount; got != 3 {
		t.Fatalf("全局 admin 应看到 3 个任务，实际 %d", got)
	}
	g1Snap := hub.Snapshot(false, []uuid.UUID{g1})
	if g1Snap.ActiveCount != 1 || g1Snap.Runs[0].SessionID != "triage-g1" {
		t.Fatalf("组 g1 只能看到自己的任务，实际 %+v", g1Snap.Runs)
	}

	// 模拟 WatchStream 工具调用与子专家事件
	tr1.IngestWatchEvent(map[string]any{
		"type":         solarisagent.WatchEventTypeTool,
		"callRef":      "call-1",
		"name":         "query_events",
		"status":       "running",
		"rawArguments": `{"keyword":"curl"}`,
	})
	tr1.IngestWatchEvent(map[string]any{
		"type":           solarisagent.WatchEventTypeTurnStarted,
		"conversationId": "sub-1",
		"profileKey":     "xdr-triage-specialist",
	})

	g1After := hub.Snapshot(false, []uuid.UUID{g1})
	if len(g1After.Runs[0].Steps) != 1 || g1After.Runs[0].Steps[0].Tool != "query_events" {
		t.Fatalf("工具步骤未更新: %+v", g1After.Runs[0].Steps)
	}
	if len(g1After.Runs[0].ActiveChildren) != 1 || g1After.Runs[0].ActiveChildren[0].ConversationID != "sub-1" {
		t.Fatalf("子专家未更新: %+v", g1After.Runs[0].ActiveChildren)
	}

	// 领域事件按组隔离推送
	hub.Publish(TelemetryEvent{
		Type:    "incident.updated",
		GroupID: &g2,
		Data:    map[string]any{"incidentId": "inc-g2"},
	})

	// 清理已有 agents.update 帧后确认 g1 不会收到 g2 的 incident.updated
	drain := func(ch <-chan TelemetryEvent) []TelemetryEvent {
		var out []TelemetryEvent
		deadline := time.After(150 * time.Millisecond)
		for {
			select {
			case ev := <-ch:
				out = append(out, ev)
			case <-deadline:
				return out
			}
		}
	}
	adminEvs := drain(chAdmin)
	g1Evs := drain(chG1)
	sawAdminG2 := false
	for _, ev := range adminEvs {
		if ev.Type == "incident.updated" {
			sawAdminG2 = true
		}
	}
	if !sawAdminG2 {
		t.Fatal("全局 admin 未收到 g2 的 incident.updated")
	}
	for _, ev := range g1Evs {
		if ev.Type == "incident.updated" {
			t.Fatalf("g1 越权收到了 g2 的 incident.updated: %+v", ev)
		}
	}

	tr1.End()
	tr2.End()
	trAdminOnly.End()
	if got := hub.Snapshot(true, nil).ActiveCount; got != 0 {
		t.Fatalf("全部结束后应归零，实际 %d", got)
	}
}

func TestRedactSensitive(t *testing.T) {
	in := map[string]any{
		"keyword":       "curl",
		"authorization": "Bearer supersecret123456",
		"note":          "Authorization: Bearer abcdef1234567890 api_key=sk_live_987654321",
		"items": []any{
			"postgres://admin:superpass123@db.internal:5432/prod",
			"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG\n-----END PRIVATE KEY-----",
		},
	}
	out := redactSensitiveMap(in)
	if out["authorization"] != "[REDACTED]" {
		t.Fatalf("authorization 未脱敏: %v", out["authorization"])
	}
	if note, _ := out["note"].(string); note == in["note"] {
		t.Fatalf("正文凭据未脱敏: %s", note)
	}
	if out["keyword"] != "curl" {
		t.Fatalf("普通字段被误改: %v", out["keyword"])
	}
	items, ok := out["items"].([]any)
	if !ok || len(items) != 2 {
		t.Fatalf("items 切片结构异常: %#v", out["items"])
	}
	for i, it := range items {
		s, _ := it.(string)
		if s == "" || s == in["items"].([]any)[i] {
			t.Fatalf("items[%d] 未脱敏: %q", i, s)
		}
	}
}

func TestTelemetryHubConcurrentBroadcastAndUnsub(t *testing.T) {
	hub := NewTelemetryHub()
	tr := hub.BeginRun(TelemetryMeta{SessionID: "race-1", Kind: "triage", Stage: "triage", Title: "race"})
	defer tr.End()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 80; i++ {
			hub.broadcastAgentsNow()
		}
	}()
	for i := 0; i < 80; i++ {
		_, _, unsub := hub.Subscribe(true, nil)
		unsub()
	}
	<-done
}

func TestSolarisAgentVersion(t *testing.T) {
	if got := solarisVersionFromBuildInfo(&debug.BuildInfo{
		Deps: []*debug.Module{
			{Path: "github.com/LordCasser/solaris-agent/go/v2", Version: "v2.0.1"},
		},
	}); got != "2.0.1" {
		t.Fatalf("v2 标准版本解析错误: want 2.0.1, got %q", got)
	}
	if got := solarisVersionFromBuildInfo(&debug.BuildInfo{
		Deps: []*debug.Module{
			{Path: "github.com/LordCasser/solaris-agent/go", Version: "v1.1.1"},
		},
	}); got != "1.1.1" {
		t.Fatalf("v1 标准版本解析错误: want 1.1.1, got %q", got)
	}
	if got := solarisVersionFromBuildInfo(&debug.BuildInfo{
		Deps: []*debug.Module{
			{
				Path:    "github.com/LordCasser/solaris-agent/go/v2",
				Version: "v2.0.0",
				Replace: &debug.Module{Path: "github.com/LordCasser/solaris-agent/go/v2", Version: "v2.0.1"},
			},
		},
	}); got != "2.0.1" {
		t.Fatalf("replace 版本解析错误: want 2.0.1, got %q", got)
	}
	if got := solarisVersionFromBuildInfo(&debug.BuildInfo{
		Deps: []*debug.Module{
			{Path: "github.com/LordCasser/solaris-agent/go/v2", Version: "(devel)"},
		},
	}); got != "" {
		t.Fatalf("devel 应返回空字符串，实际 %q", got)
	}

	// go test 二进制默认不填充 BuildInfo.Deps，仅在有依赖信息时断言非空；正式编译产物由 debug.ReadBuildInfo 动态提供。
	ver := SolarisAgentVersion()
	if info, ok := debug.ReadBuildInfo(); ok && len(info.Deps) > 0 && ver == "" {
		t.Fatal("带 BuildInfo.Deps 的二进制应动态解析出 solaris-agent 版本号，实际为空")
	}
	hub := NewTelemetryHub()
	if snapVer := hub.Snapshot(true, nil).SolarisVersion; snapVer != ver {
		t.Fatalf("Snapshot 应透传 SolarisVersion=%q，实际 %q", ver, snapVer)
	}
}

func TestReadRedactedArtifactSlicePreventsOffsetBypass(t *testing.T) {
	raw := strings.Join([]string{
		"prefix line",
		"password=SuperSecretPassword999",
		"Authorization: Bearer Tok3n_AlphaBetaGamma123456",
		"-----BEGIN RSA PRIVATE KEY-----",
		"MIIEowIBAAKCAQEASECRETKEYBODYLINE1",
		"MIIEowIBAAKCAQEASECRETKEYBODYLINE2",
		"-----END RSA PRIVATE KEY-----",
		"tail line 中文结束",
	}, "\n")
	rawBytes := []byte(raw)
	reader := func(offset uint64, limit int) (*solarisagent.ArtifactSlice, error) {
		if offset >= uint64(len(rawBytes)) {
			return &solarisagent.ArtifactSlice{
				ArtifactRef: "art-1",
				SHA256:      "deadbeef",
				Kind:        "text",
				Offset:      uint64(len(rawBytes)),
				TotalBytes:  uint64(len(rawBytes)),
				Done:        true,
			}, nil
		}
		end := min(int(offset)+limit, len(rawBytes))
		return &solarisagent.ArtifactSlice{
			ArtifactRef: "art-1",
			SHA256:      "deadbeef",
			Kind:        "text",
			Bytes:       rawBytes[offset:end],
			Offset:      offset,
			TotalBytes:  uint64(len(rawBytes)),
			Done:        end >= len(rawBytes),
		}, nil
	}

	// 攻击者尝试把 offset 精确移到 "password=" 或 "Bearer " 之后、或截断在 PEM 内部，均不得泄露任何明文凭据。
	offsets := []uint64{
		0,
		uint64(strings.Index(raw, "SuperSecretPassword999")),
		uint64(strings.Index(raw, "Tok3n_AlphaBetaGamma123456")),
		uint64(strings.Index(raw, "MIIEowIBAAKCAQEASECRETKEYBODYLINE1")),
	}
	for _, off := range offsets {
		res, err := ReadRedactedArtifactSlice(reader, "sess-1", off, 32)
		if err != nil {
			t.Fatalf("offset=%d 读取失败: %v", off, err)
		}
		for _, leaked := range []string{"SuperSecretPassword999", "Tok3n_AlphaBetaGamma123456", "SECRETKEYBODYLINE"} {
			if strings.Contains(res.Content, leaked) {
				t.Fatalf("offset=%d 发生脱敏绕过，泄露敏感内容 %q: %q", off, leaked, res.Content)
			}
		}
	}

	// 截断未闭合的 PEM 私钥也必须脱敏
	truncatedPEM := "before\n-----BEGIN PRIVATE KEY-----\nRAW_PRIVATE_BODY_SHOULD_NOT_LEAK"
	got := RedactSecretText(truncatedPEM)
	if strings.Contains(got, "RAW_PRIVATE_BODY_SHOULD_NOT_LEAK") {
		t.Fatalf("未闭合 PEM 私钥未被脱敏: %q", got)
	}
}

// SDK 在子对话 turn_completed 之后才发 lifecycle=idle 的 conversation_state，
// 不能把已结束的子专家重建成幽灵子任务，多轮后也不能重复显示。
func TestTelemetryChildEndsAfterTurnAndIdleState(t *testing.T) {
	hub := NewTelemetryHub()
	tr := hub.BeginRun(TelemetryMeta{SessionID: "triage-child", Kind: "triage"})
	defer tr.End()
	for range 2 {
		tr.IngestWatchEvent(map[string]any{"type": solarisagent.WatchEventTypeTurnStarted, "conversationId": "w1", "profileKey": "xdr-triage-specialist"})
		tr.IngestWatchEvent(map[string]any{"type": solarisagent.WatchEventTypeConversationState, "conversationId": "w1", "lifecycle": "active"})
		if got := hub.Snapshot(true, nil).Runs[0].ActiveChildren; len(got) != 1 {
			t.Fatalf("运行中的子专家应恰好一条: %+v", got)
		}
		tr.IngestWatchEvent(map[string]any{"type": solarisagent.WatchEventTypeTurnCompleted, "conversationId": "w1"})
		tr.IngestWatchEvent(map[string]any{"type": solarisagent.WatchEventTypeConversationState, "conversationId": "w1", "lifecycle": "idle"})
		if got := hub.Snapshot(true, nil).Runs[0].ActiveChildren; len(got) != 0 {
			t.Fatalf("子专家结束后不应残留: %+v", got)
		}
	}
}

func TestHumanizeToolSummarySolarisBuiltins(t *testing.T) {
	cases := []struct {
		name string
		args map[string]any
		want string
	}{
		{
			name: "recall_context",
			args: map[string]any{"query": "横向移动 curl"},
			want: "检索压缩历史：横向移动 curl",
		},
		{
			name: "recall_context",
			args: map[string]any{"cursor": "rc1.abc"},
			want: "翻页检索压缩历史",
		},
		{
			name: "recall_context",
			args: map[string]any{"startUnitId": "u_1", "endUnitId": "u_4"},
			want: "展开压缩单元：u_1..u_4",
		},
		{
			name: "recall_context",
			args: map[string]any{"startUnitId": "u_2"},
			want: "展开压缩单元：u_2",
		},
		{
			name: "recall_context",
			args: map[string]any{"messageIndex": 7, "offset": 0},
			want: "读取历史消息切片",
		},
		{
			name: "search_tools",
			args: map[string]any{"names": []any{"sandbox_exec", "propose_close"}},
			want: "启用延迟工具：sandbox_exec, propose_close",
		},
		{
			name: "search_tools",
			args: map[string]any{"query": "suppress"},
			want: "检索可用工具：suppress",
		},
		{
			name: "search_skills",
			args: map[string]any{"query": "k8s"},
			want: "检索领域技能：k8s",
		},
		{
			name: "load_skill",
			args: map[string]any{"id": "domains/ops-remediation"},
			want: "加载领域技能：domains/ops-remediation",
		},
		{
			name: "read_artifact",
			args: map[string]any{"artifactRef": "art_123"},
			want: "分页读取工具产物",
		},
		{
			name: "ask_user",
			args: map[string]any{"question": "是否继续？"},
			want: "请求用户确认",
		},
	}
	for _, tc := range cases {
		if got := HumanizeToolSummary(tc.name, tc.args, nil); got != tc.want {
			t.Errorf("HumanizeToolSummary(%q, %v) = %q, want %q", tc.name, tc.args, got, tc.want)
		}
	}
}
