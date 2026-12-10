package agentchat

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	solarisagent "github.com/LordCasser/solaris-agent/go"
	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/aiskills"
	"openxdr/server/internal/piruntime"
)

func TestAgentChatGroupPolicyIsolationAndDeterministicSkillPinning(t *testing.T) {
	groupA := uuid.New()
	groupB := uuid.New()

	// 准备真实 Solaris SkillLoader 加载内置 L2 domains/ops-remediation
	skillsDir := t.TempDir()
	for _, seed := range aiskills.BuiltinSkills() {
		dir := filepath.Join(skillsDir, filepath.FromSlash(seed.SkillID))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		content := aiskills.EnsureFrontmatter(seed.SkillID, seed.Name, seed.Description, seed.WhenToUse, seed.Markdown)
		if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	loader, err := solarisagent.CreateSkillLoader(solarisagent.SkillLoaderOptions{
		Roots: []string{skillsDir},
		DiscoverOptions: solarisagent.DiscoverSkillsOptions{
			IDStrategy:  solarisagent.SkillIDStrategyRelativePath,
			Validation:  solarisagent.SkillValidationLenient,
			OnDuplicate: solarisagent.SkillDuplicateLastWins,
		},
	})
	if err != nil {
		t.Fatalf("CreateSkillLoader: %v", err)
	}
	defer func() { _ = loader.Close(t.Context()) }()

	var mu sync.Mutex
	var sysPrompts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var raw struct {
			Messages []struct {
				Role    string `json:"role"`
				Content any    `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var sb strings.Builder
		for _, m := range raw.Messages {
			if m.Role == "system" || m.Role == "developer" {
				if s, ok := m.Content.(string); ok {
					sb.WriteString(s)
					sb.WriteByte('\n')
				}
			}
		}
		mu.Lock()
		sysPrompts = append(sysPrompts, sb.String())
		mu.Unlock()
		writeChatSSE(w, "已完成核查。", nil, "stop", 120, 15, 0, 0)
	}))
	defer srv.Close()

	rt, err := airuntime.New(airuntime.Options{
		DataDir: t.TempDir(),
		NodeID:  "node-a",
		Config: func(context.Context) airuntime.Config {
			return airuntime.Config{
				BaseURL:  srv.URL,
				PiModel:  "chat-skill",
				APIKey:   "sk-skill",
				Protocol: airuntime.ProtocolChatCompletions,
			}
		},
		SkillLoader: loader,
	})
	if err != nil {
		t.Fatalf("airuntime.New: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	svc := &Service{
		AIRuntime: rt,
		GroupPolicy: func(gid uuid.UUID) string {
			if gid == groupA {
				return "GROUP_A_ONLY_SENTINEL_RULE"
			}
			return ""
		},
	}

	if got := svc.groupPolicyFor(groupA); got != "GROUP_A_ONLY_SENTINEL_RULE" {
		t.Fatalf("groupA policy mismatch: %q", got)
	}
	if got := svc.groupPolicyFor(groupB); got != "" {
		t.Fatalf("groupB must not receive groupA policy: %q", got)
	}

	// 验证 ops-followup 任务自动确定性钉选 domains/ops-remediation
	taskTitle := "运维待办自动跟进（ops-followup）"
	sessA := &ent.AgentSession{
		ID:        uuid.New(),
		Kind:      "task",
		GroupID:   groupA,
		Initiator: "system",
		Model:     "chat-skill",
		Title:     &taskTitle,
		Subjects:  []string{"finding:" + uuid.NewString()},
		Status:    "running",
	}
	if pinned := selectPinnedSkillsForSession(sessA); !slices.Equal(pinned, []string{"domains/ops-remediation"}) {
		t.Fatalf("ops-followup 应钉选 domains/ops-remediation，实际 %v", pinned)
	}

	var seq int
	_, err = svc.runWithSolaris(t.Context(), sessA, piruntime.Request{
		Model:        "chat-skill",
		SystemPrompt: "基础提示。\n" + svc.groupPolicyFor(groupA),
		Prompt:       "检查待办",
		Tools:        []piruntime.Tool{{Name: "report"}},
	}, func(context.Context, string, json.RawMessage) (string, error) {
		return `{}`, nil
	}, func(context.Context, piruntime.Event) error { return nil }, &seq)
	if err != nil {
		t.Fatalf("runWithSolaris A: %v", err)
	}

	// 验证 Solaris 会话中已确定性加载 domains/ops-remediation（无需模型首拍 search_skills）
	opened, err := rt.Accessor().OpenSession(t.Context(), solarisChatSessionID(sessA.ID), solarisagent.OpenSessionOptions{})
	if err != nil {
		t.Fatalf("OpenSession A: %v", err)
	}
	defer func() { _ = opened.Close(context.Background()) }()
	conv, err := opened.Conversation(solarisagent.RootConversationID)
	if err != nil {
		t.Fatalf("Conversation: %v", err)
	}
	snap, err := conv.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	ab, _ := snap["activeBinding"].(map[string]any)
	rawLoaded, _ := ab["loadedSkills"].([]any)
	var loaded []string
	for _, item := range rawLoaded {
		if s, ok := item.(string); ok {
			loaded = append(loaded, s)
		}
	}
	if !slices.Contains(loaded, "domains/ops-remediation") {
		t.Fatalf("Solaris 会话未确定性钉选 domains/ops-remediation，实际 loadedSkills=%v", loaded)
	}

	// 验证 Group B 会话绝不包含 Group A 策略文本
	sessB := &ent.AgentSession{
		ID:        uuid.New(),
		Kind:      "chat",
		GroupID:   groupB,
		Initiator: "alice",
		Model:     "chat-skill",
		Status:    "running",
	}
	_, err = svc.runWithSolaris(t.Context(), sessB, piruntime.Request{
		Model:        "chat-skill",
		SystemPrompt: "基础提示。" + svc.groupPolicyFor(groupB),
		Prompt:       "你好",
		Tools:        []piruntime.Tool{{Name: "memories"}},
	}, func(context.Context, string, json.RawMessage) (string, error) {
		return `{}`, nil
	}, func(context.Context, piruntime.Event) error { return nil }, &seq)
	if err != nil {
		t.Fatalf("runWithSolaris B: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(sysPrompts) != 2 {
		t.Fatalf("期望 2 次模型请求，实际 %d", len(sysPrompts))
	}
	if !strings.Contains(sysPrompts[0], "GROUP_A_ONLY_SENTINEL_RULE") {
		t.Errorf("Group A 请求未包含其专属 L1' 策略")
	}
	if !strings.Contains(sysPrompts[0], "运维待办与主机健康排查手册") {
		t.Errorf("Group A ops-followup 会话未注入钉选的 domains/ops-remediation 正文")
	}
	if strings.Contains(sysPrompts[1], "GROUP_A_ONLY_SENTINEL_RULE") {
		t.Errorf("Group B 请求泄露了 Group A 策略！")
	}
}
