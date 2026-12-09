//go:build integration

package agentchat

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/response"
	"openxdr/server/internal/testdb"
)

// flakyQuery 模拟 Provisioner.URL 查库结果前后不一致：按序列逐次返回，用尽后一直返回最后一个。
// 这正是缺陷 A 的成因——URL 每次都要查组库身份，两次独立的读可能给出相反结果。
type flakyQuery struct {
	dsns []string
	read int
}

func (f *flakyQuery) URL(_ context.Context, _ uuid.UUID) string {
	dsn := f.dsns[min(f.read, len(f.dsns)-1)]
	f.read++
	return dsn
}

// request() 组装的提示与同一份 Tools 必须就 query 是否存在取得一致：queryURL 每次都要查库，
// 分两次读就可能第一次非空、第二次为空，于是提示建议「改用 query」而工具表里没有 query，
// 正好把模型指向一个不存在的工具。这里让两次读给出相反结果，断言提示与工具表严格对应。
func TestRequestCapabilityHintMatchesTools(t *testing.T) {
	ctx, db := testdb.New(t)
	group := db.Group.Create().SetName("g").SaveX(ctx)
	session := db.AgentSession.Create().SetKind("chat").SetGroupID(group.ID).SetInitiator("a").SetModel("test").SetStatus("idle").SetTitle("").SaveX(ctx)
	const dsn = "postgres://role:pw@localhost:5432/db?sslmode=disable"
	for _, tc := range []struct {
		name string
		dsns []string
		// query 只由第一次读决定：一次 request 只该读一次身份，后续序列读不到
		query bool
	}{
		{"先非空后为空", []string{dsn, ""}, true},
		{"先空后非空", []string{"", dsn}, false},
		{"始终非空", []string{dsn}, true},
		{"始终为空", []string{""}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := &flakyQuery{dsns: tc.dsns}
			s := &Service{DB: db, Query: q, Gate: &commandgate.Gate{Hub: &response.Hub{Enabled: false}}}
			r, err := s.request(ctx, session, "检查", nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := hasQueryTool(r.Tools); got != tc.query {
				t.Fatalf("工具表里 query 应为 %v", tc.query)
			}
			// 提示提到 query 当且仅当工具表里真有 query
			if mentions := mentionsQueryTool(r.SystemPrompt); mentions != tc.query {
				t.Errorf("提示提到 query=%v，工具表里有 query=%v，两者不一致", mentions, tc.query)
			}
			// 提示必须始终说清 exec 不可用
			if !mentionsExecUnavailable(r.SystemPrompt) {
				t.Errorf("响应开关关闭时提示没说 exec 不可用：%s", r.SystemPrompt)
			}
			// 同一次 request 只该读一次身份：多读一次就有机会给出不一致的答案
			if q.read != 1 {
				t.Errorf("queryURL 应在一次 request 内只读 %d 次，实际 %d 次", 1, q.read)
			}
		})
	}
}

// 响应开关打开时不追加任何能力提示，也不带收尾说明。
func TestRequestNoCapabilityHintWhenEnabled(t *testing.T) {
	ctx, db := testdb.New(t)
	group := db.Group.Create().SetName("g").SaveX(ctx)
	session := db.AgentSession.Create().SetKind("chat").SetGroupID(group.ID).SetInitiator("a").SetModel("test").SetStatus("idle").SetTitle("").SaveX(ctx)
	dsn := "postgres://role:pw@localhost:5432/db?sslmode=disable"
	s := &Service{DB: db, Query: &flakyQuery{dsns: []string{dsn}}, Gate: &commandgate.Gate{Hub: &response.Hub{Enabled: true}}}
	r, err := s.request(ctx, session, "检查", nil)
	if err != nil {
		t.Fatal(err)
	}
	if mentionsExecUnavailable(r.SystemPrompt) {
		t.Errorf("exec 可用时不该出现不可用提示：%s", r.SystemPrompt)
	}
	if strings.Contains(r.SystemPrompt, reportOnlyInstruction("chat")) || strings.Contains(r.SystemPrompt, reportOnlyInstruction("task")) {
		t.Errorf("正常轮次不该带收尾提示：%s", r.SystemPrompt)
	}
}

// 沙箱分支同样要就 query 保持一致：它走的是另一条拼装路径，提示里不带能力说明，
// 但工具表仍由 tools() 决定，这里确认沙箱分支没有引入不一致。
func TestSandboxRequestKeepsToolsConsistent(t *testing.T) {
	ctx, db := testdb.New(t)
	group := db.Group.Create().SetName("g").SaveX(ctx)
	session := db.AgentSession.Create().SetKind("chat").SetGroupID(group.ID).SetInitiator("a").SetModel("test").SetStatus("idle").SetTitle("").SaveX(ctx)
	// Sandboxed 只在旧 Runtime 兼容模式下生效（useSolaris 为 false）
	s := &Service{DB: db, Query: &flakyQuery{dsns: []string{""}}, Sandboxed: true, Gate: &commandgate.Gate{Hub: &response.Hub{Enabled: false}}}
	r, err := s.request(ctx, session, "检查", nil)
	if err != nil {
		t.Fatal(err)
	}
	if hasQueryTool(r.Tools) {
		t.Errorf("组未开通只读身份时沙箱分支也不该有 query 工具")
	}
}
