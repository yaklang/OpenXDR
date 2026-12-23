//go:build integration

package triage

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/incident"
	"openxdr/server/internal/review"
	"openxdr/server/internal/testdb"
)

// 模型写不了也清不掉标记，大小写变体也不行
func TestExternalFieldIsPlatformOwned(t *testing.T) {
	for _, forged := range []string{`{"verdict":"benign","external_evidence":%v}`, `{"verdict":"benign","External_Evidence":%v}`} {
		clean, seen := &Engine{}, &Engine{}
		seen.noteExternal(true)
		seen.noteExternal(false)
		if review.ExternalVerdict(clean.withExternal(json.RawMessage(fmt.Sprintf(forged, true)))) {
			t.Errorf("模型自己写的标记应丢弃：%s", forged)
		}
		if !review.ExternalVerdict(seen.withExternal(json.RawMessage(fmt.Sprintf(forged, false)))) {
			t.Errorf("平台标记应覆盖模型写的：%s", forged)
		}
	}
}

// 每个能把连接器内容带给模型的出口都要记下；只有第一方内容时不记
func TestExternalSeenAtEveryOutlet(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	host := db.Asset.Create().SetHostname("web").SetGroupID(g.ID).SaveX(ctx)
	now := time.Now().UTC().Truncate(time.Microsecond)
	event := func(source string, class int, message string) *ent.Event {
		return db.Event.Create().SetTs(now).SetClassUID(class).SetSource(source).SetAssetID(host.ID).
			SetRaw(json.RawMessage(fmt.Sprintf(`{"message":%q}`, message))).SaveX(ctx)
	}
	own, ext := event("agent", 1007, "own-marker"), event("connector", 4001, "ext-marker")
	inc := db.Incident.Create().SetGraph(json.RawMessage(`{}`)).SaveX(ctx)
	db.Alert.Create().SetIncidentID(inc.ID).SetAssetID(host.ID).SetEventID(own.ID).SetTs(now).SetRuleID("r").SetSeverity(4).SaveX(ctx)

	tool := func(name, args string) func(*Engine) {
		return func(e *Engine) {
			if got := e.execTool(ctx, name, args); !strings.Contains(got, `"status":"ok"`) {
				t.Fatalf("%s 失败：%s", name, got)
			}
		}
	}
	build := func(e *Engine) {
		if _, err := e.buildContext(ctx, db.Incident.GetX(ctx, inc.ID)); err != nil {
			t.Fatal(err)
		}
	}
	check := func(name string, want bool, read func(*Engine)) {
		t.Helper()
		e := &Engine{DB: db, investigationID: inc.ID}
		read(e)
		if e.sawExternal() != want {
			t.Errorf("%s：标记 %v，应为 %v", name, !want, want)
		}
	}
	hostAlerts := tool("host_alerts", fmt.Sprintf(`{"asset_id":%q}`, host.ID))
	check("query_events 第一方", false, tool("query_events", `{"keyword":"own-marker","mode":"raw"}`))
	check("query_events", true, tool("query_events", `{"keyword":"ext-marker","mode":"raw"}`))
	check("query_event_raw 第一方", false, tool("query_event_raw", fmt.Sprintf(`{"event_id":%q}`, own.ID)))
	check("query_event_raw", true, tool("query_event_raw", fmt.Sprintf(`{"event_id":%q}`, ext.ID)))
	check("query_event_context", true, tool("query_event_context", fmt.Sprintf(`{"event_id":%q,"keyword":"ext-marker"}`, own.ID)))
	check("host_alerts 第一方", false, hostAlerts)
	check("上下文 第一方", false, build)

	// 同主机的人工结案：标题出自连接器告警
	old := db.Incident.Create().SetGraph(json.RawMessage(`{}`)).SetStatus("closed").SetResolvedBy("alice").SetResolvedAt(now).SetResolution("已处理").SaveX(ctx)
	db.Alert.Create().SetIncidentID(old.ID).SetAssetID(host.ID).SetTs(now).SetRuleID("ext:a:1").SetSeverity(3).SetIntegrationID(uuid.New()).SetGroupID(g.ID).SaveX(ctx)
	check("host_alerts", true, hostAlerts)
	check("历史结案", true, build)
	db.Incident.UpdateOne(old).SetStatus("open").ExecX(ctx)

	// 上次结论带标记，重研判会转述它
	db.Incident.UpdateOne(inc).SetAiVerdict(json.RawMessage(`{"verdict":"suspicious","summary":"s"}`)).ExecX(ctx)
	check("旧结论没有标记", false, build)
	db.Incident.UpdateOne(inc).SetAiVerdict(json.RawMessage(`{"verdict":"suspicious","summary":"s","external_evidence":true}`)).ExecX(ctx)
	check("旧结论有标记", true, build)
}

// 主研判没看到、深度增强才查到：落库结论补上标记；沿用这次增强的新结论也带着
func TestExternalMarkFollowsEnrichment(t *testing.T) {
	h := newEnrichmentHarness(t)
	h.queriesPerCall.Store(1)
	h.queryRounds.Store(1)
	h.noRevision.Store(true)
	h.db.Event.Create().SetTs(time.Now()).SetClassUID(4003).SetSource("connector").SetAssetID(h.host.ID).
		SetRaw(json.RawMessage(`{"query":{"hostname":"k1-0"}}`)).SaveX(h.ctx)
	marked := func() bool { return review.ExternalVerdict(h.db.Incident.GetX(h.ctx, h.inc.ID).AiVerdict) }
	h.engine.OnVerdict = func(_ context.Context, _ uuid.UUID, v json.RawMessage) {
		if review.ExternalVerdict(v) {
			t.Error("主研判没看过连接器内容，不该有标记")
		}
	}
	if h.round(t) == 0 || !marked() {
		t.Fatal("增强查到连接器事件后应打上标记")
	}
	// 去掉旧结论上的标记，确认沿用路径自己也会带过来
	h.db.Incident.Update().Where(incident.IDEQ(h.inc.ID)).SetAiVerdict(json.RawMessage(`{"verdict":"suspicious","summary":"s"}`)).ExecX(h.ctx)
	h.engine.OnVerdict = nil
	if calls := h.round(t); calls != 0 || !marked() {
		t.Fatalf("沿用增强结果时标记应跟着：模型调用 %d 次，标记 %v", calls, marked())
	}
}
