//go:build integration

package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/internal/connector"
	"openxdr/server/internal/correlate"
	"openxdr/server/internal/ingest"
	"openxdr/server/internal/intel"
	"openxdr/server/internal/response"
	"openxdr/server/internal/sigma"
	"openxdr/server/internal/suppress"
	"openxdr/server/internal/testdb"
	"openxdr/server/internal/triage"
)

// 没认出主机的第三方检测从报文走到控制台：解析 → 入库 → 关联 → 研判 → 本组成员可见、组外不可见
func TestConnectorFindingEndToEnd(t *testing.T) {
	ctx, client := testdb.New(t)
	db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := ingest.EnsureSchema(ctx, db); err != nil {
		t.Fatal(err)
	}
	gA := client.Group.Create().SetName("A").SaveX(ctx)
	gB := client.Group.Create().SetName("B").SaveX(ctx)
	origin := connector.Origin{IntegrationID: uuid.New(), GroupID: gA.ID, Received: time.Now().UTC().Truncate(time.Millisecond)}
	line := fmt.Sprintf(`{"metadata":{"uid":"e2e-1","version":"1.10.0","product":{"name":"example"}},"time":%d,"class_uid":2004,"category_uid":2,"activity_id":1,"type_uid":200401,"severity_id":4,"is_alert":true,"finding_info":{"uid":"f-1","title":"云控制台异常登录","analytic":{"uid":"login-anomaly"}}}`, origin.Received.UnixMilli())
	events, bad, err := connector.ParseBatch([]byte(line), origin.Received)
	if err != nil || len(bad) != 0 || len(events) != 1 {
		t.Fatalf("解析失败：%v %v", bad, err)
	}
	rules := &sigma.Engine{}
	p := &ingest.Processor{DB: db, Rules: rules, Suppress: suppress.New(client, 0), Intel: intel.New(client, 0), DedupWindow: time.Minute}
	if err := p.ProcessBatch(ctx, []ingest.Envelope{ingest.ConnectorEnvelope(origin, events[0])}); err != nil {
		t.Fatal(err)
	}
	if al := client.Alert.Query().OnlyX(ctx); al.AssetID != nil || al.GroupID == nil || *al.GroupID != gA.ID {
		t.Fatalf("告警归属错误：%+v", al)
	}

	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"finish_reason": "stop", "message": triage.Message{Role: "assistant",
			Content: `{"verdict":"suspicious","confidence":60,"summary":"来源待核实","action_codes":["monitor"],"external_evidence":false}`}}}})
	}))
	t.Cleanup(llm.Close)
	runCtx, stop := context.WithTimeout(ctx, 30*time.Second)
	done := make(chan struct{}, 2)
	go func() {
		(&correlate.Engine{DB: client, Rules: rules, Interval: 50 * time.Millisecond, Window: 5 * time.Minute, MaxGraphNodes: 50}).Run(runCtx)
		done <- struct{}{}
	}()
	go func() {
		(&triage.Engine{DB: client, LLM: triage.NewLLM(llm.URL, "test", "", 5*time.Second), Interval: 50 * time.Millisecond}).Run(runCtx)
		done <- struct{}{}
	}()
	var inc *ent.Incident
	for runCtx.Err() == nil && (inc == nil || inc.Status != "triaged") {
		time.Sleep(50 * time.Millisecond)
		inc, _ = client.Incident.Query().First(ctx)
	}
	stop()
	<-done
	<-done
	if inc == nil || inc.Status != "triaged" {
		t.Fatalf("未完成关联与研判：%+v", inc)
	}
	var verdict struct {
		External bool `json:"external_evidence"`
	}
	if json.Unmarshal(inc.AiVerdict, &verdict) != nil || !verdict.External {
		t.Fatalf("结论应带平台标记：%s", inc.AiVerdict)
	}

	h := Handler(client, db, rules, response.NewHub(client, false), suppress.New(client, time.Hour), intel.New(client, time.Hour), nil)
	for name, group := range map[string]*ent.Group{"alice": gA, "bob": gB} {
		u := client.User.Create().SetUsername(name).SetPasswordHash("x").SetRole("analyst").SaveX(ctx)
		client.GroupMember.Create().SetGroupID(group.ID).SetUserID(u.ID).SetRole("viewer").SaveX(ctx)
		ts := httptest.NewServer(as(u, h))
		t.Cleanup(ts.Close)
		resp, raw := get(t, ts, "/api/incidents")
		if resp.StatusCode != 200 || strings.Contains(string(raw), "云控制台异常登录") != (group == gA) {
			t.Errorf("%s 看到的列表 %d：%s", name, resp.StatusCode, raw)
		}
		resp, raw = get(t, ts, "/api/incidents/groups?status=unresolved")
		if resp.StatusCode != 200 || strings.Contains(string(raw), `"ruleTitle":"云控制台异常登录`) != (group == gA) {
			t.Errorf("%s 看到的归并视图 %d：%s", name, resp.StatusCode, raw)
		}
	}
}
