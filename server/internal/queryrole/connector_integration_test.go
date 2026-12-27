//go:build integration

package queryrole

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/identity"
	"openxdr/server/internal/testdb"
)

// 没认出主机的连接器告警：只在自己那组的视图里，事件的组与告警对不上的不带出来，没有归属的谁也看不到
func TestViewsScopeUnownedConnectorAlerts(t *testing.T) {
	ctx, client := testdb.New(t)
	db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := identity.EnsureSchema(ctx, db); err != nil {
		t.Fatal(err)
	}
	a := client.Group.Create().SetName("a").SaveX(ctx)
	b := client.Group.Create().SetName("b").SaveX(ctx)
	now, integration := time.Now().UTC().Truncate(time.Microsecond), uuid.New()
	add := func(rule string, alertGroup *uuid.UUID, eventGroup uuid.UUID, ip string) {
		ev := client.Event.Create().SetTs(now).SetClassUID(2004).SetSource("connector").
			SetRaw(json.RawMessage(fmt.Sprintf(`{"metadata":{"group_id":%q},"src_endpoint":{"ip":%q},"evidences":[{"http_request":{"x_forwarded_for":[%q]}}]}`, eventGroup, ip, ip+"0"))).SaveX(ctx)
		inc := client.Incident.Create().SetTitle(rule).SetGraph(json.RawMessage(`{}`)).SaveX(ctx)
		client.Alert.Create().SetTs(now).SetRuleID(rule).SetSeverity(3).SetEventID(ev.ID).SetIncidentID(inc.ID).
			SetIntegrationID(integration).SetNillableGroupID(alertGroup).SaveX(ctx)
		client.IPInfo.Create().SetIP(ip).SaveX(ctx)
		client.IPInfo.Create().SetIP(ip + "0").SaveX(ctx)
	}
	add("a-own", &a.ID, a.ID, "203.0.113.1")
	add("a-mismatch", &a.ID, b.ID, "203.0.113.2")
	add("b-own", &b.ID, b.ID, "203.0.113.3")
	add("nobody", nil, a.ID, "203.0.113.4")

	p := &Provisioner{DB: db, Client: client, BaseDSN: os.Getenv("INTEGRATION_DATABASE_URL")}
	if err := p.Ensure(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Drop(ctx, a.ID) })
	schema, _ := names(a.ID)
	for query, want := range map[string]string{
		`SELECT string_agg(rule_id, ',' ORDER BY rule_id) FROM %s.alerts WHERE integration_id IS NOT NULL`: "a-mismatch,a-own",
		`SELECT string_agg(rule_id, ',' ORDER BY rule_id) FROM %s.alert_events`:                            "a-own",
		`SELECT string_agg(title, ',' ORDER BY title) FROM %s.incidents`:                                   "a-mismatch,a-own",
		`SELECT string_agg(ip, ',' ORDER BY ip) FROM %s.ip_infos`:                                          "203.0.113.1,203.0.113.10",
	} {
		var got sql.NullString
		if err := db.QueryRowContext(ctx, fmt.Sprintf(query, schema)).Scan(&got); err != nil || got.String != want {
			t.Errorf("%s\n得到 %q，应为 %q（%v）", query, got.String, want, err)
		}
	}
}
