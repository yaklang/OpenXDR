//go:build integration

package assetmap

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/testdb"
)

// 连接器流量与告警的对端不花情报额度；也不能给别的组的资产建依赖边，自己组的照常
func TestConnectorTrafficStaysInItsGroup(t *testing.T) {
	ctx, client := testdb.New(t)
	db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	mine, theirs := client.Group.Create().SetName("mine").SaveX(ctx), client.Group.Create().SetName("theirs").SaveX(ctx)
	web := client.Asset.Create().SetHostname("web").SetIPAddrs([]string{"10.0.0.1"}).SetGroupID(mine.ID).SaveX(ctx)
	client.Asset.Create().SetHostname("db").SetIPAddrs([]string{"10.0.0.2"}).SetGroupID(mine.ID).ExecX(ctx)
	client.Asset.Create().SetHostname("other").SetIPAddrs([]string{"10.0.0.3"}).SetGroupID(theirs.ID).ExecX(ctx)
	now := time.Now()
	flow := func(source, src, dst, role string) uuid.UUID {
		return client.Event.Create().SetTs(now.Add(-time.Minute)).SetClassUID(classNetwork).SetSource(source).SetAssetID(web.ID).
			SetRaw(json.RawMessage(fmt.Sprintf(`{"metadata":{"asset_role":%q},"src_endpoint":{"ip":%q,"port":40000},"dst_endpoint":{"ip":%q,"port":443}}`, role, src, dst))).SaveX(ctx).ID
	}
	flow("connector", "10.0.0.1", "10.0.0.2", "source")
	flow("connector", "10.0.0.1", "10.0.0.3", "source")
	flow("connector", "10.0.0.3", "10.0.0.1", "destination")
	hit := flow("connector", "10.0.0.1", "203.0.113.10", "source")
	client.Alert.Create().SetTs(now).SetRuleID("intel:ip:203.0.113.10").SetSeverity(4).SetAssetID(web.ID).SetEventID(hit).SetIntegrationID(uuid.New()).ExecX(ctx)
	flow("agent", "10.0.0.1", "203.0.113.20", "")
	e := &Engine{DB: client, SQL: db, Interval: time.Second}
	e.cursor, e.cursorID = e.loadCursor(ctx)
	if _, err := e.batch(ctx); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, l := range client.AssetLink.Query().AllX(ctx) {
		got[l.SrcIP+">"+l.DstIP] = true
	}
	for pair, want := range map[string]bool{"10.0.0.1>10.0.0.2": true, "10.0.0.1>10.0.0.3": false, "10.0.0.3>10.0.0.1": false, "10.0.0.1>203.0.113.10": true, "10.0.0.1>203.0.113.20": true} {
		if got[pair] != want {
			t.Errorf("%s 应为 %v：%v", pair, want, got)
		}
	}
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		_, _ = w.Write([]byte(`{"data":{"attributes":{}}}`))
	}))
	defer srv.Close()
	enricher := &Enricher{DB: client, VTKey: "k", VTPerMin: 9, VTPerDay: 500, TTL: time.Hour, VTBase: srv.URL, HTTP: srv.Client()}
	if err := enricher.round(ctx, now); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || asked[0] != "/api/v3/ip_addresses/203.0.113.20" {
		t.Errorf("只应查第一方看到的对端：%v", asked)
	}
}
