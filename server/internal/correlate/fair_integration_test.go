//go:build integration

package correlate

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

// 连接器积压再多，第一方告警也在当轮归并
func TestConnectorBacklogDoesNotDelayOwnAlerts(t *testing.T) {
	f := newConnectorFixture(t)
	integration, group := uuid.New(), uuid.New()
	for range 500 {
		f.add(integration, group, nil, "s", "ext:a:1", "", 24*time.Hour)
	}
	host := f.db.Asset.Create().SetHostname("web").SaveX(f.ctx)
	own := f.db.Alert.Create().SetTs(f.now.Add(-time.Minute)).SetRuleID("own").SetSeverity(4).SetAssetID(host.ID).SaveX(f.ctx)
	f.run()
	if f.db.Alert.GetX(f.ctx, own.ID).IncidentID == nil {
		t.Fatal("第一方告警被连接器积压挡在后面")
	}
}
