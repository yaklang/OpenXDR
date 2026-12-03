//go:build integration

package ingest

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"openxdr/server/ent/alert"
	"openxdr/server/internal/sigma"
)

// 启用时序规则时规则目录由时序快照求值，不经 Overlay.Evaluate：被禁用的内置规则照样不能单独出告警，
// 但它的命中仍然喂给时序规则
func TestDisabledBuiltinRuleUnderTemporalSnapshot(t *testing.T) {
	p, client, db := testProcessor(t)
	defer client.Close()
	defer db.Close()
	ctx := context.Background()
	store := temporalStoreFixture(t)
	overlay := &sigma.Overlay{Base: store}
	overlay.SetDisabled([]string{"base"})
	p.Temporal, p.Rules = store, overlay
	asset := client.Asset.Create().SetHostname("toggle").SetGroupID(uuid.New()).SaveX(ctx)
	ev := Envelope{Version: EnvelopeVersion, PartitionKey: asset.ID.String(), Timestamp: time.Now().UTC().Truncate(time.Microsecond), ClassUID: 1007, Source: "agent", AssetID: &asset.ID, Raw: json.RawMessage(`{"marker":"yes"}`)}
	for i := range 2 {
		ev.ID, ev.Timestamp = uuid.New(), ev.Timestamp.Add(time.Duration(i)*time.Second)
		if err := p.Process(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	if n := client.Alert.Query().Where(alert.RuleIDEQ("base")).CountX(ctx); n != 0 {
		t.Fatalf("被禁用的规则不应出告警: %d", n)
	}
	if n := client.Alert.Query().Where(alert.RuleIDEQ("burst")).CountX(ctx); n != 1 {
		t.Fatalf("时序规则仍应以它的命中为输入: %d", n)
	}
	overlay.SetDisabled(nil)
	ev.ID, ev.Timestamp = uuid.New(), ev.Timestamp.Add(2*time.Minute)
	if err := p.Process(ctx, ev); err != nil {
		t.Fatal(err)
	}
	if n := client.Alert.Query().Where(alert.RuleIDEQ("base")).CountX(ctx); n != 1 {
		t.Fatalf("重新启用后应出告警: %d", n)
	}
}
