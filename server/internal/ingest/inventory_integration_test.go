//go:build integration

package ingest

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent/alert"
)

// 邻居表里有个恶意地址，不等于主机连过它：清单不出情报告警，真连上去的才出
func TestNeighborsDoNotMatchIntel(t *testing.T) {
	p, client, _ := testProcessor(t)
	ctx := context.Background()
	client.Intel.Delete().ExecX(ctx) // 夹具首次建库不清情报表
	client.Intel.Create().SetKind("ip").SetValue("203.0.113.77").SetSource("manual").SetSeverity(5).ExecX(ctx)
	p.Intel.Reload(ctx)
	host := client.Asset.Create().SetHostname("edge").SaveX(ctx)
	send := func(class int, raw string) int {
		if err := p.Process(ctx, Envelope{Version: EnvelopeVersion, ID: uuid.New(), PartitionKey: host.ID.String(), Timestamp: time.Now(), ClassUID: class, Source: "agent", AssetID: &host.ID, AssetOS: "linux", Raw: json.RawMessage(raw)}); err != nil {
			t.Fatal(err)
		}
		return client.Alert.Query().Where(alert.RuleIDHasPrefix("intel:")).CountX(ctx)
	}
	if n := send(5001, `{"device":{"listening":[],"network":{"interfaces":[],"guests":[],"neighbors":[{"ip":"203.0.113.77","mac":"00:d0:b4:00:00:01"}]}}}`); n != 0 {
		t.Fatalf("只在邻居表里的地址不该告警，得到 %d 条", n)
	}
	if n := send(4001, `{"src_endpoint":{"ip":"203.0.113.10"},"dst_endpoint":{"ip":"203.0.113.77","port":443}}`); n != 1 {
		t.Fatalf("真连过的应告警一次，得到 %d 条", n)
	}
}
