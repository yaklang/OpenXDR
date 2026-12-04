//go:build integration

package telemetry

import (
	"database/sql"
	"maps"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"openxdr/server/internal/testdb"
)

func TestIntegrationQueueSnapshot(t *testing.T) {
	ctx, client := testdb.New(t)
	db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// 临时表仅在本连接内可见，用来单独模拟尝试统计不可用。
	db.SetMaxOpenConns(1)
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(NewIntegrationQueue(db))
	gather := func() map[string]float64 {
		t.Helper()
		families, err := reg.Gather()
		if err != nil {
			t.Fatal(err)
		}
		values := map[string]float64{}
		for _, f := range families {
			if f.GetType() != dto.MetricType_GAUGE {
				t.Fatalf("队列快照不是 gauge: %s", f.GetName())
			}
			for _, m := range f.Metric {
				key := f.GetName()
				for _, label := range m.Label {
					key += "/" + label.GetName() + "=" + label.GetValue()
				}
				values[key] = m.GetGauge().GetValue()
			}
		}
		return values
	}
	const up = "openxdr_integration_metrics_up"
	const age = "openxdr_integration_oldest_pending_seconds"
	const deliveries = "openxdr_integration_deliveries/status="
	const attempts = "openxdr_integration_attempts_retained/result="
	if v := gather(); !maps.Equal(v, map[string]float64{up: 1, age: 0}) {
		t.Fatalf("空队列：%v", v)
	}
	var now time.Time
	if err := db.QueryRowContext(ctx, "SELECT now()").Scan(&now); err != nil {
		t.Fatal(err)
	}
	for _, d := range []struct {
		status string
		offset time.Duration
	}{
		{"dead", -48 * time.Hour}, {"sending", -6 * time.Hour}, {"pending", -2 * time.Hour}, {"pending", -time.Hour},
	} {
		id := client.IntegrationDelivery.Create().SetSubscriptionID(uuid.New()).SetEventID(uuid.New()).SetTargetURL("https://example.test/events").SetTargetVersion(1).SetSecret([]byte("fixture")).SetKeyID("test").SetStatus(d.status).SetCreatedAt(now.Add(d.offset)).SaveX(ctx).ID
		if d.status != "pending" {
			continue
		}
		client.IntegrationAttempt.Create().SetDeliveryID(id).SetStartedAt(now).SetEndedAt(now).SetResult("retry").SetLeaseGeneration(1).ExecX(ctx)
	}
	values := gather()
	var after time.Time
	if err := db.QueryRowContext(ctx, "SELECT now()").Scan(&after); err != nil {
		t.Fatal(err)
	}
	if wait := values[age]; wait < (6*time.Hour).Seconds() || wait > after.Sub(now.Add(-6*time.Hour)).Seconds()+0.000001 {
		t.Fatalf("最老在途记录的等待时间 %f", wait)
	}
	delete(values, age)
	if !maps.Equal(values, map[string]float64{up: 1, deliveries + "pending": 2, deliveries + "sending": 1, deliveries + "dead": 1, attempts + "retry": 2}) {
		t.Fatalf("按状态与结果统计错误：%v", values)
	}
	client.IntegrationDelivery.Update().SetCreatedAt(now.Add(24 * time.Hour)).ExecX(ctx)
	if v := gather(); v[up] != 1 || v[age] != 0 {
		t.Fatalf("将来时间应产生零等待：%v", v)
	}
	if _, err := db.ExecContext(ctx, "CREATE TEMP TABLE integration_attempts (unexpected integer)"); err != nil {
		t.Fatal(err)
	}
	if v := gather(); !maps.Equal(v, map[string]float64{up: 0, age: 0, deliveries + "dead": 1, deliveries + "pending": 2, deliveries + "sending": 1}) {
		t.Fatalf("部分查询失败的快照：%v", v)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if v := gather(); !maps.Equal(v, map[string]float64{up: 0}) {
		t.Fatalf("断开连接后仍发布队列数据：%v", v)
	}
}
