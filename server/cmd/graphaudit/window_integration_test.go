//go:build integration

package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"openxdr/server/internal/assetmap"
	"openxdr/server/internal/testdb"
)

func TestGraphAuditReportWindow(t *testing.T) {
	ctx, db := testdb.New(t)
	t.Setenv("DATABASE_URL", os.Getenv("INTEGRATION_DATABASE_URL"))
	host := db.Asset.Create().SetHostname("test-host").SetIPAddrs([]string{"192.0.2.1"}).SaveX(ctx)
	since := time.Now().UTC().Truncate(time.Hour)
	until := since.Add(time.Hour)
	for _, at := range []time.Time{since.Add(-time.Second), since, since.Add(time.Second), until} {
		db.Event.Create().SetAssetID(host.ID).SetSource("agent").SetClassUID(4001).SetTs(at).
			SetRaw(json.RawMessage(`{"src_endpoint":{"ip":"192.0.2.1","port":40000},"dst_endpoint":{"ip":"198.51.100.10","port":443},"process":{"name":"reporter"}}`)).ExecX(ctx)
	}
	args := []string{"-since", since.Format(time.RFC3339), "-until", until.Format(time.RFC3339)}
	raw, code := graphAuditCommand(t, append(args, "-max-events", "2")...)
	var report assetmap.GraphAudit
	if err := json.Unmarshal(raw, &report); err != nil || code != 0 {
		t.Fatalf("核对报告 %d：%s", code, raw)
	}
	if !report.Since.Equal(since) || !report.Until.Equal(until) || report.Events != 2 || report.Contributing != 2 || report.ObservedLinks != 1 || report.MissingLinks != 1 || len(report.Examples) != 1 || report.Examples[0].Observed != 2 || report.Examples[0].Stored != 0 {
		t.Fatalf("窗口内图谱差异错误：%s", raw)
	}
	for _, tc := range []struct {
		name    string
		flags   []string
		message string
	}{
		{"拒绝在主库执行备库核对", []string{"-replica-only"}, "实际连接的是主库"},
		{"超过事件上限", []string{"-max-events", "1"}, "超过 1 条事件上限"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, code := graphAuditCommand(t, append(args, tc.flags...)...)
			if code != 1 || !strings.Contains(string(raw), tc.message) {
				t.Fatalf("退出 %d：%s", code, raw)
			}
		})
	}
	if db.AssetLink.Query().CountX(ctx) != 0 || db.Event.Query().CountX(ctx) != 4 {
		t.Fatal("核对修改了图谱或原始事件")
	}
}
