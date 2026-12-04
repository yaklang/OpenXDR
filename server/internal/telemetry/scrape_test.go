package telemetry

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

func TestScrapedPipelineMetrics(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := New(reg)
	m.TemporalSkipped("late")
	m.TemporalSkipped("late")
	m.TemporalSkipped("missing_time")
	m.ArchiveFailOpen("lookup")
	m.ArchiveFailOpen("boundary")
	m.ArchiveFailOpen("lookup")
	m.Batch(2, 125*time.Millisecond)
	m.Batch(3, 375*time.Millisecond)
	m.SetQueueReplicasUnhealthy(4)
	m.SetQueueReplicasUnhealthy(1)
	rec := httptest.NewRecorder()
	Handler(reg).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("抓取返回 HTTP %d", rec.Code)
	}
	lines := strings.Split(rec.Body.String(), "\n")
	for _, tc := range []struct {
		name    string
		samples []string
	}{
		{"时序跳过原因独立累计", []string{`openxdr_temporal_skipped_total{reason="late"} 2`, `openxdr_temporal_skipped_total{reason="missing_time"} 1`}},
		{"归档判重阶段独立累计", []string{`openxdr_archive_dedup_failopen_total{stage="lookup"} 2`, `openxdr_archive_dedup_failopen_total{stage="boundary"} 1`}},
		{"批大小按事件数入桶", []string{`openxdr_event_batch_size_bucket{le="2"} 1`, `openxdr_event_batch_size_bucket{le="4"} 2`, "openxdr_event_batch_size_sum 5", "openxdr_event_batch_size_count 2"}},
		{"批耗时按秒累计", []string{"openxdr_event_batch_seconds_sum 0.5", "openxdr_event_batch_seconds_count 2"}},
		{"副本故障数可回落", []string{"openxdr_queue_replicas_unhealthy 1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, sample := range tc.samples {
				if !slices.Contains(lines, sample) {
					t.Errorf("抓取结果缺少 %q", sample)
				}
			}
		})
	}
	t.Run("不同注册表相互隔离", func(t *testing.T) {
		empty := httptest.NewRecorder()
		Handler(prometheus.NewRegistry()).ServeHTTP(empty, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		if empty.Code != http.StatusOK || strings.Contains(empty.Body.String(), "openxdr_") {
			t.Fatalf("空注册表输出 %d %s", empty.Code, empty.Body)
		}
	})
}
