//go:build integration

package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"openxdr/server/internal/testdb"
)

func TestNotifyWatchBacklog(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		configured, pending    bool
		failures               int
		lastWarningAge         time.Duration
		wantStatus, wantReason string
	}{
		{"未配置且有积压", false, true, 0, 0, "unconfigured", "未配置推送目标"},
		{"同一周期不重复提醒", false, true, 0, time.Minute, "", ""},
		{"下个周期仍可提醒", false, true, 0, WarnEvery + time.Second, "unconfigured", "未配置推送目标"},
		{"渠道健康时积压不触发", true, true, 0, 0, "", ""},
		{"偶发投递失败", true, true, FailingAfter - 1, 0, "", ""},
		{"连续失败报告脱敏原因", true, true, FailingAfter, 0, "failing", "投递超时"},
		{"失败但积压已清空", true, false, FailingAfter, 0, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, db := testdb.New(t)
			target := Target{}
			if tc.configured {
				target = Target{URL: "https://notify.example.test/hook", Format: "generic"}
			}
			n := &Notifier{DB: db, Settings: &Settings{DB: db, Default: target}}
			if tc.pending {
				oldIncident(ctx, t, db, "triaged", "malicious", 5)
			}
			for range tc.failures {
				n.Settings.Record(ctx, &url.Error{Op: "Post", URL: target.URL, Err: errors.New("投递超时")})
			}
			if tc.lastWarningAge > 0 {
				n.warned = time.Now().Add(-tc.lastWarningAge)
			}
			before := n.warned
			var log bytes.Buffer
			old := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&log, nil)))
			t.Cleanup(func() { slog.SetDefault(old) })
			n.watch(ctx)
			if tc.wantStatus == "" {
				if log.Len() != 0 || !n.warned.Equal(before) {
					t.Fatalf("应保持静默：%s", log.String())
				}
				return
			}
			var record struct {
				Level, Status, Reason        string
				Pending, ConsecutiveFailures int
			}
			if err := json.Unmarshal(log.Bytes(), &record); err != nil {
				t.Fatalf("告警日志 %q：%v", log.String(), err)
			}
			if record.Level != "WARN" || record.Status != tc.wantStatus || record.Reason != tc.wantReason || record.Pending != 1 || record.ConsecutiveFailures != tc.failures || !n.warned.After(before) {
				t.Fatalf("看门狗告警错误：%+v", record)
			}
		})
	}
}

func TestNotifierRunDeliversAfterTakeover(t *testing.T) {
	ctx, db := testdb.New(t)
	var received atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { received.Add(1); w.WriteHeader(http.StatusOK) }))
	t.Cleanup(hook.Close)
	settings := &Settings{DB: db, Default: Target{URL: hook.URL, Format: "generic"}}
	// 持久化启用时间早于事件。上一任 leader 的本地缓存则晚于事件。
	since := time.Now().Add(-2 * time.Hour)
	data, err := json.Marshal(since)
	if err != nil {
		t.Fatal(err)
	}
	db.Setting.Create().SetID(sinceKey).SetValue(data).ExecX(ctx)
	inc := oldIncident(ctx, t, db, "triaged", "malicious", 5)
	n := &Notifier{DB: db, Settings: settings, Interval: 20 * time.Millisecond, start: time.Now().Add(time.Hour)}
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	done := make(chan struct{})
	go func() { defer close(done); n.Run(runCtx) }()
	defer func() { cancel(); <-done }()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for db.Incident.GetX(ctx, inc.ID).NotifiedAt == nil {
		select {
		case <-runCtx.Done():
			t.Fatal("通知未在期限内落投递标记")
		case <-tick.C:
		}
	}
	cancel()
	<-done
	if received.Load() != 1 || !n.start.Equal(since) {
		t.Fatalf("接手后收到 %d 次，启用时间 %v，预期 %v", received.Load(), n.start, since)
	}
	if n.Client == nil || n.Client.Timeout <= 0 || n.Client.CheckRedirect == nil || !errors.Is(n.Client.CheckRedirect(nil, nil), http.ErrUseLastResponse) {
		t.Fatal("默认投递客户端应限时并拒绝跟随重定向")
	}
}

func TestNotifyWatchHealthReadFailure(t *testing.T) {
	ctx, db := testdb.New(t)
	n := &Notifier{DB: db, Settings: &Settings{DB: db}}
	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	down, cancel := context.WithCancel(ctx)
	cancel()
	n.watch(down)
	if !n.warned.IsZero() || !strings.Contains(log.String(), "通知健康检查失败") || strings.Contains(log.String(), "通知未送达") {
		t.Fatalf("读库中断错误地触发渠道告警：%s", log.String())
	}
}
