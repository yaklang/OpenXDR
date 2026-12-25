//go:build integration

package liveness

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent/alert"
	"openxdr/server/ent/asset"
	"openxdr/server/internal/sigma"
	"openxdr/server/internal/testdb"
	"openxdr/server/internal/triage"
)

// 失联只报一次，恢复报一次；没有 agent 的资产（syslog 来源）不参与；推送失败下轮重试。
func TestSilentAndRecovered(t *testing.T) {
	shanghai, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	prevTZ := triage.DisplayLocation
	triage.DisplayLocation = shanghai
	t.Cleanup(func() { triage.DisplayLocation = prevTZ })

	ctx, client := testdb.New(t)
	now := time.Date(2026, 12, 24, 2, 20, 0, 0, time.UTC)
	stale := now.Add(-20 * time.Minute)
	pve1, _ := client.Asset.Create().SetHostname("pve1").SetAgentID(uuid.New()).SetLastSeen(stale).Save(ctx)
	client.Asset.Create().SetHostname("pve2").SetAgentID(uuid.New()).SetLastSeen(now).SaveX(ctx)
	client.Asset.Create().SetHostname("syslog-only").SetLastSeen(stale).SaveX(ctx)

	var titles, bodies []string
	fail := true
	w := &Watcher{DB: client, SilentAfter: 10 * time.Minute, Notify: func(_ context.Context, title, body, path string) error {
		if fail {
			return context.DeadlineExceeded
		}
		titles, bodies = append(titles, title), append(bodies, body)
		return nil
	}}

	if err := w.sweep(ctx, now); err == nil {
		t.Fatal("推送失败应返回错误")
	}
	if got := client.Asset.GetX(ctx, pve1.ID); got.SilentSince != nil {
		t.Fatal("推送失败不应落失联标记")
	}

	fail = false
	for range 2 {
		if err := w.sweep(ctx, now); err != nil {
			t.Fatal(err)
		}
	}
	if len(titles) != 1 || titles[0] != "1 台主机失联" || !strings.Contains(bodies[0], "pve1") || !strings.Contains(bodies[0], "12-24 10:00 (UTC+08:00)") {
		t.Fatalf("应只报一次 pve1 失联并按显示时区展示最后心跳，实际 %v %v", titles, bodies)
	}

	client.Asset.UpdateOneID(pve1.ID).SetLastSeen(now.Add(time.Minute)).ExecX(ctx)
	if err := w.sweep(ctx, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if len(titles) != 2 || titles[1] != "1 台主机恢复" {
		t.Fatalf("应报一次恢复，实际 %v", titles)
	}
	if got := client.Asset.GetX(ctx, pve1.ID); got.SilentSince != nil {
		t.Fatal("恢复后应清掉失联标记")
	}
}

func TestParkedAndRetiredSkippedUntilUnparked(t *testing.T) {
	ctx, client := testdb.New(t)
	now := time.Now()
	stale := now.Add(-30 * time.Minute)
	parked := client.Asset.Create().
		SetHostname("TESTSRV").
		SetAgentID(uuid.New()).
		SetLastSeen(stale).
		SetParkedAt(now).
		SetParkedBy("admin").
		SetParkedReason("测试机平时关机保留").
		SaveX(ctx)
	client.Asset.Create().
		SetHostname("gym").
		SetAgentID(uuid.New()).
		SetLastSeen(stale).
		SetRetiredAt(now).
		SetRetiredBy("admin").
		SetRetiredReason("销毁").
		SaveX(ctx)

	var titles []string
	w := &Watcher{DB: client, SilentAfter: 10 * time.Minute, Notify: func(_ context.Context, title, _, _ string) error {
		titles = append(titles, title)
		return nil
	}}
	if err := w.sweep(ctx, now); err != nil {
		t.Fatal(err)
	}
	if len(titles) != 0 {
		t.Fatalf("停机保留与已退役资产不应触发失联通知：%v", titles)
	}
	if got := client.Asset.GetX(ctx, parked.ID); got.SilentSince != nil {
		t.Fatal("停机保留资产不应写入 silent_since")
	}

	// 取消停机保留后，失联检测恢复
	client.Asset.UpdateOneID(parked.ID).ClearParkedAt().ClearParkedBy().ClearParkedReason().ExecX(ctx)
	if err := w.sweep(ctx, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if len(titles) != 1 || titles[0] != "1 台主机失联" {
		t.Fatalf("取消停机保留后应恢复失联通知：%v", titles)
	}
}

// 失联时看最后一份快照里的停止告知：单独被停的出一条 4 级告警、通知写「被停止」，推送失败重试也不重复落告警；
// 主机关机的照常记失联、文案说关机、不告警；没有告知（或告知之后 agent 又起来过）的按普通失联。
func TestStoppedShutdownAndSilent(t *testing.T) {
	ctx, client := testdb.New(t)
	now := time.Now()
	stale := now.Add(-20 * time.Minute)
	health := func(stop string, received time.Time) json.RawMessage {
		return json.RawMessage(fmt.Sprintf(`{"bootId":"b","sequence":3,"receivedAt":%q,"stopping":%s}`, received.UTC().Format(time.RFC3339Nano), stop))
	}
	stop := func(shutdown bool) string {
		return fmt.Sprintf(`{"atUnixMs":%d,"signal":"SIGTERM","senderPid":1,"senderComm":"systemd","systemState":"running","shutdown":%t}`,
			stale.Add(-3*time.Hour).UnixMilli(), shutdown) // 主机时钟被调慢 3 小时：告警时间仍取服务端收到时刻
	}
	web := client.Asset.Create().SetHostname("web").SetAgentID(uuid.New()).SetLastSeen(stale).SetCollectorHealth(health(stop(false), stale)).SaveX(ctx)
	client.Asset.Create().SetHostname("db").SetAgentID(uuid.New()).SetLastSeen(stale).SetCollectorHealth(health(stop(true), stale)).SaveX(ctx)
	client.Asset.Create().SetHostname("cache").SetAgentID(uuid.New()).SetLastSeen(stale).
		SetCollectorHealth(json.RawMessage(fmt.Sprintf(`{"bootId":"b","sequence":3,"receivedAt":%q}`, stale.UTC().Format(time.RFC3339Nano)))).SaveX(ctx)
	// 停止告知之后指令通道又刷了 5 分钟心跳：告知已过时，按普通失联
	client.Asset.Create().SetHostname("relay").SetAgentID(uuid.New()).SetLastSeen(stale).
		SetCollectorHealth(health(stop(false), stale.Add(-5*time.Minute))).SaveX(ctx)

	got := map[string]string{}
	fail := true
	w := &Watcher{DB: client, SilentAfter: 10 * time.Minute, Notify: func(_ context.Context, title, body, _ string) error {
		if fail {
			return context.DeadlineExceeded
		}
		got[title] = body
		return nil
	}}
	if err := w.sweep(ctx, now); err == nil {
		t.Fatal("推送失败应返回错误")
	}
	fail = false
	for range 2 {
		if err := w.sweep(ctx, now); err != nil {
			t.Fatal(err)
		}
	}

	alerts := client.Alert.Query().Where(alert.RuleIDEQ(sigma.RuleAgentStopped)).AllX(ctx)
	if len(alerts) != 1 || *alerts[0].AssetID != web.ID || alerts[0].Severity != 4 || alerts[0].Ts.Sub(stale).Abs() > time.Millisecond {
		t.Fatalf("只给被单独停止的 web 落一条 4 级告警，时间取服务端收到停止告知的时刻：%+v", alerts)
	}
	for _, want := range []string{"SIGTERM", "systemd（pid 1）", "系统状态 running", "运维意图"} {
		if !strings.Contains(*alerts[0].Detail, want) {
			t.Fatalf("告警正文缺 %q：%s", want, *alerts[0].Detail)
		}
	}
	if n := client.Alert.Query().CountX(ctx); n != 1 {
		t.Fatalf("关机与普通失联不出告警，实际 %d 条", n)
	}
	stopped, silent := got["1 台主机 agent 被停止"], got["3 台主机失联"]
	if len(got) != 2 || !strings.Contains(stopped, "web：") || strings.Contains(stopped, "db") {
		t.Fatalf("被停止单独通知一次：%v", got)
	}
	if !strings.Contains(silent, "db：") || !strings.Contains(silent, "主机关机或重启") || !strings.Contains(silent, "cache：") ||
		!strings.Contains(silent, "relay：") || strings.Count(silent, "主机关机") != 1 {
		t.Fatalf("关机沿用失联通知并注明关机，其余按普通失联：%s", silent)
	}
	if n := client.Asset.Query().Where(asset.SilentSinceIsNil()).CountX(ctx); n != 0 {
		t.Fatalf("四台都应落失联标记，还剩 %d 台", n)
	}

	// 恢复上报：下一份快照不带告知，失联标记清掉；之后再停是另一次停止，另落一条
	later := now.Add(time.Minute)
	client.Asset.UpdateOneID(web.ID).SetLastSeen(later).SetCollectorHealth(json.RawMessage(`{"bootId":"c","sequence":1}`)).ExecX(ctx)
	if err := w.sweep(ctx, later); err != nil {
		t.Fatal(err)
	}
	if client.Asset.GetX(ctx, web.ID).SilentSince != nil {
		t.Fatal("恢复后应清掉失联标记")
	}
	again := later.Add(30 * time.Minute)
	stoppedAt := later.Add(time.Minute)
	client.Asset.UpdateOneID(web.ID).SetLastSeen(stoppedAt).SetCollectorHealth(json.RawMessage(fmt.Sprintf(
		`{"bootId":"c","sequence":2,"receivedAt":%q,"stopping":{"atUnixMs":%d,"signal":"SIGINT","senderPid":4242,"senderComm":"kill","systemState":"degraded","shutdown":false}}`,
		stoppedAt.UTC().Format(time.RFC3339Nano), stoppedAt.UnixMilli()))).ExecX(ctx)
	if err := w.sweep(ctx, again); err != nil {
		t.Fatal(err)
	}
	if n := client.Alert.Query().Where(alert.RuleIDEQ(sigma.RuleAgentStopped)).CountX(ctx); n != 2 {
		t.Fatalf("第二次停止应另落一条告警，实际 %d", n)
	}
}
