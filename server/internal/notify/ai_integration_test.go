//go:build integration

package notify

import (
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/testdb"
)

func alertDB(t *testing.T) *sql.DB {
	db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestAIAlertDelivery(t *testing.T) {
	ctx, client := testdb.New(t)
	db := alertDB(t)
	var mu sync.Mutex
	var bodies, keys []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		keys = append(keys, r.Header.Get("Idempotency-Key"))
		if len(keys) == 1 {
			w.WriteHeader(503)
		}
	}))
	defer srv.Close()
	hook := &Webhook{Settings: &Settings{DB: client, Default: Target{URL: srv.URL, LinkBase: "http://console"}}}
	now := time.Now()
	a := NewAIAlerts(db)
	check := func(err error) {
		if err != nil {
			t.Error(err)
		}
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() { check(NewAIAlerts(db).observe(ctx, airuntime.PlatformModels, airuntime.QuotaExhausted, now)) })
	}
	wg.Wait()
	if err := a.flush(ctx, hook, now); err == nil {
		t.Fatal("拒收不能当作成功")
	}
	check(a.observe(ctx, airuntime.AssistantModels, 0, now.Add(time.Hour)))
	for range 2 {
		wg.Go(func() { check(NewAIAlerts(db).flush(ctx, hook, now)) })
	}
	wg.Wait()
	check(a.observe(ctx, airuntime.PlatformModels, airuntime.InvalidKey, now.Add(2*time.Hour)))
	check(a.observe(ctx, airuntime.AssistantModels, airuntime.InvalidKey, now.Add(3*time.Hour)))
	check(a.observe(ctx, airuntime.AssistantModels, 0, now.Add(4*time.Hour)))
	check(NewAIAlerts(db).observe(ctx, airuntime.PlatformModels, 0, now.Add(9*time.Hour)))
	check(a.flush(ctx, hook, now))
	check(NewAIAlerts(db).flush(ctx, hook, now))
	mu.Lock()
	defer mu.Unlock()
	if len(keys) != 3 || keys[0] == "" || keys[0] != keys[1] || keys[1] == keys[2] || !strings.Contains(bodies[1], "余额") || !strings.Contains(bodies[1], "settings?tab=ai") || !strings.Contains(bodies[2], "9h") {
		t.Fatalf("重复或遗漏: %v %v", keys, bodies)
	}
}

func TestAIUsageSpike(t *testing.T) {
	ctx, client := testdb.New(t)
	db := alertDB(t)
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
	}))
	defer srv.Close()
	hook := &Webhook{Settings: &Settings{DB: client, Default: Target{URL: srv.URL}}}
	zone, _ := time.LoadLocation("Asia/Shanghai")
	now := time.Date(2026, 12, 16, 1, 0, 0, 0, zone)
	add := func(day int, f string, n int) {
		client.AIUsage.Create().SetTs(now.AddDate(0, 0, day)).SetFeature(f).SetModel("m").SetInput(n + 1000).SetCacheRead(1000).SetOutput(0).ExecX(ctx)
	}
	for i, n := range []int{46000000, 28000000, 21000000, 20000000, 32000000, 28000000} {
		add(i-6, "triage", n)
	}
	add(0, "task", 500000000)
	add(0, "triage", 80000000)
	g := client.Group.Create().SetName("g").SaveX(ctx)
	s := client.AgentSession.Create().SetGroupID(g.ID).SetModel("m").SetInitiator("system").SetKind("task").SaveX(ctx)
	id := uuid.Must(uuid.NewV7())
	binary.BigEndian.PutUint64(id[:8], uint64(now.UnixMilli())<<16|0x7000)
	client.SessionMessage.Create().SetID(id).SetSessionID(s.ID).SetSeq(1).SetCreatedAt(now).SetRole("assistant").SetContent(json.RawMessage(`{"usage":{"input":43000000,"cacheRead":11000000,"output":500000,"reasoning":100000}}`)).ExecX(ctx)
	check := func(day, multiple, floor int) {
		a := NewAIAlerts(db)
		if err := a.checkUsage(ctx, now.AddDate(0, 0, day), multiple, floor); err != nil {
			t.Fatal(err)
		}
		if err := a.flush(ctx, hook, now.AddDate(0, 0, day)); err != nil {
			t.Fatal(err)
		}
	}
	check(0, 0, 1)
	check(0, 3, 150000000)
	check(0, 5, 1)
	if len(bodies) != 0 {
		t.Fatal("关闭、未达倍数或未达下限时误报")
	}
	for i, n := range []int{0, 105000000, 27000000, 23000000, 31000000, 25000000} {
		add(i, "triage", n)
		check(i, 3, 50000000)
		check(i, 3, 50000000)
	}
	// 渠道故障下过期的用量提醒不应挤到第二天。
	add(6, "triage", 150000000)
	a := NewAIAlerts(db)
	if err := a.checkUsage(ctx, now.AddDate(0, 0, 6), 3, 50000000); err != nil {
		t.Fatal(err)
	}
	if err := a.flush(ctx, hook, now.AddDate(0, 0, 7)); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 2 || !strings.Contains(bodies[0], "112500000") || !strings.Contains(bodies[0], "71.1%") || !strings.Contains(bodies[0], "研判") || !strings.Contains(bodies[1], "12-17") {
		t.Fatal(bodies)
	}
}

func TestPlatformOutageImmediateNotification(t *testing.T) {
	ctx, client := testdb.New(t)
	db := alertDB(t)
	var received []Message
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m Message
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
			t.Error(err)
		}
		received = append(received, m)
	}))
	defer srv.Close()
	now := time.Now()
	n := &Notifier{
		DB: client, Settings: &Settings{DB: client, Default: Target{URL: srv.URL, MinSeverity: 0}},
		WaitTriage: func() bool { return true }, AIAlerts: NewAIAlerts(db), Client: srv.Client(), start: now.Add(-time.Minute),
	}
	create := func(rule string) uuid.UUID {
		inc := client.Incident.Create().SetGraph(json.RawMessage(`{}`)).SetTitle(rule).SetStatus("open").SetTriageFailures(1).SaveX(ctx)
		client.Alert.Create().SetTs(now).SetRuleID(rule).SetSeverity(5).SetIncidentID(inc.ID).ExecX(ctx)
		return inc.ID
	}
	check := func(scope airuntime.ModelScope, reason airuntime.Outage, want int) {
		t.Helper()
		if err := NewAIAlerts(db).observe(ctx, scope, reason, now); err != nil {
			t.Fatal(err)
		}
		if err := n.sweep(ctx); err != nil {
			t.Fatal(err)
		}
		if len(received) != want {
			t.Fatalf("scope=%v reason=%v 收到 %+v，期望 %d 条", scope, reason, received, want)
		}
	}
	create("a")
	medium := client.Incident.Create().SetGraph(json.RawMessage(`{}`)).SetStatus("open").SaveX(ctx)
	client.Alert.Create().SetTs(now).SetRuleID("medium").SetSeverity(3).SetIncidentID(medium.ID).ExecX(ctx)
	check(airuntime.AssistantModels, airuntime.InvalidKey, 0)
	check(airuntime.PlatformModels, airuntime.QuotaExhausted, 1)
	if client.Incident.GetX(ctx, medium.ID).NotifiedAt == nil {
		t.Fatal("停摆时中危应落标记进日报")
	}
	if !strings.Contains(received[0].Summary, "平台模型不可用") || strings.Contains(received[0].Summary, "连续失败") {
		t.Fatal(received)
	}
	after := create("b")
	check(airuntime.PlatformModels, 0, 1)
	check(airuntime.AssistantModels, 0, 1)
	if _, err := db.ExecContext(ctx, `UPDATE settings SET value='{"Down":"invalid"}' WHERE id=$1`, aiAlertKey); err != nil {
		t.Fatal(err)
	}
	if err := n.sweep(ctx); err != nil || len(received) != 1 {
		t.Fatalf("读状态出错时仍应等研判：%v %+v", err, received)
	}
	if client.Incident.GetX(ctx, after).NotifiedAt != nil {
		t.Fatal("恢复后等待研判时不应落通知标记")
	}
	client.Incident.UpdateOneID(after).SetStatus("triaged").SetTriagedAt(time.Now()).
		SetAiVerdict(json.RawMessage(`{"verdict":"malicious"}`)).ExecX(ctx)
	if err := n.sweep(ctx); err != nil || len(received) != 2 || received[1].Verdict != "malicious" {
		t.Fatalf("恢复后应带研判结论推送：%v %+v", err, received)
	}
}

func TestAIAlertNoTarget(t *testing.T) {
	ctx, client := testdb.New(t)
	db := alertDB(t)
	a := NewAIAlerts(db)
	hook := &Webhook{Settings: &Settings{DB: client}}
	now := time.Now()
	for _, reason := range []airuntime.Outage{airuntime.InvalidKey, 0} {
		if err := a.observe(ctx, airuntime.PlatformModels, reason, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.flush(ctx, hook, now); err != nil {
		t.Fatal(err)
	}
	pending := func() int {
		var s aiState
		if err := json.Unmarshal(client.Setting.GetX(ctx, aiAlertKey).Value, &s); err != nil {
			t.Fatal(err)
		}
		return len(s.Pending)
	}
	if pending() != 0 {
		t.Fatal("未配目标时不应积压断服和恢复")
	}
	if _, err := hook.Settings.Current(ctx); err != nil {
		t.Fatal(err)
	}
	client.Setting.Create().SetID(settingKey).SetValue(json.RawMessage(`"invalid"`)).ExecX(ctx)
	if err := a.observe(ctx, airuntime.PlatformModels, airuntime.InvalidKey, now); err != nil {
		t.Fatal(err)
	}
	if err := a.flush(ctx, hook, now); err == nil || pending() != 1 {
		t.Fatal("配置读失败时不能按缓存的空目标丢弃")
	}
}

func TestAIUsageBaselineSwitch(t *testing.T) {
	ctx, client := testdb.New(t)
	db := alertDB(t)
	zone, _ := time.LoadLocation("Asia/Shanghai")
	now := time.Date(2026, 12, 17, 0, 1, 0, 0, zone)
	add := func(day, n int) {
		client.AIUsage.Create().SetTs(now.AddDate(0, 0, day)).SetFeature("enrichment").SetModel("m").SetInput(n).SetOutput(0).ExecX(ctx)
	}
	check := func(at time.Time) {
		t.Helper()
		if err := NewAIAlerts(db).checkUsage(ctx, at, 3, 1); err != nil {
			t.Fatal(err)
		}
	}
	for i := -7; i <= 0; i++ {
		add(i, 10)
	}
	check(now)
	// 模拟历史数据清理和切主。当日仍用已有中位数，次日重新计算。
	client.AIUsage.Delete().ExecX(ctx)
	add(0, 20)
	check(now.Add(time.Hour))
	add(1, 20)
	check(now.AddDate(0, 0, 1))
	var s aiState
	if err := json.Unmarshal(client.Setting.GetX(ctx, aiAlertKey).Value, &s); err != nil {
		t.Fatal(err)
	}
	if len(s.Pending) != 1 || s.Day != "2026-12-18" || !strings.Contains(s.Pending[0].Body, "深度增强") {
		t.Fatalf("切主或跨日统计错误：%+v", s)
	}
}
