//go:build integration

package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"openxdr/server/ent"
	"openxdr/server/ent/containment"
	"openxdr/server/ent/schema"
	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/review"
	"openxdr/server/internal/testdb"
)

type dailyFixture struct {
	*Notifier
	t            *testing.T
	ctx          context.Context
	now          time.Time
	bodies, keys []string
	immediate    int
	fail         bool
	during       func()
}

func newDaily(t *testing.T) *dailyFixture {
	ctx, db := testdb.New(t)
	f := &dailyFixture{ctx: ctx, t: t, now: time.Date(2026, 1, 5, 9, 0, 0, 0, time.FixedZone("测试", 8*3600))}
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg Text
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
			t.Error(err)
		}
		if msg.Title != "OpenXDR 日报" {
			f.immediate++
			return
		}
		f.bodies = append(f.bodies, msg.Body)
		f.keys = append(f.keys, r.Header.Get("Idempotency-Key"))
		if f.during != nil {
			f.during()
		}
		if f.fail {
			w.WriteHeader(503)
		}
	}))
	t.Cleanup(hook.Close)
	f.Notifier = &Notifier{DB: db, Client: hook.Client(), Settings: &Settings{DB: db, SQL: alertDB(t), Default: Target{URL: hook.URL}}, start: f.now.AddDate(0, 0, -10)}
	return f
}

func (f *dailyFixture) send(at time.Time) string {
	f.t.Helper()
	count := len(f.bodies)
	if err := f.dailyDigest(f.ctx, at); err != nil || len(f.bodies) != count+1 {
		f.t.Fatal("日报未发", err, f.bodies)
	}
	return f.bodies[count]
}

func (f *dailyFixture) add(title, v string, severity int16) *ent.Incident {
	inc := f.DB.Incident.Create().SetStatus("triaged").SetGraph(json.RawMessage(`{}`)).SetTitle(title).
		SetCreatedAt(f.now).SetTriagedAt(f.now).SetAiVerdict(json.RawMessage(`{"verdict":"` + v + `"}`)).SaveX(f.ctx)
	f.DB.Alert.Create().SetTs(f.now).SetRuleID("r").SetSeverity(severity).SetIncidentID(inc.ID).ExecX(f.ctx)
	return inc
}

func (f *dailyFixture) sweepNow() {
	f.t.Helper()
	if err := f.sweep(f.ctx); err != nil {
		f.t.Fatal(err)
	}
}

func TestDailyUpgradeAndChanges(t *testing.T) {
	f := newDaily(t)
	for _, key := range []string{"notify-severe-benign", "notify-questions", "notify.bursts"} {
		f.DB.Setting.Create().SetID(key).SetValue(json.RawMessage(`{}`)).ExecX(f.ctx)
	}
	old := f.add("原有事件", "benign", 4)
	f.DisplayTZ = f.now.Location()
	if err := (&Webhook{Settings: f.Settings}).Later(f.ctx, "已有运维消息", "详情", ""); err != nil {
		t.Fatal(err)
	}
	f.sweepNow()
	if f.immediate != 0 || f.DB.Incident.GetX(f.ctx, old.ID).NotifiedAt == nil {
		t.Fatal("高危良性应只落标记")
	}
	if err := f.dailyDigest(f.ctx, f.now.Add(-time.Minute)); err != nil || len(f.bodies) > 0 {
		t.Fatal("过早发送", err)
	}
	first := f.send(f.now.UTC())
	if !strings.Contains(first, "运维消息 1 条") || strings.Contains(first, "原有事件") || !strings.Contains(first, "待复核 1 起") || strings.Contains(first, "\n") {
		t.Fatal(first)
	}
	for _, key := range []string{"notify-severe-benign", "notify-questions", "notify.bursts"} {
		if _, err := f.DB.Setting.Get(f.ctx, key); !ent.IsNotFound(err) {
			t.Fatal("旧状态未清理", err)
		}
	}
	f.DB.Incident.UpdateOne(old).SetStatus("closed").ExecX(f.ctx)
	for range 2 {
		f.add("新规则 @ web", "benign", 4)
	}
	f.add("即时恶意", "malicious", 4)
	f.add("即时严重", "suspicious", 5)
	f.sweepNow()
	f.add("尚未完成即时扫描", "suspicious", 4)
	second := f.send(f.now.AddDate(0, 0, 1))
	if !strings.Contains(second, "新规则 @ web ×2") || !strings.Contains(second, "待复核 4 起") || !strings.Contains(second, "即时恶意") || !strings.Contains(second, "即时严重") || strings.Contains(second, "尚未完成即时扫描") {
		t.Fatal(second)
	}
	f.DB.Incident.UpdateOne(old).SetStatus("triaged").ExecX(f.ctx)
	third := f.send(f.now.AddDate(0, 0, 2))
	if !strings.Contains(third, "原有事件") || strings.Contains(third, "新规则") || !strings.Contains(third, "待复核 5 起") {
		t.Fatal(third)
	}
	fourth := f.send(f.now.AddDate(0, 0, 3))
	if !strings.HasPrefix(fourth, "今天不用动手") || !strings.Contains(fourth, "待复核 5 起") || !strings.Contains(fourth, "无新增") || strings.Contains(fourth, "\n") {
		t.Fatal(fourth)
	}
}

func TestDailyHandedOffAndOverdue(t *testing.T) {
	f := newDaily(t)
	f.send(f.now)
	f.Settings.Default.MinSeverity = 2
	handed := f.add("转人工 @ db", "benign", 2)
	f.DB.Incident.UpdateOne(handed).SetWork(&schema.IncidentWork{Owner: "human", Reason: review.HandoffPrefix + "证据不足"}).ExecX(f.ctx)
	overdue := f.add("待复核 @ web", "suspicious", 4)
	f.DB.Incident.UpdateOne(overdue).SetWork(&schema.IncidentWork{Owner: "human"}).ExecX(f.ctx)
	f.add("忽略低级别", "benign", 1)
	closed := f.add("忽略已结案", "suspicious", 4)
	f.DB.Incident.UpdateOne(closed).SetStatus("closed").ExecX(f.ctx)
	f.sweepNow()
	body := f.send(f.now.AddDate(0, 0, 4))
	if !strings.Contains(body, "转人工 @ db：证据不足") || !strings.Contains(body, "待复核 @ web（超过 3 天）") || strings.Contains(body, "忽略") {
		t.Fatal(body)
	}
}

func TestDailyCoreAndDowngrade(t *testing.T) {
	f := newDaily(t)
	f.send(f.now)
	core := f.DB.Asset.Create().SetHostname("core").SetResponseTier("core").SaveX(f.ctx)
	c := f.add("核心关联", "suspicious", 4)
	f.DB.Alert.Create().SetTs(f.now).SetIncidentID(c.ID).SetSeverity(1).SetRuleID("other").SetAssetID(core.ID).ExecX(f.ctx)
	d := f.add("改判", "suspicious", 2)
	f.DB.Incident.UpdateOne(d).SetAiVerdict(json.RawMessage(`{"verdict":"suspicious","downgraded_from":"malicious"}`)).ExecX(f.ctx)
	f.add("普通", "suspicious", 4)
	f.sweepNow()
	if f.immediate != 2 {
		t.Fatalf("应即时推送核心关联和改判事件，实际 %d 条", f.immediate)
	}
	body := f.send(f.now.AddDate(0, 0, 1))
	if !strings.Contains(body, "核心关联") || !strings.Contains(body, "改判") || !strings.Contains(body, "普通") {
		t.Fatal(body)
	}
}

func TestDailyDoesNotReclassify(t *testing.T) {
	for _, fail := range []bool{false, true} {
		name := "扫描后改为核心"
		if fail {
			name = "资产查询失败"
		}
		t.Run(name, func(t *testing.T) {
			f := newDaily(t)
			f.send(f.now)
			host := f.DB.Asset.Create().SetHostname("app").SetResponseTier("production").SaveX(f.ctx)
			inc := f.add("待核实 @ app", "suspicious", 4)
			f.DB.Alert.Create().SetTs(f.now).SetIncidentID(inc.ID).SetSeverity(4).SetRuleID("other").SetAssetID(host.ID).ExecX(f.ctx)
			f.sweepNow()
			if f.immediate != 0 {
				t.Fatal("普通高危可疑不应即时推送")
			}
			if fail {
				f.DB.Asset.Intercept(ent.InterceptFunc(func(ent.Querier) ent.Querier {
					return ent.QuerierFunc(func(context.Context, ent.Query) (ent.Value, error) {
						t.Error("日报不应重查资产")
						return nil, context.DeadlineExceeded
					})
				}))
			} else {
				f.DB.Asset.UpdateOne(host).SetResponseTier("core").ExecX(f.ctx)
			}
			if body := f.send(f.now.AddDate(0, 0, 1)); !strings.Contains(body, "待核实 @ app") {
				t.Fatal(body)
			}
			if body := f.send(f.now.AddDate(0, 0, 2)); strings.Contains(body, "待核实 @ app") {
				t.Fatal(body)
			}
		})
	}
}

func TestDailyActionHeadline(t *testing.T) {
	f := newDaily(t)
	f.send(f.now)
	f.add("新事件", "benign", 4)
	f.sweepNow()
	h := Webhook{Settings: f.Settings}
	for i, tc := range []struct{ note, want string }{
		{"", "今天需要你动手"},
		{"", "今天不用动手"},
		{"常设规矩已自动执行", "今天不用动手"},
		{"常设规矩已因连续出错降级为提议", "今天需要你动手"},
		{"任务失败", "今天需要你动手"},
	} {
		if tc.note != "" {
			if err := h.Later(f.ctx, tc.note, "摘要", ""); err != nil {
				t.Fatal(err)
			}
		}
		if body := f.send(f.now.AddDate(0, 0, i+1)); !strings.HasPrefix(body, tc.want) || !strings.Contains(body, "待复核 1 起") {
			t.Fatal(body)
		}
	}
}

func TestDailyProposalWindow(t *testing.T) {
	f := newDaily(t)
	proposal := func(state containment.State) *ent.ContainmentCreate {
		return f.DB.Containment.Create().SetState(state).SetAssetID(uuid.New()).SetKind("isolate_host").SetKey("k").SetSignal("s").SetAlertID(uuid.New()).SetRole("host").SetReason("提议")
	}
	first := f.now.Add(3 * time.Hour)
	next := f.now.AddDate(0, 0, 1)
	proposal(containment.StateProposed).SetExpiresAt(next).ExecX(f.ctx)
	proposal(containment.StateProposed).SetExpiresAt(first.Add(-time.Hour)).ExecX(f.ctx)
	proposal(containment.StateDeclined).SetEndedAt(first.Add(-time.Hour)).ExecX(f.ctx)
	if body := f.send(first); !strings.HasPrefix(body, "今天需要你动手") || !strings.HasSuffix(body, "待批 1 个") || strings.Contains(body, "过期") {
		t.Fatal(body)
	}
	proposal(containment.StateDeclined).SetEndedAt(first).ExecX(f.ctx)
	proposal(containment.StateDeclined).SetEndedAt(first.Add(time.Hour)).SetDecidedBy("admin").ExecX(f.ctx)
	proposal(containment.StateExpired).SetEndedAt(first.Add(time.Hour)).ExecX(f.ctx)
	proposal(containment.StateDeclined).SetEndedAt(next).ExecX(f.ctx)
	if body := f.send(next); !strings.HasPrefix(body, "今天不用动手") || !strings.HasSuffix(body, "待批 0 个，上次日报以来过期 1 个") {
		t.Fatal(body)
	}
	if body := f.send(next.AddDate(0, 0, 1)); !strings.HasSuffix(body, "待批 0 个，上次日报以来过期 0 个") {
		t.Fatal(body)
	}
}

func TestDailyRetryTakeoverAndCatchup(t *testing.T) {
	f := newDaily(t)
	f.send(f.now)
	f.add("重试事件", "benign", 4)
	f.sweepNow()
	h := Webhook{Settings: f.Settings}
	if err := h.Later(f.ctx, "任务失败", "检查", ""); err != nil {
		t.Fatal(err)
	}
	f.fail = true
	late := f.now.AddDate(0, 0, 2).Add(-time.Hour)
	for range FailingAfter {
		if err := f.dailyDigest(f.ctx, late); err == nil {
			t.Fatal("未报失败")
		}
		f.Settings.Record(f.ctx, nil)
	}
	health, err := f.Settings.Health(f.ctx)
	if err != nil || health.Status != "failing" || !strings.Contains(health.LastError, "日报") {
		t.Fatal(health, err)
	}
	expectGauge(t, f.Settings, "openxdr_notify_consecutive_failures", "即时与日报两档中较大的连续发送失败次数", FailingAfter)
	f.fail = false
	f.during = func() {
		if err := h.Later(f.ctx, "发送期间追加", "保留", ""); err != nil {
			t.Error(err)
		}
	}
	body := f.send(late)
	f.during = nil
	if f.keys[1] != "daily-2026-01-06" || f.keys[1] != f.keys[len(f.keys)-1] || !strings.Contains(body, "任务失败") || !strings.Contains(body, "重试事件") {
		t.Fatal(f.keys, body)
	}
	if health, err = f.Settings.Health(f.ctx); err != nil || health.Status != "ok" {
		t.Fatal(health, err)
	}
	fresh := &Notifier{DB: f.DB, Settings: &Settings{DB: f.DB, SQL: alertDB(t), Default: f.Settings.Default}, Client: f.Client}
	count := len(f.bodies)
	if err := fresh.dailyDigest(f.ctx, late); err != nil || len(f.bodies) != count {
		t.Fatal("换实例重复发送", err)
	}
	next := f.send(late.Add(time.Hour))
	if !strings.Contains(next, "发送期间追加") || strings.Contains(next, "任务失败") || strings.Contains(next, "重试事件") {
		t.Fatal(next)
	}
}

func TestLaterBound(t *testing.T) {
	f := newDaily(t)
	f.send(f.now)
	h := Webhook{Settings: f.Settings}
	for range maxNotes + 2 {
		if err := h.Later(f.ctx, autoRuleTitle, "摘要", ""); err != nil {
			t.Fatal(err)
		}
	}
	var s daily
	if err := json.Unmarshal(f.DB.Setting.GetX(f.ctx, dailyKey).Value, &s); err != nil || len(s.Notes) != maxNotes || s.Overflow != 2 {
		t.Fatal(err, len(s.Notes), s.Overflow)
	}
	f.during = func() {
		if err := h.Later(f.ctx, "追加", "摘要", ""); err != nil {
			t.Error(err)
		}
	}
	if body := f.send(f.now.AddDate(0, 0, 1)); !strings.HasPrefix(body, "今天不用动手") || !strings.Contains(body, "另有 2 条") {
		t.Fatal(body)
	}
	f.during = nil
	if body := f.send(f.now.AddDate(0, 0, 2)); !strings.HasPrefix(body, "今天需要你动手") || !strings.Contains(body, "运维消息 1") {
		t.Fatal(body)
	}
}

// 同时堵住两个请求：无论先到的是哪一档，另一档都应在首个请求返回前到达。
func TestDailyAndImmediateIndependent(t *testing.T) {
	ctx, db := testdb.New(t)
	arrivals := make(chan bool, 2)
	release := make(chan struct{})
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrivals <- r.Header.Get("Idempotency-Key") != ""
		<-release
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer hook.Close()
	settings := &Settings{DB: db, SQL: alertDB(t), Default: Target{URL: hook.URL}}
	if _, err := settings.since(ctx); err != nil {
		t.Fatal(err)
	}
	db.Incident.Create().SetGraph(json.RawMessage(`{}`)).SetStatus("triaged").SetAiVerdict(json.RawMessage(`{"verdict":"malicious"}`)).ExecX(ctx)
	db.Setting.Create().SetID(dailyKey).SetValue(json.RawMessage(`{"At":"2020-01-01T09:00:00Z"}`)).ExecX(ctx)
	n := &Notifier{DB: db, Settings: settings, Interval: 20 * time.Millisecond, Client: hook.Client()}
	run, cancel := context.WithTimeout(ctx, 5*time.Second)
	done := make(chan struct{})
	go func() { defer close(done); n.Run(run) }()
	defer func() { cancel(); close(release); <-done }()
	seen := map[bool]bool{}
	for len(seen) < 2 {
		select {
		case daily := <-arrivals:
			seen[daily] = true
		case <-run.Done():
			t.Fatal("一档被另一档的请求阻塞", seen)
		}
	}
}

func TestDailyVerdictChangesBeforeMark(t *testing.T) {
	f := newDaily(t)
	f.send(f.now)
	inc := f.add("待核实 @ web", "suspicious", 3)
	changed := false
	f.DB.Incident.Use(func(next ent.Mutator) ent.Mutator {
		return ent.MutateFunc(func(ctx context.Context, m ent.Mutation) (ent.Value, error) {
			if _, mark := m.(*ent.IncidentMutation).NotifiedAt(); mark && !changed {
				changed = true
				f.DB.Incident.UpdateOne(inc).SetAiVerdict(json.RawMessage(`{"verdict":"malicious"}`)).ClearNotifiedAt().ExecX(ctx)
			}
			return next.Mutate(ctx, m)
		})
	})
	f.sweepNow()
	if !changed || f.immediate != 0 || f.DB.Incident.GetX(f.ctx, inc.ID).NotifiedAt != nil {
		t.Fatal("旧判定不应落标")
	}
	if body := f.send(f.now.AddDate(0, 0, 1)); !strings.Contains(body, "待复核 0 起") {
		t.Fatal(body)
	}
	f.sweepNow()
	f.sweepNow()
	if f.immediate != 1 || f.DB.Incident.GetX(f.ctx, inc.ID).NotifiedAt == nil {
		t.Fatal("改判为恶意后应即时推送一次")
	}
	if body := f.send(f.now.AddDate(0, 0, 2)); !strings.Contains(body, "待核实 @ web") {
		t.Fatal(body)
	}
}

func TestImmediateSameRuleDeliveredIndividually(t *testing.T) {
	f := newDaily(t)
	f.add("同一规则 @ host-a", "suspicious", 5)
	f.add("同一规则 @ host-b", "suspicious", 5)
	f.sweepNow()
	if f.immediate != 2 {
		t.Fatalf("同规则的两个严重事件都应即时送达，实际 %d 条", f.immediate)
	}
}

// AI 在 WAF 上封锁的地址按 WAF 报成功的时刻计：还没领取的不算，跨过上次日报才成功的要算，同一地址只算一次
func TestDailyReportsAIBlocks(t *testing.T) {
	f := newDaily(t)
	host := f.DB.Asset.Create().SetHostname("web").SaveX(f.ctx)
	block := func(target, status, by string, done *time.Time) {
		f.DB.Command.Create().SetKind("block_address").SetTarget(target).SetAssetID(host.ID).SetExecutorID(uuid.New()).SetIssuedBy(by).
			SetCreatedAt(f.now.Add(-time.Minute)).SetStatus(status).SetNillableCompletedAt(done).ExecX(f.ctx)
	}
	f.send(f.now)
	next := f.now.Add(24 * time.Hour)
	block("203.0.113.1", "pending", commandgate.ReviewerActor, nil)
	if body := f.send(next); strings.Contains(body, "AI 在 WAF 上封锁") {
		t.Fatalf("还没封成不应计入：%s", body)
	}
	done, last := next.Add(time.Hour), next.Add(24*time.Hour)
	block("203.0.113.1", "succeeded", commandgate.ReviewerActor, &done)
	block("203.0.113.1", "succeeded", commandgate.ReviewerActor, &done)
	block("203.0.113.2", "failed", commandgate.ReviewerActor, &done)
	block("203.0.113.3", "succeeded", "boss", &done)
	if body := f.send(last); !strings.Contains(body, "AI 在 WAF 上封锁了 1 个地址") {
		t.Fatalf("应计 1 个：%s", body)
	}
}
