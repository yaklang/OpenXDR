//go:build integration

package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"openxdr/server/ent"
	"openxdr/server/ent/setting"
	"openxdr/server/internal/testdb"
)

// 同一规则在窗口内只即时推第一条，其余到期合成一条汇总；恶意的从不节流，不同规则互不影响
func TestBurstDigest(t *testing.T) {
	_, client := testdb.New(t)
	var got []string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, string(b))
		_, _ = w.Write([]byte(`{"code":0,"msg":"success"}`))
	}))
	t.Cleanup(hook.Close)
	target := Target{URL: hook.URL, Format: "feishu", LinkBase: "http://console"}
	n := &Notifier{DB: client, Settings: &Settings{DB: client, Default: target}, Client: hook.Client(), bursts: map[string]*burst{}}
	now := time.Now()
	msg := func(title, verdict string) Message {
		return Message{IncidentID: title, Title: title, Verdict: verdict, Severity: 4, Link: "http://console/?incident=" + title}
	}
	if n.hold(msg("SSH authorized_keys 持久化 @ cache", "benign"), now) {
		t.Fatal("第一条应即时推")
	}
	n.opened(msg("SSH authorized_keys 持久化 @ cache", "benign"), now)
	for _, h := range []string{"gym", "pve1"} {
		if !n.hold(msg("SSH authorized_keys 持久化 @ "+h, "suspicious"), now.Add(time.Minute)) {
			t.Fatalf("%s 应攒下", h)
		}
	}
	if n.hold(msg("SSH authorized_keys 持久化 @ x", "malicious"), now.Add(time.Minute)) {
		t.Fatal("恶意的不节流")
	}
	if n.hold(msg("敏感文件被修改 @ gym", "benign"), now.Add(time.Minute)) {
		t.Fatal("别的规则不受影响")
	}
	if err := n.flush(context.Background(), target, now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatal("窗口没到不该推汇总")
	}
	if err := n.flush(context.Background(), target, now.Add(burstWindow)); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !strings.Contains(got[0], "又有 2 个事件") || !strings.Contains(got[0], "pve1") || !strings.Contains(got[0], "可疑 2") {
		t.Fatalf("汇总不对：%v", got)
	}
	// 汇总推完窗口重新起算：紧接着的同规则事件继续攒
	if !n.hold(msg("SSH authorized_keys 持久化 @ sentry", "benign"), now.Add(burstWindow+time.Minute)) {
		t.Fatal("汇总之后窗口内的仍应攒下")
	}
}

// 攒下的消息不能丢：重启后照样汇总；窗口到期又来新事件、同规则的紧急推送失败都不影响；停用通知后不补发
func TestHeldMessagesSurvive(t *testing.T) {
	ctx, db := testdb.New(t)
	fail := false
	var got []string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		b, _ := io.ReadAll(r.Body)
		got = append(got, string(b))
	}))
	t.Cleanup(hook.Close)
	target := Target{URL: hook.URL, Format: "generic"}
	// 每轮都是新实例，等于每轮之间重启一次
	sweep := func(target Target) {
		t.Helper()
		n := restarted(db, target, hook.Client())
		n.WaitTriage = nil
		if err := n.sweep(ctx); err != nil {
			t.Fatal(err)
		}
	}
	create := func(host, verdict string) *ent.Incident {
		inc := db.Incident.Create().SetGraph(json.RawMessage(`{}`)).SetTitle("规则 @ " + host).SetStatus("open").SaveX(ctx)
		db.Alert.Create().SetTs(time.Now()).SetRuleID("r").SetSeverity(5).SetIncidentID(inc.ID).ExecX(ctx)
		if verdict != "" {
			db.Incident.UpdateOne(inc).SetStatus("triaged").SetAiVerdict(json.RawMessage(verdict)).SetTriagedAt(time.Now()).ExecX(ctx)
		}
		return inc
	}
	// 把窗口拨到已到期
	expire := func() {
		s := &Settings{DB: db}
		bursts, err := s.loadBursts(ctx)
		if err != nil || bursts["规则"] == nil {
			t.Fatalf("节流状态没存下：%v %v", bursts, err)
		}
		bursts["规则"].Last = time.Now().Add(-burstWindow)
		if err := s.saveBursts(ctx, bursts); err != nil {
			t.Fatal(err)
		}
	}
	sweep(target)
	time.Sleep(10 * time.Millisecond)
	create("a", "")
	create("b", "")
	sweep(target)
	if len(got) != 1 {
		t.Fatalf("应只即时推第一条，实际 %d 条", len(got))
	}

	// 同规则的紧急事件推送失败，不能带走攒下的
	fail = true
	urgentInc := create("u", `{"verdict":"malicious","confidence":90,"summary":"x","action_codes":["review_response"]}`)
	sweep(target)
	if db.Incident.GetX(ctx, urgentInc.ID).NotifiedAt != nil {
		t.Fatal("紧急推送失败不应落标记")
	}
	// 汇总推不出去时又来新事件：一起攒着
	expire()
	create("c", "")
	sweep(target)
	fail = false
	sweep(target)
	if len(got) != 3 || !strings.Contains(got[1], urgentInc.ID.String()) || !strings.Contains(got[2], "又有 2 个事件") || !strings.Contains(got[2], "· b") || !strings.Contains(got[2], "· c") {
		t.Fatalf("恢复后应先补紧急的，再推含 b、c 的汇总：%v", got)
	}

	// 停用再启用：停用前攒下的不补发
	create("d", "")
	sweep(target)
	sweep(Target{})
	if db.Setting.Query().Where(setting.IDEQ(burstsKey)).ExistX(ctx) {
		t.Fatal("停用后应清掉攒下的")
	}
	sweep(target)
	if len(got) != 3 {
		t.Fatalf("停用前攒下的不应补发：%v", got[3:])
	}
}

// webhook 卡住：失败时间用完就结束本轮，不把几百条挨个等到超时；被立刻拒收的很快，不挡后面的
func TestSweepStopsWhenFailuresUseUpBudget(t *testing.T) {
	saved := failBudget
	t.Cleanup(func() { failBudget = saved })
	for name, c := range map[string]struct {
		budget time.Duration
		want   int
	}{"时间用完就停": {time.Nanosecond, 1}, "很快失败的不挡后面": {time.Minute, 5}} {
		t.Run(name, func(t *testing.T) {
			failBudget = c.budget
			ctx, db := testdb.New(t)
			tried := 0
			hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				tried++
				http.Error(w, "rejected", http.StatusBadRequest)
			}))
			t.Cleanup(hook.Close)
			n := restarted(db, Target{URL: hook.URL, Format: "generic"}, hook.Client())
			n.WaitTriage = nil
			if err := n.sweep(ctx); err != nil {
				t.Fatal(err)
			}
			time.Sleep(10 * time.Millisecond)
			for i := range 5 {
				inc := db.Incident.Create().SetGraph(json.RawMessage(`{}`)).SetTitle("规则" + strings.Repeat("x", i+1) + " @ h").SetStatus("open").SaveX(ctx)
				db.Alert.Create().SetTs(time.Now()).SetRuleID("r").SetSeverity(5).SetIncidentID(inc.ID).ExecX(ctx)
			}
			if err := n.sweep(ctx); err != nil {
				t.Fatal(err)
			}
			if tried != c.want {
				t.Fatalf("incident 推送应试 %d 条，实际 %d", c.want, tried)
			}
			// 汇总同样受限
			tried = 0
			n.bursts = map[string]*burst{}
			for _, rule := range []string{"a", "b", "c", "d", "e"} {
				n.bursts[rule] = &burst{Last: time.Now().Add(-burstWindow), Held: []Message{{IncidentID: rule, Title: rule + " @ h"}}}
			}
			if err := n.flush(ctx, Target{URL: hook.URL, Format: "generic"}, time.Now()); err != nil {
				t.Fatal(err)
			}
			if tried != c.want || len(n.bursts) != 5 {
				t.Fatalf("汇总应试 %d 条、没发出去的都留着，实际试 %d 条、剩 %d 条", c.want, tried, len(n.bursts))
			}
		})
	}
}
