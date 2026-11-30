//go:build integration

package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"openxdr/server/ent"
	"openxdr/server/ent/setting"
	"openxdr/server/internal/testdb"
)

// hookServer 收到几条推送
func hookServer(t *testing.T) (*httptest.Server, *int) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { n++ }))
	t.Cleanup(srv.Close)
	return srv, &n
}

// restarted 重启或换节点后的新实例：进程内状态全部从头来
func restarted(db *ent.Client, def Target, c *http.Client) *Notifier {
	return &Notifier{DB: db, Settings: &Settings{DB: db, Default: def}, Client: c, WaitTriage: func() bool { return true }}
}

// 重启后：等研判的事件照样推，早就通知过、后来升级清掉标记的旧事件也照样推。控制台配置与环境变量两种都要对
func TestRestartKeepsPendingNotifications(t *testing.T) {
	for _, saved := range []bool{true, false} {
		t.Run(map[bool]string{true: "控制台配置", false: "环境变量"}[saved], func(t *testing.T) {
			ctx, db := testdb.New(t)
			hook, received := hookServer(t)
			target := Target{URL: hook.URL, Format: "generic"}
			def := target
			if saved {
				def = Target{}
				if err := (&Settings{DB: db}).Save(ctx, target); err != nil {
					t.Fatal(err)
				}
			}
			if err := restarted(db, def, hook.Client()).sweep(ctx); err != nil {
				t.Fatal(err)
			}
			time.Sleep(10 * time.Millisecond)
			waiting := db.Incident.Create().SetGraph(json.RawMessage(`{}`)).SetStatus("open").SaveX(ctx)
			escalated := db.Incident.Create().SetGraph(json.RawMessage(`{}`)).SetStatus("open").SetNotifiedAt(time.Now()).SaveX(ctx)
			if err := restarted(db, def, hook.Client()).sweep(ctx); err != nil {
				t.Fatal(err)
			}
			if *received != 0 || db.Incident.GetX(ctx, waiting.ID).NotifiedAt != nil {
				t.Fatal("等研判的事件不应推送，也不应落标记")
			}
			verdict := json.RawMessage(`{"verdict":"malicious","confidence":90,"summary":"外连","action_codes":["review_response"]}`)
			for _, inc := range []*ent.Incident{waiting, escalated} {
				db.Alert.Create().SetTs(time.Now()).SetRuleID("r").SetSeverity(5).SetIncidentID(inc.ID).ExecX(ctx)
				db.Incident.UpdateOneID(inc.ID).SetStatus("triaged").SetAiVerdict(verdict).SetTriagedAt(time.Now()).ClearNotifiedAt().ExecX(ctx)
			}
			if err := restarted(db, def, hook.Client()).sweep(ctx); err != nil {
				t.Fatal(err)
			}
			if *received != 2 {
				t.Fatalf("重启后应推送 2 条，实际 %d", *received)
			}
		})
	}
}

// 停用再启用：停用期间的事件不补发，哪怕中间换过实例
func TestReenableSkipsDisabledPeriod(t *testing.T) {
	ctx, db := testdb.New(t)
	hook, received := hookServer(t)
	settings := &Settings{DB: db}
	for i, url := range []string{hook.URL, "", hook.URL} {
		if i == 2 {
			db.Incident.Create().SetGraph(json.RawMessage(`{}`)).SetStatus("open").ExecX(ctx)
			time.Sleep(10 * time.Millisecond)
		}
		if err := settings.Save(ctx, Target{URL: url, Format: "generic"}); err != nil {
			t.Fatal(err)
		}
		n := restarted(db, Target{}, hook.Client())
		n.WaitTriage = nil
		if err := n.sweep(ctx); err != nil {
			t.Fatal(err)
		}
		if has := db.Setting.Query().Where(setting.IDEQ(sinceKey)).ExistX(ctx); has != (url != "") {
			t.Fatalf("第 %d 步启用时刻记录=%v", i, has)
		}
	}
	if *received != 0 {
		t.Fatalf("停用期间的事件不应补发，实际 %d 条", *received)
	}
}

// 读不到配置：读到过的沿用，启用时刻不动；从没读到过的报错，不能当作发送成功
func TestUnreadableSettings(t *testing.T) {
	ctx, db := testdb.New(t)
	hook, received := hookServer(t)
	settings := &Settings{DB: db}
	if err := settings.Save(ctx, Target{URL: hook.URL, Format: "generic"}); err != nil {
		t.Fatal(err)
	}
	n := restarted(db, Target{}, hook.Client())
	n.Settings = settings
	if err := n.sweep(ctx); err != nil {
		t.Fatal(err)
	}
	start := n.start

	down, cancel := context.WithCancel(ctx)
	cancel() // 查询立即失败，模拟数据库连不上
	if got, err := settings.Current(down); err != nil || got.URL != hook.URL {
		t.Fatalf("应沿用上次读到的配置：%+v %v", got, err)
	}
	if err := n.sweep(down); err == nil || !n.start.Equal(start) || start.IsZero() {
		t.Fatalf("数据库不可用时本轮应失败、启用时刻不变：%v %v→%v", err, start, n.start)
	}
	if _, err := (&Settings{DB: db}).Current(down); err == nil {
		t.Fatal("从没读到过配置应报错")
	}
	if err := (&Webhook{Settings: &Settings{DB: db}, Client: hook.Client()}).Send(down, "t", "b", ""); err == nil {
		t.Fatal("读不到配置不能当作发送成功")
	}

	// 配置损坏同样沿用，不退回默认值
	db.Setting.UpdateOneID(settingKey).SetValue(json.RawMessage(`"坏"`)).ExecX(ctx)
	if got, err := settings.Current(ctx); err != nil || got.URL != hook.URL {
		t.Fatalf("配置损坏应沿用上次的：%+v %v", got, err)
	}
	if err := (&Webhook{Settings: settings, Client: hook.Client()}).Send(ctx, "t", "b", ""); err != nil || *received != 1 {
		t.Fatalf("沿用的配置应能发出去：%v 收到 %d", err, *received)
	}
}
