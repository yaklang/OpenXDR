//go:build integration

package api

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/sigma"
	"openxdr/server/internal/testdb"
)

// 两个告警共用一条祖先链；没有创建事件的进程不冒充启动时间，并补出合成父节点；
// 事件数只统计事件时间窗口内的，长寿祖先早年的事件不算。
func TestIncidentProcessTree(t *testing.T) {
	ctx, client := testdb.New(t)
	host := client.Asset.Create().SetHostname("web-01").SaveX(ctx)
	inc := client.Incident.Create().SetGraph(json.RawMessage(`{}`)).SaveX(ctx)
	base := time.Now().Add(-2 * time.Hour).Truncate(time.Second)

	g := func() uuid.UUID { return uuid.New() }
	systemd, sshd, bash, curl, wget, orphan := g(), g(), g(), g(), g(), g()
	ev := func(ts time.Time, class int, guid uuid.UUID, parent *uuid.UUID, raw string) uuid.UUID {
		c := client.Event.Create().SetTs(ts).SetClassUID(class).SetSource("agent").SetAssetID(host.ID).
			SetProcessGUID(guid).SetRaw(json.RawMessage(raw))
		if parent != nil {
			c.SetParentProcessGUID(*parent)
		}
		return c.SaveX(ctx).ID
	}
	launch := func(ts time.Time, guid uuid.UUID, parent *uuid.UUID, name string) {
		ev(ts, 1007, guid, parent, `{"activity_id":1,"process":{"name":"`+name+`","pid":100}}`)
	}
	alertOn := func(eventID uuid.UUID, ts time.Time) {
		client.Alert.Create().SetTs(ts).SetRuleID("r").SetSeverity(3).SetEventID(eventID).
			SetAssetID(host.ID).SetIncidentID(inc.ID).SaveX(ctx)
	}

	launch(base.Add(-10*time.Hour), systemd, nil, "systemd")
	launch(base.Add(-8*time.Hour), sshd, &systemd, "sshd")
	ev(base.Add(-7*time.Hour), 1001, sshd, &systemd, `{}`)
	launch(base.Add(-time.Minute), bash, &sshd, "bash")
	launch(base, curl, &bash, "curl")
	alertOn(ev(base.Add(time.Second), 4001, curl, &bash, `{}`), base.Add(time.Second))
	launch(base.Add(30*time.Minute), wget, &bash, "wget")
	alertOn(ev(base.Add(30*time.Minute+time.Second), 1001, wget, &bash, `{}`), base.Add(30*time.Minute+time.Second))
	ev(base.Add(31*time.Minute), 1007, wget, &bash, `{"activity_id":2}`)
	// agent 启动前就在的进程：只有告警事件和退出事件
	alertOn(ev(base.Add(10*time.Minute), 1001, orphan, nil, `{}`), base.Add(10*time.Minute))
	ev(base.Add(40*time.Minute), 1007, orphan, nil, `{"activity_id":2,"process":{"name":"backup.sh","parent_process":{"name":"cron","pid":4242}}}`)

	resp, err := buildIncidentProcessTree(ctx, client, &sigma.Engine{}, inc.ID)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]processTreeNode{}
	for _, n := range resp.Nodes {
		byID[n.ID] = n
	}
	for _, c := range []struct{ child, parent uuid.UUID }{{curl, bash}, {wget, bash}, {bash, sshd}, {sshd, systemd}} {
		if byID[c.child.String()].ParentID != c.parent.String() {
			t.Fatalf("%s 的父进程应为 %s: %+v", c.child, c.parent, byID[c.child.String()])
		}
	}
	if n := byID[sshd.String()]; n.EventCount != 0 {
		t.Errorf("sshd 窗口外的事件不应计数: %d", n.EventCount)
	}
	if n := byID[wget.String()]; !n.Terminated || n.EndedAt == nil {
		t.Errorf("wget 应已退出: %+v", n)
	}
	o := byID[orphan.String()]
	if o.Name != "backup.sh" {
		t.Errorf("进程名应从退出事件补齐: %q", o.Name)
	}
	if o.StartedAt != nil {
		t.Errorf("没有创建事件不应有启动时间: %v", o.StartedAt)
	}
	syn, ok := byID[o.ParentID]
	if !ok || !syn.Synthetic || syn.PID != 4242 || syn.Name != "cron" {
		t.Errorf("应补出合成父节点 cron:4242: parent=%q %+v", o.ParentID, syn)
	}
	if resp.Truncated {
		t.Error("没超上限不应标截断")
	}
}

// 种子进程在热表里没有任何 1007 事件（agent 启动前就在、启动事件被折叠或已归档）：
// 告警事件本身带着父 GUID，祖先链和同期兄弟要接着展开，不能停在种子上。
func TestIncidentProcessTreeSeedWithoutProcessEvent(t *testing.T) {
	ctx, client := testdb.New(t)
	host := client.Asset.Create().SetHostname("web-02").SaveX(ctx)
	inc := client.Incident.Create().SetGraph(json.RawMessage(`{}`)).SaveX(ctx)
	base := time.Now().Add(-time.Hour).Truncate(time.Second)

	bash, seed, sibling := uuid.New(), uuid.New(), uuid.New()
	ev := func(ts time.Time, class int, guid uuid.UUID, parent *uuid.UUID, raw string) uuid.UUID {
		c := client.Event.Create().SetTs(ts).SetClassUID(class).SetSource("agent").SetAssetID(host.ID).
			SetProcessGUID(guid).SetRaw(json.RawMessage(raw))
		if parent != nil {
			c.SetParentProcessGUID(*parent)
		}
		return c.SaveX(ctx).ID
	}
	ev(base.Add(-time.Minute), 1007, bash, nil, `{"activity_id":1,"process":{"name":"bash","pid":10}}`)
	ev(base.Add(30*time.Second), 1007, sibling, &bash, `{"activity_id":1,"process":{"name":"id","pid":12}}`)
	alertEv := ev(base, 1001, seed, &bash, `{"process":{"name":"python3","pid":11}}`)
	client.Alert.Create().SetTs(base).SetRuleID("r").SetSeverity(3).SetEventID(alertEv).
		SetAssetID(host.ID).SetIncidentID(inc.ID).SaveX(ctx)

	resp, err := buildIncidentProcessTree(ctx, client, &sigma.Engine{}, inc.ID)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]processTreeNode{}
	for _, n := range resp.Nodes {
		byID[n.ID] = n
	}
	if got := byID[seed.String()].ParentID; got != bash.String() {
		t.Fatalf("种子的父进程应为 bash，实际 %q；节点 %+v", got, resp.Nodes)
	}
	if got := byID[sibling.String()].ParentID; got != bash.String() {
		t.Errorf("同期兄弟进程应展开并挂在 bash 下，实际 %q", got)
	}
}

// 种子创建事件批量预取：每个 GUID 取最早几条里第一条非退出事件；总行数撞上限时没轮到的 GUID 不进结果，留给单独查
func TestQueryProcessCreations(t *testing.T) {
	ctx, client := testdb.New(t)
	host := client.Asset.Create().SetHostname("web-02").SaveX(ctx)
	base := time.Now().Add(-time.Hour).Truncate(time.Second)
	ev := func(ts time.Time, guid uuid.UUID, raw string) uuid.UUID {
		return client.Event.Create().SetTs(ts).SetClassUID(1007).SetSource("agent").SetAssetID(host.ID).
			SetProcessGUID(guid).SetRaw(json.RawMessage(raw)).SaveX(ctx).ID
	}
	noisy, late, missing := uuid.New(), uuid.New(), uuid.New()
	for i := range 30 {
		ev(base.Add(time.Duration(i)*time.Second), noisy, `{"activity_id":2}`)
	}
	start := ev(base.Add(time.Minute), late, `{"activity_id":1}`)
	ev(base.Add(-time.Minute), late, `{"activity_id":2}`)

	got, err := queryProcessCreations(ctx, client, []uuid.UUID{noisy, late, missing}, []uuid.UUID{host.ID}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got[late]; ok {
		t.Fatalf("截断后只看到退出事件的 GUID 应留给单独查: %+v", got[late])
	}
	if _, ok := got[missing]; ok {
		t.Fatal("截断时没轮到的 GUID 不能记成没有事件")
	}
	if e := got[noisy]; e == nil || !isProcExitRaw(e.Raw) {
		t.Fatalf("最早几条都是退出时取最早那条: %+v", e)
	}

	got, err = queryProcessCreations(ctx, client, []uuid.UUID{late, missing}, []uuid.UUID{host.ID}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if e := got[late]; e == nil || e.ID != start {
		t.Fatalf("应取启动事件而不是更早的退出事件: %+v", e)
	}
	if e, ok := got[missing]; !ok || e != nil {
		t.Fatal("没有事件的 GUID 应记 nil")
	}
}
