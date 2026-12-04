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
