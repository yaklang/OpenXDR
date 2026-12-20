//go:build integration

package api

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"openxdr/server/internal/intel"
	"openxdr/server/internal/maintenance"
	"openxdr/server/internal/response"
	"openxdr/server/internal/schedule"
	"openxdr/server/internal/suppress"
	"openxdr/server/internal/testdb"
)

// 任务日历：计划格子与任务页的「下次运行」一致、按组裁剪；高频任务按天汇总；维护时段一并给出
func TestAPITaskCalendar(t *testing.T) {
	ctx, client := testdb.New(t)
	gA := client.Group.Create().SetName("A").SaveX(ctx)
	gB := client.Group.Create().SetName("B").SaveX(ctx)
	daily := client.Task.Create().SetID("daily").SetName("巡检").SetSchedule("CRON_TZ=Asia/Shanghai 0 10 * * *").SetPrompt("x").SaveX(ctx)
	client.Task.Create().SetID("followup").SetName("跟进").SetSchedule("*/30 * * * *").SetPrompt("x").SaveX(ctx)
	client.Task.Create().SetID("off").SetName("停用").SetSchedule("0 3 * * *").SetEnabled(false).SetPrompt("x").SaveX(ctx)
	now := time.Now()
	for _, minutes := range []int{4, 6, 8} {
		start := now.Add(-time.Duration(minutes) * time.Hour)
		client.TaskRun.Create().SetTaskID("daily").SetGroupID(gA.ID).SetStatus("succeeded").SetStartedAt(start).SetFinishedAt(start.Add(time.Duration(minutes) * time.Minute)).SaveX(ctx)
	}
	client.TaskRun.Create().SetTaskID("daily").SetGroupID(gB.ID).SetStatus("failed").SetError("别组的失败").SetStartedAt(now.Add(-time.Hour)).SetFinishedAt(now.Add(-time.Hour + time.Minute)).SaveX(ctx)
	for i, status := range []string{"succeeded", "failed", "succeeded"} {
		start := now.Add(-time.Duration(i+1) * 30 * time.Minute)
		client.TaskRun.Create().SetTaskID("followup").SetGroupID(gA.ID).SetStatus(status).SetStartedAt(start).SetFinishedAt(start.Add(time.Second)).SaveX(ctx)
	}
	alice := client.User.Create().SetUsername("alice").SetPasswordHash("x").SetRole("viewer").SaveX(ctx)
	client.GroupMember.Create().SetGroupID(gA.ID).SetUserID(alice.ID).SetRole("viewer").SaveX(ctx)
	loc, _ := time.LoadLocation("Asia/Shanghai")
	Maintenance = func() *maintenance.Config {
		return &maintenance.Config{Start: 2 * time.Hour, End: 5 * time.Hour, Location: loc}
	}
	t.Cleanup(func() { Maintenance = nil })

	h := Handler(client, nil, loadRules(t), response.NewHub(client, false), suppress.New(client, time.Hour), intel.New(client, time.Hour), nil)
	viewer := httptest.NewServer(as(alice, h))
	t.Cleanup(viewer.Close)
	from, to := now.Add(-24*time.Hour), now.Add(7*24*time.Hour)
	query := func(from, to time.Time, tz string) (int, taskCalendar) {
		v := url.Values{"from": {from.Format(time.RFC3339)}, "to": {to.Format(time.RFC3339)}, "tz": {tz}}
		resp, body := get(t, viewer, "/api/tasks/calendar?"+v.Encode())
		var out taskCalendar
		_ = json.Unmarshal(body, &out)
		return resp.StatusCode, out
	}

	code, cal := query(from, to, "Asia/Shanghai")
	if code != 200 {
		t.Fatalf("日历查询失败：%d", code)
	}
	tasks := map[string]calendarTask{}
	for _, x := range cal.Tasks {
		tasks[x.ID] = x
	}
	if tasks["daily"].Frequent || !tasks["followup"].Frequent || tasks["daily"].Duration != 360 {
		t.Fatalf("高频判定或时长中位数不对：%+v", cal.Tasks)
	}
	sched, _ := schedule.ParseSchedule(daily.Schedule)
	next := schedule.NextRun(sched, "daily", gA.ID, now)
	planned, runs := 0, 0
	for _, s := range cal.Slots {
		if s.GroupID != gA.ID || s.TaskID == "followup" || s.TaskID == "off" {
			t.Fatalf("越组、高频或停用任务出了格子：%+v", s)
		}
		if s.Status == "planned" {
			if planned == 0 && !s.Start.Equal(next) {
				t.Fatalf("第一次计划应与下次运行一致：%v，应为 %v", s.Start, next)
			}
			if s.End.Sub(s.Start) != 6*time.Minute {
				t.Fatalf("计划格子应按中位时长：%v", s.End.Sub(s.Start))
			}
			planned++
		} else {
			runs++
		}
	}
	if planned != 7 || runs != 3 {
		t.Fatalf("应有 7 次计划、3 次运行：%d %d", planned, runs)
	}
	var total, failed int
	for _, d := range cal.Days {
		total, failed = total+d.Runs, failed+d.Failed
	}
	if total != 3 || failed != 1 {
		t.Fatalf("高频任务汇总不对：%+v", cal.Days)
	}
	if len(cal.Maintenance) < 7 || cal.Maintenance[0].End.Sub(cal.Maintenance[0].Start) != 3*time.Hour {
		t.Fatalf("维护时段不对：%+v", cal.Maintenance)
	}

	for _, c := range []struct {
		from, to time.Time
		tz       string
	}{{to, from, "Asia/Shanghai"}, {from, from.Add(50 * 24 * time.Hour), "Asia/Shanghai"}, {from, to, ""}, {from, to, "Mars/Base"}} {
		if code, _ := query(c.from, c.to, c.tz); code != 400 {
			t.Errorf("非法参数应 400：%v %v %q 得到 %d", c.from, c.to, c.tz, code)
		}
	}
}
