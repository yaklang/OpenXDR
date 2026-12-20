package api

import (
	"cmp"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/agentsession"
	"openxdr/server/ent/taskrun"
	"openxdr/server/internal/agentchat"
	"openxdr/server/internal/maintenance"
	"openxdr/server/internal/schedule"
)

// Maintenance 由 main 设置，返回当前的夜间维护配置（运行参数可在控制台改），任务日历把维护时段画成底色；
// 未设置或返回 nil 表示没启用
var Maintenance func() *maintenance.Config

func maintenanceConfig() *maintenance.Config {
	if Maintenance == nil {
		return nil
	}
	return Maintenance()
}

const (
	// 日历一次最多查这么长：月视图连同首尾补齐的几天是 6 周
	calendarMaxSpan = 43 * 24 * time.Hour
	// 周期不超过它的任务按天汇总次数，不逐次画格子（每 30 分钟一次的会把日历铺满）
	calendarFrequent = time.Hour
	// 推算的计划格子总数上限，超出就截断并告知
	calendarMaxPlanned = 3000
	calendarMaxRuns    = 5000
	// 高频任务按天计数时最多读这么多条运行（只取几列）
	calendarMaxDayRuns = 50000
	// 没有运行记录可参考时，计划格子按这么长画
	calendarDefaultDuration = 5 * time.Minute
)

type calendarTask struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	NameEN   string `json:"nameEn"`
	Category string `json:"category"`
	// Frequent 周期不超过一小时：不逐次出格子，见 days
	Frequent bool `json:"frequent"`
	// Duration 最近成功运行时长的中位数（秒），计划格子按它画
	Duration int64 `json:"duration"`
}

// calendarSlot 一格：已发生的运行（status 为运行状态），或按周期与错峰推算的下一次（status 为 planned）
type calendarSlot struct {
	TaskID    string     `json:"taskId"`
	GroupID   uuid.UUID  `json:"groupId"`
	Start     time.Time  `json:"start"`
	End       time.Time  `json:"end"`
	Status    string     `json:"status"`
	Partial   bool       `json:"partial,omitempty"`
	RunID     *uuid.UUID `json:"runId,omitempty"`
	SessionID *uuid.UUID `json:"sessionId,omitempty"`
	Error     string     `json:"error,omitempty"`
}

// calendarDay 高频任务某组某天的运行汇总，day 按请求的时区
type calendarDay struct {
	TaskID  string    `json:"taskId"`
	GroupID uuid.UUID `json:"groupId"`
	Day     string    `json:"day"`
	Runs    int       `json:"runs"`
	Failed  int       `json:"failed"`
}

type calendarWindow struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

type taskCalendar struct {
	Tasks       []calendarTask   `json:"tasks"`
	Slots       []calendarSlot   `json:"slots"`
	Days        []calendarDay    `json:"days"`
	Maintenance []calendarWindow `json:"maintenance"`
	// Truncated 计划或运行记录超过上限，日历只画了一部分
	Truncated bool `json:"truncated"`
}

// mapTaskCalendar 定时任务日历：只读，把 [from, to) 内已发生的运行和接下来的计划排成格子
func mapTaskCalendar(api *http.ServeMux, db *ent.Client) {
	api.HandleFunc("GET /api/tasks/calendar", func(w http.ResponseWriter, r *http.Request) {
		scope, ok := requireScope(w, r, db, "viewer")
		if !ok {
			return
		}
		q := r.URL.Query()
		from, err1 := time.Parse(time.RFC3339, q.Get("from"))
		to, err2 := time.Parse(time.RFC3339, q.Get("to"))
		if err1 != nil || err2 != nil || !to.After(from) || to.Sub(from) > calendarMaxSpan {
			http.Error(w, "from / to 须为 RFC3339 时间，且跨度不超过 43 天", http.StatusBadRequest)
			return
		}
		loc, err := time.LoadLocation(q.Get("tz"))
		if err != nil || q.Get("tz") == "" {
			http.Error(w, "tz 须为 IANA 时区名", http.StatusBadRequest)
			return
		}
		tasks, groups, visible, err := visibleTasks(r.Context(), db, scope)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		out, err := buildCalendar(r, db, tasks, groups, visible, from, to, loc)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, out)
	})
}

func buildCalendar(r *http.Request, db *ent.Client, tasks []*ent.Task, groups []*ent.Group, visible map[uuid.UUID]bool, from, to time.Time, loc *time.Location) (taskCalendar, error) {
	ctx := r.Context()
	out := taskCalendar{Tasks: []calendarTask{}, Slots: []calendarSlot{}, Days: []calendarDay{}, Maintenance: []calendarWindow{}}
	if cfg := maintenanceConfig(); cfg != nil {
		for _, win := range cfg.Windows(from, to) {
			out.Maintenance = append(out.Maintenance, calendarWindow{Start: win[0], End: win[1]})
		}
	}
	ids := make([]string, len(tasks))
	for i, t := range tasks {
		ids[i] = t.ID
	}
	durations, err := medianDurations(r, db, ids)
	if err != nil {
		return out, err
	}
	now := time.Now()
	frequent := map[string]bool{}
	for _, t := range tasks {
		spec := t.Schedule
		if t.CustomSchedule != nil {
			spec = *t.CustomSchedule
		}
		ct := calendarTask{ID: t.ID, Name: t.Name, NameEN: t.NameEn, Category: t.Category, Duration: int64(calendarDefaultDuration / time.Second)}
		if d, ok := durations[t.ID]; ok {
			ct.Duration = int64(d / time.Second)
		}
		sched, err := schedule.ParseSchedule(spec)
		if err == nil {
			first := sched.Next(from)
			ct.Frequent = !first.IsZero() && schedule.Period(sched, first) <= calendarFrequent
		}
		frequent[t.ID] = ct.Frequent
		out.Tasks = append(out.Tasks, ct)
		if err != nil || ct.Frequent {
			continue
		}
		for _, g := range groups {
			if (t.TargetGroup != "*" && g.Name != t.TargetGroup) || !schedule.EnabledFor(t, g.ID) {
				continue
			}
			for fire := schedule.NextRun(sched, t.ID, g.ID, later(now, from)); !fire.IsZero() && fire.Before(to); fire = schedule.NextRun(sched, t.ID, g.ID, fire) {
				if len(out.Slots) >= calendarMaxPlanned {
					out.Truncated = true
					break
				}
				out.Slots = append(out.Slots, calendarSlot{TaskID: t.ID, GroupID: g.ID, Start: fire, End: fire.Add(time.Duration(ct.Duration) * time.Second), Status: "planned"})
			}
		}
	}

	// 高频任务的运行只按天计数：单独查、只取计数用的列，不挤占逐条格子的额度。
	// 跨过 from 的长运行也要画出来；运行不会超过一天，往前多看一天即可。超限时留最近的。
	var slotIDs, dayIDs []string
	for _, id := range ids {
		if frequent[id] {
			dayIDs = append(dayIDs, id)
		} else {
			slotIDs = append(slotIDs, id)
		}
	}
	runsOf := func(ids []string, limit int, fields ...string) ([]*ent.TaskRun, error) {
		rq := db.TaskRun.Query().Where(taskrun.TaskIDIn(ids...), taskrun.StartedAtGTE(from.Add(-24*time.Hour)), taskrun.StartedAtLT(to))
		if visible != nil {
			rq = rq.Where(taskrun.GroupIDIn(slices.Collect(maps.Keys(visible))...))
		}
		found, err := rq.Order(ent.Desc(taskrun.FieldStartedAt)).Limit(limit + 1).Select(fields...).All(ctx)
		if len(found) > limit {
			found, out.Truncated = found[:limit], true
		}
		return found, err
	}
	runs, err := runsOf(slotIDs, calendarMaxRuns)
	if err != nil {
		return out, err
	}
	dayRuns, err := runsOf(dayIDs, calendarMaxDayRuns, taskrun.FieldTaskID, taskrun.FieldGroupID, taskrun.FieldStartedAt, taskrun.FieldFinishedAt, taskrun.FieldStatus)
	if err != nil {
		return out, err
	}
	runs = append(runs, dayRuns...)
	var sessions []uuid.UUID
	for _, x := range runs {
		if x.SessionID != nil && !frequent[x.TaskID] {
			sessions = append(sessions, *x.SessionID)
		}
	}
	partial, err := db.AgentSession.Query().Where(agentsession.IDIn(sessions...), agentsession.ErrorEQ(agentchat.PartialNote)).IDs(ctx)
	if err != nil {
		return out, err
	}
	type dayKey struct {
		task  string
		group uuid.UUID
		day   string
	}
	days := map[dayKey]*calendarDay{}
	for _, x := range runs {
		end := now
		if x.FinishedAt != nil {
			end = *x.FinishedAt
		}
		if end.Before(from) {
			continue
		}
		if frequent[x.TaskID] {
			if x.StartedAt.Before(from) {
				continue
			}
			key := dayKey{x.TaskID, x.GroupID, x.StartedAt.In(loc).Format(time.DateOnly)}
			d := days[key]
			if d == nil {
				d = &calendarDay{TaskID: key.task, GroupID: key.group, Day: key.day}
				days[key] = d
			}
			d.Runs++
			if x.Status == "failed" || x.Status == "interrupted" {
				d.Failed++
			}
			continue
		}
		s := calendarSlot{TaskID: x.TaskID, GroupID: x.GroupID, Start: x.StartedAt, End: end, Status: x.Status, RunID: &x.ID, SessionID: x.SessionID}
		if x.SessionID != nil {
			s.Partial = slices.Contains(partial, *x.SessionID)
		}
		if x.Error != nil {
			s.Error = string([]rune(*x.Error)[:min(len([]rune(*x.Error)), 300)])
		}
		out.Slots = append(out.Slots, s)
	}
	for _, d := range days {
		out.Days = append(out.Days, *d)
	}
	slices.SortFunc(out.Days, func(a, b calendarDay) int {
		return cmp.Or(strings.Compare(a.Day, b.Day), strings.Compare(a.TaskID, b.TaskID), strings.Compare(a.GroupID.String(), b.GroupID.String()))
	})
	return out, nil
}

// medianDurations 每个任务最近 20 次成功运行时长的中位数
func medianDurations(r *http.Request, db *ent.Client, ids []string) (map[string]time.Duration, error) {
	runs, err := db.TaskRun.Query().
		Where(taskrun.TaskIDIn(ids...), taskrun.StatusEQ("succeeded"), taskrun.FinishedAtNotNil(), taskrun.StartedAtGT(time.Now().AddDate(0, 0, -30))).
		Order(ent.Desc(taskrun.FieldStartedAt)).
		Select(taskrun.FieldTaskID, taskrun.FieldStartedAt, taskrun.FieldFinishedAt).All(r.Context())
	if err != nil {
		return nil, err
	}
	samples := map[string][]time.Duration{}
	for _, x := range runs {
		if len(samples[x.TaskID]) < 20 {
			samples[x.TaskID] = append(samples[x.TaskID], x.FinishedAt.Sub(x.StartedAt))
		}
	}
	out := map[string]time.Duration{}
	for id, ds := range samples {
		slices.Sort(ds)
		out[id] = max(ds[len(ds)/2], time.Minute)
	}
	return out, nil
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
