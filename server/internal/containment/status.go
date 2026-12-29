package containment

import (
	"context"
	"time"

	"openxdr/server/ent"
	entcontainment "openxdr/server/ent/containment"
	"openxdr/server/ent/predicate"
)

func dispatchedSince(since time.Time) predicate.Containment {
	return entcontainment.Or(entcontainment.ApprovedAtGTE(since),
		entcontainment.And(entcontainment.ApprovedAtIsNil(), entcontainment.CreatedAtGTE(since)))
}

// Status 自主响应的开关、范围与熔断计数，给页面展示
type Status struct {
	Enabled          bool   `json:"enabled"`
	Scope            string `json:"scope,omitempty"`
	TTLHours         int    `json:"ttlHours,omitempty"`
	MaxPerHour       int    `json:"maxPerHour,omitempty"`
	ExecutedLastHour int    `json:"executedLastHour"`
	PendingLastHour  int    `json:"pendingLastHour"`
	Pending          int    `json:"pending"`
	HeldLastHour     int    `json:"heldLastHour"`
	Active           int    `json:"active"`
	// 熔断中：一小时内已生效与待确认的处置达到上限，新的决定只记录不执行
	Tripped           bool `json:"tripped"`
	IntelIPMaxPerHour int  `json:"intelIPMaxPerHour,omitempty"`
	IntelIPLastHour   int  `json:"intelIPLastHour"`
	IntelIPTripped    bool `json:"intelIPTripped,omitempty"`
	// 没开 RESPONSE_ENABLED，控制台开关无效
	Unavailable   bool `json:"unavailable,omitempty"`
	EnabledLocked bool `json:"enabledLocked,omitempty"`
	ScopeLocked   bool `json:"scopeLocked,omitempty"`
}

// StatusOf 熔断计数不含 WAF 与网关上定时的封锁，那边另有限额（见 executor.go、gateway.go）。engine 为 nil 表示没开 RESPONSE_ENABLED；计数照样给，开关之前留下的记录也要看得到
func StatusOf(ctx context.Context, db *ent.Client, engine *Engine) (Status, error) {
	now := time.Now()
	if engine != nil {
		now = engine.now()
	}
	hour := now.Add(-time.Hour)
	recent := db.Containment.Query().Where(dispatchedSince(hour), entcontainment.KindNEQ(KindBlockAddress), entcontainment.BlockHoursEQ(0))
	executedQuery := recent.Clone().Where(
		entcontainment.StateIn(entcontainment.StateActive, entcontainment.StateExpired, entcontainment.StateExecuted, entcontainment.StateLifted))
	pendingQuery := recent.Clone().Where(entcontainment.StateEQ(entcontainment.StatePending))
	if engine != nil && engine.AutoBlockIntelIP {
		executedQuery.Where(entcontainment.Not(intelIPBlock()))
		pendingQuery.Where(entcontainment.Not(intelIPBlock()))
	}
	executed, err := executedQuery.Count(ctx)
	if err != nil {
		return Status{}, err
	}
	pendingLastHour, err := pendingQuery.Count(ctx)
	if err != nil {
		return Status{}, err
	}
	held, err := db.Containment.Query().Where(entcontainment.CreatedAtGTE(hour), entcontainment.StateEQ(entcontainment.StateHeld)).Count(ctx)
	if err != nil {
		return Status{}, err
	}
	active, err := db.Containment.Query().Where(entcontainment.StateEQ(entcontainment.StateActive)).Count(ctx)
	if err != nil {
		return Status{}, err
	}
	pending, err := db.Containment.Query().Where(entcontainment.StateEQ(entcontainment.StatePending)).Count(ctx)
	if err != nil {
		return Status{}, err
	}
	st := Status{ExecutedLastHour: executed, PendingLastHour: pendingLastHour, Pending: pending, HeldLastHour: held, Active: active, Unavailable: engine == nil}
	if engine == nil {
		return st, nil
	}
	v, err := engine.Config.Load(ctx)
	if err != nil {
		return Status{}, err
	}
	st.Enabled, st.Scope, st.EnabledLocked, st.ScopeLocked = v.Enabled, v.Scope, v.EnabledLocked, v.ScopeLocked
	st.TTLHours, st.MaxPerHour = int(get(engine.TTL)/time.Hour), get(engine.MaxPerHour)
	st.Tripped = v.Enabled && (executed+pendingLastHour) >= st.MaxPerHour
	if engine.AutoBlockIntelIP {
		st.IntelIPMaxPerHour = engine.intelIPLimit()
		st.IntelIPLastHour, err = recent.Where(intelIPBlock(),
			entcontainment.StateIn(entcontainment.StatePending, entcontainment.StateActive, entcontainment.StateExpired, entcontainment.StateExecuted, entcontainment.StateLifted)).Count(ctx)
		if err != nil {
			return Status{}, err
		}
		st.IntelIPTripped = v.Enabled && st.IntelIPLastHour >= st.IntelIPMaxPerHour
	}
	return st, nil
}
