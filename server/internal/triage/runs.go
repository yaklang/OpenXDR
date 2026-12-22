package triage

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	"entgo.io/ent/dialect/sql"
	"openxdr/server/ent"
	"openxdr/server/ent/incident"
	"openxdr/server/ent/triagerun"
	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/incidentwork"
	"openxdr/server/internal/review"
)

type timingKey struct{}
type runTiming struct {
	mu          sync.Mutex
	tools       []map[string]any
	modelMS     int64
	toolMS      int64
	modelCalls  int
	toolCalls   int
	toolErrors  int
	input       int
	output      int
	cacheRead   int
	cacheWrite  int
	reasoning   int
	bounces     int
	delegations int
}

type runTimingSnapshot struct {
	tools       []map[string]any
	modelMS     int64
	toolMS      int64
	modelCalls  int
	toolCalls   int
	toolErrors  int
	input       int
	output      int
	cacheRead   int
	cacheWrite  int
	reasoning   int
	bounces     int
	delegations int
}

func (r *runTiming) addModelCall(ms int64) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.modelCalls++
	r.modelMS += ms
	r.mu.Unlock()
}

func (r *runTiming) addUsage(input, output, cacheRead, cacheWrite, reasoning, calls int) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.input += input
	r.output += output
	r.cacheRead += cacheRead
	r.cacheWrite += cacheWrite
	r.reasoning += reasoning
	r.modelCalls += calls
	r.mu.Unlock()
}

func (r *runTiming) addModelDuration(ms int64) {
	if r == nil || ms <= 0 {
		return
	}
	r.mu.Lock()
	r.modelMS += ms
	r.mu.Unlock()
}

func (r *runTiming) recordTool(detail map[string]any, elapsedMS int64, failed bool) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.toolCalls++
	r.toolMS += elapsedMS
	r.tools = append(r.tools, detail)
	if failed {
		r.toolErrors++
	}
	r.mu.Unlock()
}

func (r *runTiming) addBounce() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.bounces++
	r.mu.Unlock()
}

func (r *runTiming) addDelegation() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.delegations++
	r.mu.Unlock()
}

func (r *runTiming) snapshot() runTimingSnapshot {
	if r == nil {
		return runTimingSnapshot{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return runTimingSnapshot{
		tools:       slices.Clone(r.tools),
		modelMS:     r.modelMS,
		toolMS:      r.toolMS,
		modelCalls:  r.modelCalls,
		toolCalls:   r.toolCalls,
		toolErrors:  r.toolErrors,
		input:       r.input,
		output:      r.output,
		cacheRead:   r.cacheRead,
		cacheWrite:  r.cacheWrite,
		reasoning:   r.reasoning,
		bounces:     r.bounces,
		delegations: r.delegations,
	}
}

func timingFrom(ctx context.Context) *runTiming {
	v, _ := ctx.Value(timingKey{}).(*runTiming)
	return v
}

func (e *Engine) chat(ctx context.Context, msgs []Message, tools []Tool) (Message, error) {
	if err := e.checkInvestigationScope(ctx); err != nil {
		return Message{}, err
	}
	start := time.Now()
	defer func() {
		if r := timingFrom(ctx); r != nil {
			r.addModelCall(time.Since(start).Milliseconds())
		}
	}()
	return e.LLM.Chat(ctx, msgs, tools)
}

// readyAt 是可开始排队的时刻，普通新证据扣除冷却期；旧版重开没有时间记录，不伪造等待时间。
func (e *Engine) runTrigger(inc *ent.Incident) (string, *time.Time) {
	if inc.Status == "open" {
		if inc.TriageCount == 0 {
			return "initial", &inc.CreatedAt
		}
		return "reopened", nil
	}
	if inc.UrgentAt != nil && (inc.TriagedAt == nil || inc.UrgentAt.After(*inc.TriagedAt)) {
		return "urgent", inc.UrgentAt
	}
	if needsCapabilityUpgrade(inc) {
		if inc.TriagedAt == nil {
			return capabilityTrigger, nil
		}
		ready := inc.TriagedAt.Add(get(e.Cooldown))
		return capabilityTrigger, &ready
	}
	if workFollowup(inc, time.Now()) {
		return "autonomy_followup", inc.WorkNextCheckAt
	}
	ready := inc.EvidenceAt
	if ready != nil && inc.TriagedAt != nil {
		end := inc.TriagedAt.Add(get(e.Cooldown))
		if end.After(*ready) {
			ready = &end
		}
	}
	return "evidence", ready
}

// 执行身份和尝试记录同事务创建；抢占失败不留假尝试，接管时旧尝试明确记为中断。
func (e *Engine) beginRun(ctx context.Context, inc *ent.Incident, started time.Time, model string) (*ent.TriageRun, error) {
	tx, err := e.DB.Tx(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	claim := tx.Incident.Update().Where(incident.IDEQ(inc.ID), incident.TriageCountEQ(inc.TriageCount), incident.StatusIn("open", "triaged"),
		incident.Or(incident.TriageStartedAtIsNil(), incident.TriageHeartbeatAtIsNil(), incident.TriageHeartbeatAtLTE(started.Add(-RunningTTL)))).
		SetTriageStartedAt(started).SetTriageHeartbeatAt(started)
	if workFollowup(inc, started) {
		claim.Where(incidentwork.Due(started))
	}
	if needsCapabilityUpgrade(inc) {
		claim.Where(capabilityDue(started, get(e.Cooldown)))
	}
	n, err := claim.Save(ctx)
	if err != nil || n == 0 {
		return nil, err
	}
	if _, err = tx.TriageRun.Update().Where(triagerun.IncidentIDEQ(inc.ID), triagerun.StatusEQ(triagerun.StatusRunning)).
		SetStatus(triagerun.StatusInterrupted).SetErrorCode("lease_replaced").SetFinishedAt(started).Save(ctx); err != nil {
		return nil, err
	}
	current, err := tx.Incident.Get(ctx, inc.ID)
	if err != nil {
		return nil, err
	}
	reason, ready := e.runTrigger(current)
	if current.TriageRetryAt != nil && ready != nil && current.TriageRetryAt.After(*ready) {
		ready = current.TriageRetryAt
	}
	if reason == "autonomy_followup" && current.Work != nil {
		work := *current.Work
		work.Attempts++
		if err := tx.Incident.UpdateOneID(inc.ID).SetWork(&work).Exec(ctx); err != nil {
			return nil, err
		}
	}
	row, err := tx.TriageRun.Create().SetIncidentID(inc.ID).SetStartedAt(started).SetNillableReadyAt(ready).SetTrigger(reason).SetModel(model).Save(ctx)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return row, nil
}

// 推理服务没给出回答的失败（超时、连不上）：怪不到证据或模型输出上，不消耗按次数封顶的重研判资格
const (
	inferenceTimeout = "inference_timeout"
	transportFailure = "inference_unreachable"
)

func runUpdate(db *ent.Client, row *ent.TriageRun, timing *runTiming, finished time.Time) *ent.TriageRunUpdateOne {
	snap := timing.snapshot()
	return db.TriageRun.UpdateOneID(row.ID).Where(triagerun.StatusEQ(triagerun.StatusRunning)).
		SetFinishedAt(finished).SetDurationMs(max(0, finished.Sub(row.StartedAt).Milliseconds())).
		SetToolDetails(snap.tools).SetModelMs(snap.modelMS).SetToolMs(snap.toolMS).SetModelCalls(snap.modelCalls).
		SetToolCalls(snap.toolCalls).SetToolErrors(snap.toolErrors).SetInputTokens(snap.input).SetOutputTokens(snap.output).
		SetCacheReadTokens(snap.cacheRead).SetCacheWriteTokens(snap.cacheWrite).SetReasoningTokens(snap.reasoning).
		SetValidationBounces(snap.bounces).SetDelegationCount(snap.delegations)
}

func (e *Engine) failRun(row *ent.TriageRun, timing *runTiming, stage string, cause error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	status := triagerun.StatusFailed
	if errors.Is(cause, context.Canceled) {
		status = triagerun.StatusInterrupted
		stage = "canceled"
	}
	if errors.Is(cause, context.DeadlineExceeded) {
		stage = "timeout"
	}
	var transport *LLMTransportError
	if errors.As(cause, &transport) {
		stage = transportFailure
		if transport.Timeout > 0 {
			// 推理没跑完，不是研判失败：记成中断，等稍后重试
			stage, status = inferenceTimeout, triagerun.StatusInterrupted
		}
	}
	if _, down := errors.AsType[airuntime.Outage](cause); down {
		stage = transportFailure
	}
	if err := runUpdate(e.DB, row, timing, time.Now()).SetStatus(status).SetErrorCode(stage).Exec(ctx); err != nil && !ent.IsNotFound(err) {
		slog.Error("保存研判尝试失败", "run", row.ID, "err", err)
	}
}

func workFollowup(inc *ent.Incident, now time.Time) bool {
	return inc.Status == "triaged" && !review.IsRetriage(inc) && !review.IsUrgent(inc) && !needsCapabilityUpgrade(inc) && inc.Work != nil && inc.Work.Owner == "ai" && inc.Work.Stage == "followup" && inc.Work.Attempts < incidentwork.MaxAttempts && inc.WorkNextCheckAt != nil && !inc.WorkNextCheckAt.After(now)
}

// 断服不缩减证据、不消费调查预算。只撤销 beginRun 对同一份跟进计划的计数，
// 不能用排队快照覆盖期间的人工接管或新证据，也不把到期时间再推后几小时。
func (e *Engine) deferOutage(ctx context.Context, inc *ent.Incident, now time.Time) error {
	upd := e.DB.Incident.Update().Where(incident.IDEQ(inc.ID), incident.StatusEQ(inc.Status), incident.TriageCountEQ(inc.TriageCount)).SetTriageRetryAt(now.Add(backoffBase))
	if workFollowup(inc, now) {
		claimed := *inc.Work
		claimed.Attempts++
		raw, err := json.Marshal(claimed)
		if err != nil {
			return err
		}
		upd.Where(func(s *sql.Selector) {
			s.Where(sql.P(func(b *sql.Builder) {
				b.Ident(s.C(incident.FieldWork)).WriteString(" = ").Arg(string(raw)).WriteString("::jsonb")
			}))
		}).SetWork(inc.Work)
	}
	return upd.Exec(ctx)
}
