package upload

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/google/uuid"

	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/connector"
	"openxdr/server/internal/review"
	"openxdr/server/internal/sigma"
	"openxdr/server/internal/telemetry/payload"
)

// 11 类事件 class_uid（见 documentation/01-overview/events.md）与来源白名单。
var allClassUIDs = []int{1001, 1005, 1007, 2004, 3002, 4001, 4003, 5001, 5020, 201002, 100001}
var allSources = []string{"agent", "sensor", "syslog", "suricata", "ntopng", "nprobe", connector.Source}

// catalogRule 在规则目录里按 ID 查找（不含时序规则）。
func (c *collector) catalogRule(id string) *sigma.Rule {
	if c.svc == nil || c.svc.src.Rules == nil {
		return nil
	}
	for _, r := range c.svc.src.Rules.Rules() {
		if r != nil && r.ID == id {
			return r
		}
	}
	return nil
}

// normalizeRuleID 归一化规则 ID：情报去 IOC 值、自定义规则假名化，其余原样。
func (c *collector) normalizeRuleID(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return ""
	}
	if strings.HasPrefix(id, "intel:") {
		parts := strings.SplitN(id, ":", 3)
		if len(parts) == 3 && parts[2] != "" {
			return "intel:" + parts[1]
		}
		return id
	}
	if strings.HasPrefix(id, "suricata:") || strings.HasPrefix(id, "temporal:") || strings.HasPrefix(id, "xdr:") {
		return id
	}
	if r := c.catalogRule(id); r != nil {
		if r.Custom {
			return c.customRuleID(id)
		}
		return id
	}
	if _, err := uuid.Parse(id); err == nil {
		return id
	}
	return c.customRuleID(id)
}

// customRuleID 自定义规则 ID 归一化为 custom:<hmac16>（与假名令牌同一盐与规范化）。
func (c *collector) customRuleID(id string) string {
	tok := c.ps.CustomRule(id)
	tok = strings.TrimPrefix(tok, "<custom#")
	tok = strings.TrimSuffix(tok, ">")
	return "custom:" + tok
}

// ruleKind 规则类别。
func (c *collector) ruleKind(id string) string {
	switch {
	case strings.HasPrefix(id, "intel:"):
		return "intel"
	case strings.HasPrefix(id, "suricata:"):
		return "suricata"
	case strings.HasPrefix(id, connector.RulePrefix):
		return "connector"
	case strings.HasPrefix(id, "temporal:"):
		return "temporal"
	case strings.HasPrefix(id, "xdr:"):
		return "synthetic"
	}
	if r := c.catalogRule(id); r != nil {
		if r.Custom {
			return "custom"
		}
		if r.Kind != "" {
			return "temporal"
		}
		return "builtin"
	}
	if _, err := uuid.Parse(id); err == nil {
		return "temporal"
	}
	return "custom"
}

// collectDetection 采集检测与研判层（昨日）。
func (c *collector) collectDetection(ctx context.Context) (*payload.DetectionTier, error) {
	out := &payload.DetectionTier{}
	funnel, err := c.detectFunnel(ctx)
	if err != nil {
		return nil, err
	}
	out.Funnel = funnel
	rules, err := c.detectRules(ctx)
	if err != nil {
		return nil, err
	}
	out.Rules = rules
	runs, err := c.detectTriageRuns(ctx)
	if err != nil {
		return nil, err
	}
	out.TriageRuns = runs
	tools, err := c.detectTriageTools(ctx)
	if err != nil {
		return nil, err
	}
	out.TriageTools = tools
	verdicts, err := c.detectVerdicts(ctx)
	if err != nil {
		return nil, err
	}
	out.Verdicts = verdicts
	accuracy, err := c.detectAccuracy(ctx)
	if err != nil {
		return nil, err
	}
	out.Accuracy = accuracy
	suppressions, err := c.detectSuppressions(ctx)
	if err != nil {
		return nil, err
	}
	out.Suppressions = suppressions
	automation, err := c.detectAutomation(ctx)
	if err != nil {
		return nil, err
	}
	out.Automation = automation
	closure, err := c.detectClosureReview(ctx)
	if err != nil {
		return nil, err
	}
	out.ClosureReview = closure
	findings, err := c.detectFindings(ctx)
	if err != nil {
		return nil, err
	}
	out.Findings = findings
	return out, nil
}

// detectFunnel 事件→告警→事件→结案漏斗。
func (c *collector) detectFunnel(ctx context.Context) ([]payload.FunnelRow, error) {
	row := payload.FunnelRow{
		Day:            c.dayStr,
		EventsByClass:  map[string]string{},
		EventsBySource: map[string]string{},
		ClosedByKind:   map[string]string{},
	}
	// 事件量：当日分区 pg_class.reltuples 估算
	var eventsEst float64
	part := "events_p" + c.day.Format("20060102")
	if err := c.rows(ctx, `SELECT coalesce((SELECT reltuples FROM pg_class WHERE relname = $1), 0)`, []any{part}, func(rows *sql.Rows) error {
		return rows.Scan(&eventsEst)
	}); err != nil {
		return nil, fmt.Errorf("事件估算失败: %w", err)
	}
	// 若分区无统计信息，回退直接 count（昨日数据量可控）
	if eventsEst <= 0 {
		var n int64
		if err := c.rows(ctx, `SELECT count(*) FROM events WHERE ts >= $1 AND ts < $2`, []any{c.from, c.to}, func(rows *sql.Rows) error {
			return rows.Scan(&n)
		}); err != nil {
			return nil, fmt.Errorf("事件计数失败: %w", err)
		}
		eventsEst = float64(n)
	}
	row.Events = payload.BucketCount(int64(eventsEst))

	classCounts := map[int]int64{}
	if err := c.rows(ctx, `SELECT class_uid, count(*) FROM events WHERE ts >= $1 AND ts < $2 GROUP BY 1`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		var uid int
		var n int64
		if err := rows.Scan(&uid, &n); err != nil {
			return err
		}
		classCounts[uid] = n
		return nil
	}); err != nil {
		return nil, fmt.Errorf("事件按类计数失败: %w", err)
	}
	for _, uid := range allClassUIDs {
		row.EventsByClass[fmt.Sprintf("%d", uid)] = payload.BucketCount(classCounts[uid])
	}
	sourceCounts := map[string]int64{}
	if err := c.rows(ctx, `SELECT coalesce(source,''), count(*) FROM events WHERE ts >= $1 AND ts < $2 GROUP BY 1`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		var s string
		var n int64
		if err := rows.Scan(&s, &n); err != nil {
			return err
		}
		sourceCounts[s] = n
		return nil
	}); err != nil {
		return nil, fmt.Errorf("事件按来源计数失败: %w", err)
	}
	for _, s := range allSources {
		row.EventsBySource[s] = payload.BucketCount(sourceCounts[s])
	}

	// 告警
	var alertsRaw, alertsDedup int64
	if err := c.rows(ctx, `SELECT count(*), coalesce(sum(count),0) FROM alerts WHERE ts >= $1 AND ts < $2`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		return rows.Scan(&alertsRaw, &alertsDedup)
	}); err != nil {
		return nil, fmt.Errorf("告警计数失败: %w", err)
	}
	row.AlertsRaw = payload.BucketCount(alertsRaw)
	row.AlertsDedup = payload.BucketCount(alertsDedup)

	// 事件（incidents）
	var created, closed, fp, auth, openAtEnd int64
	if err := c.rows(ctx, `SELECT count(*) FROM incidents WHERE created_at >= $1 AND created_at < $2`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		return rows.Scan(&created)
	}); err != nil {
		return nil, fmt.Errorf("incident 创建计数失败: %w", err)
	}
	if err := c.rows(ctx, `SELECT
 count(*) FILTER (WHERE status = 'closed'),
 count(*) FILTER (WHERE status = 'false_positive'),
 count(*) FILTER (WHERE status = 'authorized')
FROM incidents WHERE resolved_at >= $1 AND resolved_at < $2`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		return rows.Scan(&closed, &fp, &auth)
	}); err != nil {
		return nil, fmt.Errorf("incident 结案计数失败: %w", err)
	}
	if err := c.rows(ctx, `SELECT count(*) FROM incidents WHERE created_at < $1 AND status IN ('open','triaged')
 AND (resolved_at IS NULL OR resolved_at >= $1)`, []any{c.to}, func(rows *sql.Rows) error {
		return rows.Scan(&openAtEnd)
	}); err != nil {
		return nil, fmt.Errorf("incident 期末未结计数失败: %w", err)
	}
	row.IncidentsCreated = payload.BucketCount(created)
	row.IncidentsClosed = payload.BucketCount(closed)
	row.IncidentsFalsePositive = payload.BucketCount(fp)
	row.IncidentsAuthorized = payload.BucketCount(auth)
	row.IncidentsOpenAtEnd = payload.BucketCount(openAtEnd)

	// 结案方式（与 accuracy 同口径）
	kindCounts := map[string]int64{}
	if err := c.rows(ctx, `WITH done AS (
 SELECT i.status, coalesce(i.resolved_by,'') AS resolved_by, coalesce(i.resolution_source,'') AS resolution_source
 FROM incidents i
 WHERE i.status IN ('closed','authorized','false_positive')
   AND coalesce(i.resolved_at, i.created_at) >= $1 AND coalesce(i.resolved_at, i.created_at) < $2
)
SELECT CASE
 WHEN resolution_source = 'external_integration' THEN 'external'
 WHEN resolved_by = $3 AND resolution_source IN ('ai_review','ops_session') THEN 'aiAuto'
 WHEN resolved_by = $3 AND resolution_source = '' THEN 'system'
 WHEN resolution_source <> '' THEN 'aiAdopted'
 ELSE 'human' END AS kind, count(*)
FROM done GROUP BY 1`, []any{c.from, c.to, review.ClosedBy}, func(rows *sql.Rows) error {
		var k string
		var n int64
		if err := rows.Scan(&k, &n); err != nil {
			return err
		}
		kindCounts[k] = n
		return nil
	}); err != nil {
		return nil, fmt.Errorf("结案方式计数失败: %w", err)
	}
	for _, k := range []string{"human", "aiAdopted", "aiAuto", "system", "external"} {
		row.ClosedByKind[k] = payload.BucketCount(kindCounts[k])
	}
	return []payload.FunnelRow{row}, nil
}

// detectRules 昨日有告警或结案的规则各一行。
func (c *collector) detectRules(ctx context.Context) ([]payload.RuleRow, error) {
	type agg struct {
		raw, dedup, maxSev                          int64
		closedMal, closedFP, closedAuth, closedAuto int64
	}
	byRule := map[string]*agg{}
	get := func(id string) *agg {
		if byRule[id] == nil {
			byRule[id] = &agg{}
		}
		return byRule[id]
	}
	if err := c.rows(ctx, `SELECT rule_id, count(*), coalesce(sum(count),0), coalesce(max(severity),0)
FROM alerts WHERE ts >= $1 AND ts < $2 GROUP BY 1`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		var id string
		var raw, dedup, sev int64
		if err := rows.Scan(&id, &raw, &dedup, &sev); err != nil {
			return err
		}
		a := get(c.normalizeRuleID(id))
		a.raw += raw
		a.dedup += dedup
		if sev > a.maxSev {
			a.maxSev = sev
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("规则告警聚合失败: %w", err)
	}
	if err := c.rows(ctx, `SELECT a.rule_id,
 count(DISTINCT a.incident_id) FILTER (WHERE i.status = 'closed' AND coalesce(i.resolved_by,'') <> $3),
 count(DISTINCT a.incident_id) FILTER (WHERE i.status = 'false_positive' AND coalesce(i.resolved_by,'') <> $3),
 count(DISTINCT a.incident_id) FILTER (WHERE i.status = 'authorized'),
 count(DISTINCT a.incident_id) FILTER (WHERE i.status = 'false_positive' AND coalesce(i.resolved_by,'') = $3)
FROM alerts a JOIN incidents i ON i.id = a.incident_id
WHERE i.resolved_at >= $1 AND i.resolved_at < $2 AND a.incident_id IS NOT NULL
GROUP BY 1`, []any{c.from, c.to, review.ClosedBy}, func(rows *sql.Rows) error {
		var id string
		var mal, fp, auth, auto int64
		if err := rows.Scan(&id, &mal, &fp, &auth, &auto); err != nil {
			return err
		}
		a := get(c.normalizeRuleID(id))
		a.closedMal += mal
		a.closedFP += fp
		a.closedAuth += auth
		a.closedAuto += auto
		return nil
	}); err != nil {
		return nil, fmt.Errorf("规则结案聚合失败: %w", err)
	}
	ids := make([]string, 0, len(byRule))
	for id := range byRule {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]payload.RuleRow, 0, len(ids))
	for _, id := range ids {
		a := byRule[id]
		sev := int(a.maxSev)
		if r := c.catalogRule(id); r != nil {
			sev = int(r.Severity)
		} else if r := c.findCatalogByNormalized(id); r != nil {
			sev = int(r.Severity)
		}
		if sev == 0 {
			sev = 3
		}
		out = append(out, payload.RuleRow{
			Day:                 c.dayStr,
			RuleID:              id,
			RuleKind:            c.ruleKind(id),
			Severity:            sev,
			AlertsRaw:           payload.BucketCount(a.raw),
			AlertsDedup:         payload.BucketCount(a.dedup),
			SuppressedHits:      "0",
			ClosedMalicious:     payload.BucketCount(a.closedMal),
			ClosedFalsePositive: payload.BucketCount(a.closedFP),
			ClosedAuthorized:    payload.BucketCount(a.closedAuth),
			ClosedBenignAuto:    payload.BucketCount(a.closedAuto),
		})
	}
	return out, nil
}

// findCatalogByNormalized 归一化后的规则 ID 反查目录里的严重级别。
func (c *collector) findCatalogByNormalized(norm string) *sigma.Rule {
	if c.svc == nil || c.svc.src.Rules == nil {
		return nil
	}
	for _, r := range c.svc.src.Rules.Rules() {
		if r == nil {
			continue
		}
		if c.normalizeRuleID(r.ID) == norm {
			return r
		}
	}
	return nil
}

// detectTriageRuns 研判运行按模型/触发/状态/错误码聚合。
func (c *collector) detectTriageRuns(ctx context.Context) ([]payload.TriageRunRow, error) {
	out := []payload.TriageRunRow{}
	err := c.rows(ctx, `SELECT coalesce(model,''), coalesce(trigger,''), coalesce(status,''), coalesce(error_code,''),
 count(*),
 coalesce(percentile_cont(0.5) WITHIN GROUP (ORDER BY coalesce(duration_ms,0)), 0),
 coalesce(percentile_cont(0.95) WITHIN GROUP (ORDER BY coalesce(duration_ms,0)), 0),
 coalesce(percentile_cont(0.95) WITHIN GROUP (ORDER BY coalesce(model_ms,0)), 0),
 coalesce(percentile_cont(0.95) WITHIN GROUP (ORDER BY coalesce(tool_ms,0)), 0),
 coalesce(avg(model_calls),0), coalesce(avg(tool_calls),0), coalesce(avg(tool_errors),0),
 coalesce(avg(validation_bounces),0), coalesce(avg(delegation_count),0),
 coalesce(avg(input_tokens),0), coalesce(avg(output_tokens),0), coalesce(avg(cache_read_tokens),0),
 coalesce(avg(cache_write_tokens),0), coalesce(avg(reasoning_tokens),0)
FROM triage_runs
WHERE started_at >= $1 AND started_at < $2 AND status IN ('succeeded','failed','interrupted')
GROUP BY 1,2,3,4`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		var model, trigger, status, errCode string
		var runs int64
		var d50, d95, m95, t95, mc, tc, te, vb, dc, in, outTok, cr, cw, re float64
		if err := rows.Scan(&model, &trigger, &status, &errCode, &runs, &d50, &d95, &m95, &t95, &mc, &tc, &te, &vb, &dc, &in, &outTok, &cr, &cw, &re); err != nil {
			return err
		}
		out = append(out, payload.TriageRunRow{
			Day:               c.dayStr,
			Model:             model,
			Trigger:           normalizeTrigger(trigger),
			Status:            status,
			ErrorCode:         normalizeTriageError(errCode),
			Runs:              payload.BucketCount(runs),
			DurationMsP50:     payload.BucketMs(d50),
			DurationMsP95:     payload.BucketMs(d95),
			ModelMsP95:        payload.BucketMs(m95),
			ToolMsP95:         payload.BucketMs(t95),
			ModelCalls:        payload.BucketCount(round64(mc)),
			ToolCalls:         payload.BucketCount(round64(tc)),
			ToolErrors:        payload.BucketCount(round64(te)),
			ValidationBounces: payload.BucketCount(round64(vb)),
			DelegationCount:   payload.BucketCount(round64(dc)),
			InputTokens:       payload.BucketTokens(round64(in)),
			OutputTokens:      payload.BucketTokens(round64(outTok)),
			CacheReadTokens:   payload.BucketTokens(round64(cr)),
			CacheWriteTokens:  payload.BucketTokens(round64(cw)),
			ReasoningTokens:   payload.BucketTokens(round64(re)),
		})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("研判运行聚合失败: %w", err)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Model != out[j].Model {
			return out[i].Model < out[j].Model
		}
		if out[i].Trigger != out[j].Trigger {
			return out[i].Trigger < out[j].Trigger
		}
		if out[i].Status != out[j].Status {
			return out[i].Status < out[j].Status
		}
		return out[i].ErrorCode < out[j].ErrorCode
	})
	return out, nil
}

func normalizeTrigger(t string) string {
	switch t {
	case "initial", "reopened", "urgent", "evidence", "capability_upgrade_v5", "autonomy_followup":
		return t
	default:
		return "other"
	}
}

func normalizeTriageError(e string) string {
	switch e {
	case "", "lease_replaced", "inference_timeout", "inference_unreachable", "canceled", "timeout", "context", "model_or_verdict", "persist":
		return e
	default:
		return "other"
	}
}

func round64(f float64) int64 {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0
	}
	return int64(math.Round(f))
}

// detectTriageTools 解析 tool_details 聚合工具调用、失败与截断。
func (c *collector) detectTriageTools(ctx context.Context) ([]payload.TriageToolRow, error) {
	type agg struct{ calls, errors, truncated int64 }
	byTool := map[string]*agg{}
	if err := c.rows(ctx, `SELECT coalesce(d->>'tool','unknown'),
 count(*),
 count(*) FILTER (WHERE coalesce((d->>'failed')::boolean, false)),
 count(*) FILTER (WHERE coalesce((d->>'truncated')::boolean, false))
FROM triage_runs t, jsonb_array_elements(coalesce(t.tool_details, '[]'::jsonb)) d
WHERE t.started_at >= $1 AND t.started_at < $2
GROUP BY 1`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		var tool string
		var calls, errs, trunc int64
		if err := rows.Scan(&tool, &calls, &errs, &trunc); err != nil {
			return err
		}
		tool = normalizeToolName(tool)
		a := byTool[tool]
		if a == nil {
			a = &agg{}
			byTool[tool] = a
		}
		a.calls += calls
		a.errors += errs
		a.truncated += trunc
		return nil
	}); err != nil {
		return nil, fmt.Errorf("研判工具聚合失败: %w", err)
	}
	names := make([]string, 0, len(byTool))
	for n := range byTool {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]payload.TriageToolRow, 0, len(names))
	for _, n := range names {
		a := byTool[n]
		out = append(out, payload.TriageToolRow{
			Day:       c.dayStr,
			Tool:      n,
			Calls:     payload.BucketCount(a.calls),
			Errors:    payload.BucketCount(a.errors),
			Truncated: payload.BucketCount(a.truncated),
		})
	}
	return out, nil
}

func normalizeToolName(t string) string {
	switch t {
	case "query_events", "query_event_raw", "query_event_context", "collect_endpoint_evidence",
		"host_alerts", "process_lineage", "process_baseline", "ask_controller", "query_traffic":
		return t
	default:
		return "unknown"
	}
}

// detectVerdicts 研判结论修订聚合（verdict_revisions）。
func (c *collector) detectVerdicts(ctx context.Context) ([]payload.VerdictRow, error) {
	type key struct {
		model, verdict, source, conf, downgrade string
	}
	type agg struct{ revisions int64 }
	byKey := map[key]*agg{}
	if err := c.rows(ctx, `SELECT coalesce(v.verdict_json->>'model', v.actor, ''), coalesce(v.verdict,''), coalesce(v.source,''),
 coalesce(v.confidence, 0), coalesce(v.downgrade_source,''),
 coalesce((v.verdict_json->>'adversarial_downgraded')::boolean, false),
 coalesce((v.verdict_json->>'gate_downgraded')::boolean, false),
 count(*)
FROM verdict_revisions v
WHERE v.created_at >= $1 AND v.created_at < $2
GROUP BY 1,2,3,4,5,6,7`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		var model, verdict, source, dgSrc string
		var conf float64
		var adv, gate bool
		var n int64
		if err := rows.Scan(&model, &verdict, &source, &conf, &dgSrc, &adv, &gate, &n); err != nil {
			return err
		}
		dg := normalizeDowngradeSource(dgSrc, adv, gate)
		k := key{
			model: model, verdict: normalizeVerdict(verdict), source: normalizeVerdictSource(source),
			conf: payload.BucketConfidence(conf), downgrade: dg,
		}
		if byKey[k] == nil {
			byKey[k] = &agg{}
		}
		byKey[k].revisions += n
		return nil
	}); err != nil {
		return nil, fmt.Errorf("结论修订聚合失败: %w", err)
	}
	keys := make([]key, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.model != b.model {
			return a.model < b.model
		}
		if a.verdict != b.verdict {
			return a.verdict < b.verdict
		}
		if a.source != b.source {
			return a.source < b.source
		}
		if a.conf != b.conf {
			return a.conf < b.conf
		}
		return a.downgrade < b.downgrade
	})
	out := make([]payload.VerdictRow, 0, len(keys))
	for _, k := range keys {
		a := byKey[k]
		out = append(out, payload.VerdictRow{
			Day:             c.dayStr,
			Model:           k.model,
			Verdict:         k.verdict,
			Source:          k.source,
			Confidence:      k.conf,
			Downgraded:      k.downgrade != "",
			DowngradeSource: k.downgrade,
			Revisions:       payload.BucketCount(a.revisions),
		})
	}
	return out, nil
}

func normalizeVerdict(v string) string {
	switch v {
	case "malicious", "suspicious", "benign":
		return v
	default:
		return "suspicious"
	}
}

func normalizeVerdictSource(s string) string {
	switch s {
	case "triage", "retriage", "enrichment", "copilot_followup":
		return s
	default:
		return "triage"
	}
}

func normalizeDowngradeSource(src string, adv, gate bool) string {
	switch src {
	case "enrichment":
		return "enrichment"
	case "copilot":
		return "copilot"
	case "adversarial":
		return "adversarial"
	case "gate":
		return "gate"
	}
	if adv {
		return "adversarial"
	}
	if gate {
		return "gate"
	}
	if src != "" {
		return "other"
	}
	return ""
}

// detectAccuracy 准确率交叉表（按 resolved_at 落昨日，口径同 /api/settings/ai/accuracy）。
func (c *collector) detectAccuracy(ctx context.Context) ([]payload.AccuracyRow, error) {
	const base = `WITH done AS (
 SELECT i.id, coalesce(i.title,'') AS title, i.status, coalesce(i.resolved_by,'') AS resolved_by,
  coalesce(i.resolved_at, i.created_at) AS resolved_at,
  i.ai_verdict->>'verdict' AS verdict, coalesce(i.ai_verdict->>'model','') AS model,
  CASE WHEN i.resolved_by = $3 THEN 'auto' WHEN i.resolution_source = 'external_integration' THEN 'external'
   WHEN i.resolution_source IS NOT NULL THEN 'adopted' ELSE 'reviewed' END AS kind
 FROM incidents i
 WHERE i.status IN ('closed','authorized','false_positive')
   AND coalesce(i.resolved_at, i.created_at) >= $1 AND coalesce(i.resolved_at, i.created_at) < $2
   AND i.ai_verdict->>'verdict' IN ('malicious','suspicious','benign'))`
	const sums = `count(*) FILTER (WHERE kind='reviewed'),
 count(*) FILTER (WHERE kind='reviewed' AND status<>'authorized' AND verdict='benign'),
 count(*) FILTER (WHERE kind='reviewed' AND verdict='benign' AND status='closed'),
 count(*) FILTER (WHERE kind='reviewed' AND status<>'authorized' AND verdict<>'benign'),
 count(*) FILTER (WHERE kind='reviewed' AND verdict<>'benign' AND status='false_positive'),
 count(*) FILTER (WHERE kind='reviewed' AND status='authorized'),
 count(*) FILTER (WHERE kind='adopted'),
 count(*) FILTER (WHERE kind='auto')`
	out := []payload.AccuracyRow{}
	scan := func(scope string) func(*sql.Rows) error {
		return func(rows *sql.Rows) error {
			var key string
			var reviewed, aiBenign, missed, aiAlarm, falseAlarm, authorized, adopted, auto int64
			if err := rows.Scan(&key, &reviewed, &aiBenign, &missed, &aiAlarm, &falseAlarm, &authorized, &adopted, &auto); err != nil {
				return err
			}
			if scope == "byRule" {
				key = c.normalizeRuleID(key)
			}
			out = append(out, payload.AccuracyRow{
				Day: c.dayStr, Scope: scope, Key: key,
				Reviewed:   payload.BucketCount(reviewed),
				AIBenign:   payload.BucketCount(aiBenign),
				Missed:     payload.BucketCount(missed),
				AIAlarm:    payload.BucketCount(aiAlarm),
				FalseAlarm: payload.BucketCount(falseAlarm),
				Authorized: payload.BucketCount(authorized),
				Adopted:    payload.BucketCount(adopted),
				Auto:       payload.BucketCount(auto),
			})
			return nil
		}
	}
	for _, q := range []struct {
		scope string
		sql   string
	}{
		{"total", base + ` SELECT '', ` + sums + ` FROM done`},
		{"byModel", base + ` SELECT model, ` + sums + ` FROM done GROUP BY 1`},
		{"byRule", base + ` SELECT a.rule_id, ` + sums + ` FROM done JOIN (SELECT DISTINCT incident_id, rule_id FROM alerts) a ON a.incident_id = done.id GROUP BY 1`},
	} {
		if err := c.rows(ctx, q.sql, []any{c.from, c.to, review.ClosedBy}, scan(q.scope)); err != nil {
			return nil, fmt.Errorf("准确率聚合失败: %w", err)
		}
	}
	return out, nil
}

// detectSuppressions 抑制记录按日聚合。
func (c *collector) detectSuppressions(ctx context.Context) ([]payload.SuppressionRow, error) {
	type key struct{ rule, status, createdBy, reviewedBy string }
	counts := map[key]int64{}
	if err := c.rows(ctx, `SELECT rule_id, coalesce(status,''), coalesce(created_by,''), coalesce(reviewed_by,''), coalesce(matched_count,0)
FROM suppressions WHERE created_at >= $1 AND created_at < $2`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		var rule, status, createdBy, reviewedBy string
		var matched int64
		if err := rows.Scan(&rule, &status, &createdBy, &reviewedBy, &matched); err != nil {
			return err
		}
		k := key{
			rule: c.normalizeRuleID(rule), status: normalizeSuppressionStatus(status),
			createdBy: suppressionCreatedBy(createdBy), reviewedBy: suppressionReviewedBy(reviewedBy),
		}
		counts[k] += matched
		return nil
	}); err != nil {
		return nil, fmt.Errorf("抑制聚合失败: %w", err)
	}
	keys := make([]key, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.rule != b.rule {
			return a.rule < b.rule
		}
		if a.status != b.status {
			return a.status < b.status
		}
		if a.createdBy != b.createdBy {
			return a.createdBy < b.createdBy
		}
		return a.reviewedBy < b.reviewedBy
	})
	out := make([]payload.SuppressionRow, 0, len(keys))
	for _, k := range keys {
		out = append(out, payload.SuppressionRow{
			Day:            c.dayStr,
			RuleID:         k.rule,
			Status:         k.status,
			CreatedByKind:  k.createdBy,
			ReviewedByKind: k.reviewedBy,
			MatchedCount:   payload.BucketCount(counts[k]),
		})
	}
	return out, nil
}

func normalizeSuppressionStatus(s string) string {
	switch s {
	case "active", "disabled", "proposed", "rejected":
		return s
	default:
		return "active"
	}
}

func suppressionCreatedBy(s string) string {
	switch {
	case s == "fp-stats":
		return "fp-stats"
	case s == "fp-stats-ai":
		return "fp-stats-ai"
	case s == "builtin":
		return "builtin"
	case strings.HasPrefix(s, "ai:"):
		return "api"
	default:
		return "human"
	}
}

func suppressionReviewedBy(s string) string {
	switch {
	case s == "":
		return ""
	case s == commandgate.ReviewerActor:
		return "ai-reviewer"
	default:
		return "human"
	}
}

// detectAutomation 已知自动化聚合：trusted_sources 与 alerts 的自动化标记。
func (c *collector) detectAutomation(ctx context.Context) ([]payload.AutomationRow, error) {
	type key struct{ kind, createdBy, cause string }
	type agg struct{ matched, revoked int64 }
	byKey := map[key]*agg{}
	add := func(k key, matched, revoked int64) {
		a := byKey[k]
		if a == nil {
			a = &agg{}
			byKey[k] = a
		}
		a.matched += matched
		a.revoked += revoked
	}
	// 可信来源（ssh_automation）
	if err := c.rows(ctx, `SELECT coalesce(origin,''), coalesce(revoke_cause,''),
 coalesce(matched_count,0),
 CASE WHEN revoked_at >= $1 AND revoked_at < $2 THEN 1 ELSE 0 END
FROM trusted_sources
WHERE (created_at >= $1 AND created_at < $2) OR (revoked_at >= $1 AND revoked_at < $2)`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		var origin, cause string
		var matched int64
		var revoked int64
		if err := rows.Scan(&origin, &cause, &matched, &revoked); err != nil {
			return err
		}
		add(key{kind: "ssh_automation", createdBy: automationCreatedBy(origin), cause: automationRevokeCause(cause)}, matched, revoked)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("可信来源聚合失败: %w", err)
	}
	// 告警上的自动化标记
	for _, q := range []struct {
		kind string
		cond string
	}{
		{"ssh_automation", "automation_id IS NOT NULL"},
		{"automation_watch", "automation_watch"},
		{"healthcheck", "healthcheck"},
		{"command_origin", "command_id IS NOT NULL"},
	} {
		var n int64
		if err := c.rows(ctx, `SELECT count(*) FROM alerts WHERE ts >= $1 AND ts < $2 AND `+q.cond, []any{c.from, c.to}, func(rows *sql.Rows) error {
			return rows.Scan(&n)
		}); err != nil {
			return nil, fmt.Errorf("告警自动化标记计数失败: %w", err)
		}
		if n > 0 {
			add(key{kind: q.kind}, n, 0)
		}
	}
	keys := make([]key, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.kind != b.kind {
			return a.kind < b.kind
		}
		if a.createdBy != b.createdBy {
			return a.createdBy < b.createdBy
		}
		return a.cause < b.cause
	})
	out := make([]payload.AutomationRow, 0, len(keys))
	for _, k := range keys {
		a := byKey[k]
		out = append(out, payload.AutomationRow{
			Day:           c.dayStr,
			Kind:          k.kind,
			MatchedAlerts: payload.BucketCount(a.matched),
			CreatedByKind: k.createdBy,
			Revoked:       payload.BucketCount(a.revoked),
			RevokeCause:   k.cause,
		})
	}
	return out, nil
}

func automationCreatedBy(origin string) string {
	switch origin {
	case "auto":
		return "auto"
	case "manual":
		return "human"
	default:
		return ""
	}
}

func automationRevokeCause(cause string) string {
	switch cause {
	case "":
		return ""
	case "expired":
		return "expired"
	case "manual":
		return "manual"
	case "verdict", "auto":
		return "auto"
	default:
		return "other"
	}
}

// detectClosureReview 结案复核审计聚合。
func (c *collector) detectClosureReview(ctx context.Context) ([]payload.ClosureReviewRow, error) {
	type key struct {
		preset, code string
		approved     bool
	}
	counts := map[key]int64{}
	if err := c.rows(ctx, `SELECT coalesce(a.detail,''), coalesce(i.status,''), coalesce(i.resolution_source,'')
FROM audit_logs a LEFT JOIN incidents i ON i.id::text = a.target
WHERE a.action = 'incident_closure_ai_reviewed' AND a.ts >= $1 AND a.ts < $2`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		var detail, status, source string
		if err := rows.Scan(&detail, &status, &source); err != nil {
			return err
		}
		approved, mechanism, rejected := parseClosureDetail(detail)
		preset := closurePreset(approved, mechanism, status, source)
		code := ""
		if !approved {
			code = closureRejectCode(rejected)
		}
		k := key{preset: preset, code: code, approved: approved}
		counts[k]++
		return nil
	}); err != nil {
		return nil, fmt.Errorf("结案复核聚合失败: %w", err)
	}
	keys := make([]key, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.preset != b.preset {
			return a.preset < b.preset
		}
		if a.approved != b.approved {
			return !a.approved
		}
		return a.code < b.code
	})
	out := make([]payload.ClosureReviewRow, 0, len(keys))
	for _, k := range keys {
		var approved, rejected int64
		if k.approved {
			approved = counts[k]
		} else {
			rejected = counts[k]
		}
		out = append(out, payload.ClosureReviewRow{
			Day:        c.dayStr,
			Preset:     k.preset,
			Approved:   payload.BucketCount(approved),
			Rejected:   payload.BucketCount(rejected),
			RejectCode: k.code,
		})
	}
	return out, nil
}

// parseClosureDetail 从审计 detail 解析 approved=、mechanism=、rejected=。
func parseClosureDetail(detail string) (approved bool, mechanism, rejected string) {
	for _, f := range strings.Fields(detail) {
		switch {
		case strings.HasPrefix(f, "approved="):
			approved = strings.TrimPrefix(f, "approved=") == "true"
		case strings.HasPrefix(f, "mechanism="):
			mechanism = strings.TrimPrefix(f, "mechanism=")
		}
	}
	if i := strings.Index(detail, " rejected="); i >= 0 {
		rejected = strings.TrimSpace(detail[i+len(" rejected="):])
	}
	return approved, mechanism, rejected
}

func closurePreset(approved bool, mechanism, status, source string) string {
	if mechanism == "ops_session" {
		return "ops_session"
	}
	if !approved {
		return "default"
	}
	if source == "ai_review" && status == "closed" {
		return "contained"
	}
	if status == "false_positive" {
		return "benign"
	}
	return "default"
}

func closureRejectCode(reason string) string {
	switch {
	case reason == "":
		return "other"
	case strings.Contains(reason, "审计员未批准"):
		return "not_approved"
	case strings.Contains(reason, "材料没有原始事件"):
		return "no_events"
	case strings.Contains(reason, "提案来源链没有覆盖每个事件"):
		return "basis_coverage"
	case strings.Contains(reason, "理由为空"):
		return "empty_reason"
	case strings.Contains(reason, "正面证据不足"):
		return "weak_evidence"
	case strings.Contains(reason, "运维会话为空"):
		return "ops_session_empty"
	case strings.Contains(reason, "钥匙事实编号"):
		return "ops_key_ref_missing"
	case strings.Contains(reason, "运维意图编号"):
		return "ops_intent_ref_missing"
	case strings.Contains(reason, "高危主机"):
		return "benign_ref_missing"
	default:
		return "other"
	}
}

// detectFindings 待办（findings）按状态聚合。
func (c *collector) detectFindings(ctx context.Context) ([]payload.FindingRow, error) {
	type key struct{ status, severity, owner, resolvedBy string }
	counts := map[key]int64{}
	if err := c.rows(ctx, `SELECT coalesce(status,''), coalesce(severity,''), coalesce(work_owner,''), coalesce(resolved_by,'')
FROM findings
WHERE coalesce(resolved_at, last_seen, first_seen) >= $1 AND coalesce(resolved_at, last_seen, first_seen) < $2`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		var status, sev, owner, resolvedBy string
		if err := rows.Scan(&status, &sev, &owner, &resolvedBy); err != nil {
			return err
		}
		counts[key{
			status: normalizeFindingStatus(status), severity: normalizeFindingSeverity(sev),
			owner: normalizeWorkOwner(owner), resolvedBy: findingResolvedBy(resolvedBy),
		}]++
		return nil
	}); err != nil {
		return nil, fmt.Errorf("待办聚合失败: %w", err)
	}
	keys := make([]key, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.status != b.status {
			return a.status < b.status
		}
		if a.severity != b.severity {
			return a.severity < b.severity
		}
		if a.owner != b.owner {
			return a.owner < b.owner
		}
		return a.resolvedBy < b.resolvedBy
	})
	out := make([]payload.FindingRow, 0, len(keys))
	for _, k := range keys {
		out = append(out, payload.FindingRow{
			Day:            c.dayStr,
			Status:         k.status,
			Severity:       k.severity,
			WorkOwner:      k.owner,
			ResolvedByKind: k.resolvedBy,
			Count:          payload.BucketCount(counts[k]),
		})
	}
	return out, nil
}

func normalizeFindingStatus(s string) string {
	switch s {
	case "open", "resolved", "ignored":
		return s
	default:
		return "open"
	}
}

func normalizeFindingSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "low", "medium", "high", "critical":
		return strings.ToLower(strings.TrimSpace(s))
	default:
		return "medium"
	}
}

func normalizeWorkOwner(s string) string {
	switch s {
	case "ai", "human":
		return s
	default:
		return "human"
	}
}

func findingResolvedBy(s string) string {
	switch {
	case s == "":
		return ""
	case s == review.ClosedBy:
		return "system"
	default:
		return "human"
	}
}

// 确保 json 包在需要解析 JSON 时可用。
var _ = json.Valid
