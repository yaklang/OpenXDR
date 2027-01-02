package upload

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"

	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/telemetry/payload"
)

// collectResponse 采集响应与自治层（昨日）。
func (c *collector) collectResponse(ctx context.Context) (*payload.ResponseTier, error) {
	out := &payload.ResponseTier{}
	var err error
	if out.Commands, err = c.responseCommands(ctx); err != nil {
		return nil, err
	}
	if out.Approvals, err = c.responseApprovals(ctx); err != nil {
		return nil, err
	}
	if out.AIReviews, err = c.responseAIReviews(ctx); err != nil {
		return nil, err
	}
	if out.HardDeny, err = c.responseHardDeny(ctx); err != nil {
		return nil, err
	}
	if out.ExecGate, err = c.responseExecGate(ctx); err != nil {
		return nil, err
	}
	if out.Containments, err = c.responseContainments(ctx); err != nil {
		return nil, err
	}
	if c.svc.src.ContainmentStatus != nil {
		st, err := c.svc.src.ContainmentStatus(ctx)
		if err != nil {
			return nil, fmt.Errorf("遏制状态查询失败: %w", err)
		}
		out.ContainmentStatus = &payload.ContainmentStatusRow{
			Day:              c.dayStr,
			Enabled:          st.Enabled,
			Scope:            normalizeContainmentScope(st.Scope),
			TTLHours:         st.TTLHours,
			MaxPerHour:       st.MaxPerHour,
			ExecutedLastHour: payload.BucketCount(int64(st.ExecutedLastHour)),
			HeldLastHour:     payload.BucketCount(int64(st.HeldLastHour)),
			Active:           payload.BucketCount(int64(st.Active)),
			Pending:          payload.BucketCount(int64(st.Pending)),
			Tripped:          st.Tripped,
		}
	}
	if out.StandingRules, err = c.responseStandingRules(ctx); err != nil {
		return nil, err
	}
	if out.RepairActions, err = c.responseRepairActions(ctx); err != nil {
		return nil, err
	}
	if out.Questions, err = c.responseQuestions(ctx); err != nil {
		return nil, err
	}
	if out.Tasks, err = c.responseTasks(ctx); err != nil {
		return nil, err
	}
	if out.Sessions, err = c.responseSessions(ctx); err != nil {
		return nil, err
	}
	if out.Integrations, err = c.responseIntegrations(ctx); err != nil {
		return nil, err
	}
	if out.Deception, err = c.responseDeception(ctx); err != nil {
		return nil, err
	}
	return out, nil
}

var commandKinds = map[string]bool{
	"kill_process": true, "isolate_host": true, "unisolate_host": true, "exec": true,
	"block_network": true, "unblock_network": true, "quarantine_file": true, "restore_file": true,
	"disable_account": true, "enable_account": true, "isolate_container": true, "unisolate_container": true,
	"block_execution": true, "unblock_execution": true, "uninstall_agent": true,
	"disable_sso_account": true, "block_address": true, "unblock_address": true,
}

func normalizeCommandKind(k string) string {
	if commandKinds[k] {
		return k
	}
	return "other"
}

func commandIssuedByKind(s string) string {
	switch {
	case s == "":
		return "unknown"
	case s == "auto":
		return "auto"
	case s == "system":
		return "system"
	case s == "maintenance":
		return "maintenance"
	case strings.HasPrefix(s, "standing-rule:"):
		return "system"
	default:
		return "human"
	}
}

func commandStatus(s string) string {
	switch s {
	case "pending", "sent", "succeeded", "failed", "unsupported", "unknown":
		return s
	default:
		return "unknown"
	}
}

// responseCommands 指令按 kind/status/issuedBy 聚合。
func (c *collector) responseCommands(ctx context.Context) ([]payload.CommandRow, error) {
	type key struct{ kind, status, issuedBy string }
	type agg struct{ count, exitZero, truncated int64 }
	byKey := map[key]*agg{}
	if err := c.rows(ctx, `SELECT coalesce(kind,''), coalesce(status,''), coalesce(issued_by,''),
 coalesce(exit_code, -1), coalesce(truncated, false)
FROM commands WHERE created_at >= $1 AND created_at < $2`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		var kind, status, issuedBy string
		var exitCode int
		var truncated bool
		if err := rows.Scan(&kind, &status, &issuedBy, &exitCode, &truncated); err != nil {
			return err
		}
		k := key{normalizeCommandKind(kind), commandStatus(status), commandIssuedByKind(issuedBy)}
		a := byKey[k]
		if a == nil {
			a = &agg{}
			byKey[k] = a
		}
		a.count++
		if exitCode == 0 {
			a.exitZero++
		}
		if truncated {
			a.truncated++
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("指令聚合失败: %w", err)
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
		if a.status != b.status {
			return a.status < b.status
		}
		return a.issuedBy < b.issuedBy
	})
	out := make([]payload.CommandRow, 0, len(keys))
	for _, k := range keys {
		a := byKey[k]
		// exitZero 字段枚举为 true/false/none；无退出码（-1）时计 none，这里无法区分已计数与 none，按是否有退出码归类
		exitZero := "none"
		if a.exitZero > 0 {
			exitZero = "true"
		}
		out = append(out, payload.CommandRow{
			Day:          c.dayStr,
			Kind:         k.kind,
			Status:       k.status,
			IssuedByKind: k.issuedBy,
			Count:        payload.BucketCount(a.count),
			ExitZero:     exitZero,
			Truncated:    payload.BucketCount(a.truncated),
		})
	}
	return out, nil
}

// responseApprovals 审批按 origin/status/decidedBy/async 聚合。
func (c *collector) responseApprovals(ctx context.Context) ([]payload.ApprovalRow, error) {
	type key struct {
		origin, status, decidedBy string
		async                     bool
	}
	counts := map[key]int64{}
	if err := c.rows(ctx, `SELECT coalesce(origin,''), coalesce(status,''), coalesce(decided_by,''), coalesce(async, false)
FROM approvals WHERE created_at >= $1 AND created_at < $2`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		var origin, status, decidedBy string
		var async bool
		if err := rows.Scan(&origin, &status, &decidedBy, &async); err != nil {
			return err
		}
		counts[key{normalizeApprovalOrigin(origin), status, approvalDecidedBy(decidedBy), async}]++
		return nil
	}); err != nil {
		return nil, fmt.Errorf("审批聚合失败: %w", err)
	}
	keys := make([]key, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.origin != b.origin {
			return a.origin < b.origin
		}
		if a.status != b.status {
			return a.status < b.status
		}
		if a.decidedBy != b.decidedBy {
			return a.decidedBy < b.decidedBy
		}
		return !a.async && b.async
	})
	out := make([]payload.ApprovalRow, 0, len(keys))
	for _, k := range keys {
		out = append(out, payload.ApprovalRow{
			Day:           c.dayStr,
			Origin:        k.origin,
			Status:        k.status,
			DecidedByKind: k.decidedBy,
			Async:         k.async,
			Count:         payload.BucketCount(counts[k]),
		})
	}
	return out, nil
}

func normalizeApprovalOrigin(s string) string {
	switch s {
	case "ai", "human":
		return s
	default:
		return "human"
	}
}

func approvalDecidedBy(s string) string {
	switch {
	case s == "":
		return ""
	case s == commandgate.ReviewerActor:
		return "ai-reviewer"
	case s == commandgate.SystemActor:
		return "system"
	default:
		return "human"
	}
}

// responseAIReviews 从审计 approval_ai_reviewed 聚合 AI 审计员结论与失败。
func (c *collector) responseAIReviews(ctx context.Context) ([]payload.AIReviewRow, error) {
	type key struct {
		verdict string
		failed  bool
	}
	counts := map[key]int64{}
	if err := c.rows(ctx, `SELECT coalesce(detail,'') FROM audit_logs
WHERE action = 'approval_ai_reviewed' AND ts >= $1 AND ts < $2`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		var detail string
		if err := rows.Scan(&detail); err != nil {
			return err
		}
		verdict := "rejected"
		failed := false
		reason := ""
		switch {
		case strings.HasPrefix(detail, "approved:"):
			verdict = "approved"
			reason = strings.TrimSpace(strings.TrimPrefix(detail, "approved:"))
		case strings.HasPrefix(detail, "rejected:"):
			verdict = "rejected"
			reason = strings.TrimSpace(strings.TrimPrefix(detail, "rejected:"))
		}
		// 评审出错按拒绝，理由前缀「审计员评审失败」
		if strings.HasPrefix(reason, "审计员评审失败") {
			failed = true
		}
		counts[key{verdict, failed}]++
		return nil
	}); err != nil {
		return nil, fmt.Errorf("AI 审计员评审聚合失败: %w", err)
	}
	keys := make([]key, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.verdict != b.verdict {
			return a.verdict < b.verdict
		}
		return !a.failed && b.failed
	})
	out := make([]payload.AIReviewRow, 0, len(keys))
	for _, k := range keys {
		out = append(out, payload.AIReviewRow{
			Day:     c.dayStr,
			Verdict: k.verdict,
			Failed:  k.failed,
			Count:   payload.BucketCount(counts[k]),
		})
	}
	return out, nil
}

// responseHardDeny 从 exec_denied 审计里统计硬拒绝规则分布。
func (c *collector) responseHardDeny(ctx context.Context) ([]payload.HardDenyRow, error) {
	counts := map[string]int64{}
	if err := c.rows(ctx, `SELECT coalesce(detail,'') FROM audit_logs
WHERE action = 'exec_denied' AND detail LIKE '%硬拒绝%' AND ts >= $1 AND ts < $2`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		var detail string
		if err := rows.Scan(&detail); err != nil {
			return err
		}
		counts[hardDenyCode(detail)]++
		return nil
	}); err != nil {
		return nil, fmt.Errorf("硬拒绝聚合失败: %w", err)
	}
	codes := make([]string, 0, len(counts))
	for k := range counts {
		codes = append(codes, k)
	}
	sort.Strings(codes)
	out := make([]payload.HardDenyRow, 0, len(codes))
	for _, code := range codes {
		out = append(out, payload.HardDenyRow{
			Day:   c.dayStr,
			Rule:  code,
			Count: payload.BucketCount(counts[code]),
		})
	}
	return out, nil
}

// hardDenyCode 从硬拒绝审计 detail 里映射稳定码。
func hardDenyCode(detail string) string {
	// 形如「这条命令属于平台硬拒绝的操作（删除系统目录、数据或备份），不执行也不送审计」
	why := detail
	if i := strings.Index(detail, "（"); i >= 0 {
		rest := detail[i+len("（"):]
		if j := strings.Index(rest, "）"); j >= 0 {
			why = rest[:j]
		}
	}
	switch {
	case strings.Contains(why, "删除系统目录") || strings.Contains(why, "删库") || strings.Contains(why, "数据"):
		return "delete_system_data"
	case strings.Contains(why, "停止") || strings.Contains(why, "卸载") || strings.Contains(why, "agent"):
		return "stop_agent"
	case strings.Contains(why, "关机") || strings.Contains(why, "重启"):
		return "shutdown"
	case strings.Contains(why, "日志") || strings.Contains(why, "命令历史") || strings.Contains(why, "审计"):
		return "clear_logs"
	case strings.Contains(why, "防火墙"):
		return "flush_firewall"
	case strings.Contains(why, "格式化") || strings.Contains(why, "覆写磁盘"):
		return "format_disk"
	default:
		return "other"
	}
}

// responseExecGate exec 闸门审计按动作与来源聚合。
func (c *collector) responseExecGate(ctx context.Context) ([]payload.ExecGateRow, error) {
	type key struct{ action, origin string }
	counts := map[key]int64{}
	if err := c.rows(ctx, `SELECT action, coalesce(detail,''), coalesce(username,'') FROM audit_logs
WHERE action IN ('exec_requested','exec_issued','exec_denied','exec_unknown') AND ts >= $1 AND ts < $2`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		var action, detail, username string
		if err := rows.Scan(&action, &detail, &username); err != nil {
			return err
		}
		origin := parseExecOrigin(detail)
		if origin == "" {
			if username == commandgate.SystemActor {
				origin = "system"
			} else {
				origin = "system"
			}
		}
		counts[key{action, origin}]++
		return nil
	}); err != nil {
		return nil, fmt.Errorf("exec 闸门聚合失败: %w", err)
	}
	keys := make([]key, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.action != b.action {
			return a.action < b.action
		}
		return a.origin < b.origin
	})
	out := make([]payload.ExecGateRow, 0, len(keys))
	for _, k := range keys {
		out = append(out, payload.ExecGateRow{
			Day:    c.dayStr,
			Action: k.action,
			Origin: k.origin,
			Count:  payload.BucketCount(counts[k]),
		})
	}
	return out, nil
}

func parseExecOrigin(detail string) string {
	for _, f := range strings.Fields(detail) {
		if strings.HasPrefix(f, "origin=") {
			v := strings.TrimPrefix(f, "origin=")
			switch v {
			case "ai", "human", "system":
				return v
			}
		}
	}
	return ""
}

// responseContainments 遏制记录按日聚合。
func (c *collector) responseContainments(ctx context.Context) ([]payload.ContainmentRow, error) {
	type key struct {
		kind, state, role, decidedBy, liftedBy string
	}
	type agg struct{ reviews, count int64 }
	byKey := map[key]*agg{}
	if err := c.rows(ctx, `SELECT coalesce(kind,''), coalesce(state,''), coalesce(role,''),
 coalesce(decided_by,''), coalesce(lifted_by,''), coalesce(reviews,0)
FROM containments WHERE created_at >= $1 AND created_at < $2`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		var kind, state, role, decidedBy, liftedBy string
		var reviews int64
		if err := rows.Scan(&kind, &state, &role, &decidedBy, &liftedBy, &reviews); err != nil {
			return err
		}
		k := key{
			kind: normalizeCommandKind(kind), state: normalizeContainmentState(state),
			role: normalizeContainmentRole(role), decidedBy: containmentDecidedBy(decidedBy),
			liftedBy: containmentLiftedBy(liftedBy),
		}
		a := byKey[k]
		if a == nil {
			a = &agg{}
			byKey[k] = a
		}
		a.reviews += reviews
		a.count++
		return nil
	}); err != nil {
		return nil, fmt.Errorf("遏制聚合失败: %w", err)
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
		if a.state != b.state {
			return a.state < b.state
		}
		if a.role != b.role {
			return a.role < b.role
		}
		if a.decidedBy != b.decidedBy {
			return a.decidedBy < b.decidedBy
		}
		return a.liftedBy < b.liftedBy
	})
	out := make([]payload.ContainmentRow, 0, len(keys))
	for _, k := range keys {
		a := byKey[k]
		out = append(out, payload.ContainmentRow{
			Day:           c.dayStr,
			Kind:          k.kind,
			State:         k.state,
			Role:          k.role,
			DecidedByKind: k.decidedBy,
			LiftedByKind:  k.liftedBy,
			Reviews:       payload.BucketCount(a.reviews),
			Count:         payload.BucketCount(a.count),
		})
	}
	return out, nil
}

func normalizeContainmentState(s string) string {
	switch s {
	case "pending", "active", "expired", "executed", "lifted", "held", "skipped", "failed", "proposed", "declined":
		return s
	default:
		return "pending"
	}
}

func normalizeContainmentRole(s string) string {
	switch s {
	case "source", "victim", "host", "edge":
		return s
	default:
		return "host"
	}
}

func containmentDecidedBy(s string) string {
	switch {
	case s == "":
		return "other"
	case s == "auto" || strings.HasPrefix(s, "system:"):
		return "auto"
	default:
		return "human"
	}
}

func containmentLiftedBy(s string) string {
	switch {
	case s == "":
		return ""
	case s == "auto":
		return "auto"
	case strings.HasPrefix(s, "system:"):
		return "system:false_positive"
	default:
		return "human"
	}
}

// responseStandingRules 常设规矩运行按 tier/status 聚合。
func (c *collector) responseStandingRules(ctx context.Context) ([]payload.StandingRuleRow, error) {
	type key struct{ tier, status string }
	counts := map[key]int64{}
	if err := c.rows(ctx, `SELECT coalesce(tier,''), coalesce(status,'') FROM standing_rule_runs
WHERE created_at >= $1 AND created_at < $2`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		var tier, status string
		if err := rows.Scan(&tier, &status); err != nil {
			return err
		}
		counts[key{normalizeStandingTier(tier), status}]++
		return nil
	}); err != nil {
		return nil, fmt.Errorf("常设规矩聚合失败: %w", err)
	}
	keys := make([]key, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.tier != b.tier {
			return a.tier < b.tier
		}
		return a.status < b.status
	})
	out := make([]payload.StandingRuleRow, 0, len(keys))
	for _, k := range keys {
		out = append(out, payload.StandingRuleRow{
			Day:    c.dayStr,
			Tier:   k.tier,
			Status: k.status,
			Count:  payload.BucketCount(counts[k]),
		})
	}
	return out, nil
}

func normalizeStandingTier(t string) string {
	switch t {
	case "auto", "propose", "human":
		return t
	default:
		return "propose"
	}
}

// responseRepairActions 修复动作审计按 action 计数。
func (c *collector) responseRepairActions(ctx context.Context) ([]payload.RepairActionRow, error) {
	counts := map[string]int64{}
	if err := c.rows(ctx, `SELECT action FROM audit_logs
WHERE action IN ('repair_action_issued','repair_action_denied','repair_action_reserved','repair_action_verified')
  AND ts >= $1 AND ts < $2`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		var action string
		if err := rows.Scan(&action); err != nil {
			return err
		}
		counts[action]++
		return nil
	}); err != nil {
		return nil, fmt.Errorf("修复动作聚合失败: %w", err)
	}
	actions := make([]string, 0, len(counts))
	for a := range counts {
		actions = append(actions, a)
	}
	sort.Strings(actions)
	out := make([]payload.RepairActionRow, 0, len(actions))
	for _, a := range actions {
		out = append(out, payload.RepairActionRow{
			Day:    c.dayStr,
			Action: a,
			Count:  payload.BucketCount(counts[a]),
		})
	}
	return out, nil
}

// responseQuestions 待答问题按类型/主题/状态/选择/答复人聚合。
func (c *collector) responseQuestions(ctx context.Context) ([]payload.QuestionRow, error) {
	type key struct {
		kind, subjectKind, status, choice, answeredBy string
	}
	counts := map[key]int64{}
	if err := c.rows(ctx, `SELECT coalesce(kind,''), coalesce(subject_kind,''), coalesce(status,''),
 coalesce(answer->>'choice',''), coalesce(answered_by,'')
FROM questions WHERE created_at >= $1 AND created_at < $2`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		var kind, subjectKind, status, choice, answeredBy string
		if err := rows.Scan(&kind, &subjectKind, &status, &choice, &answeredBy); err != nil {
			return err
		}
		counts[key{
			normalizeQuestionKind(kind), normalizeQuestionSubject(subjectKind), status,
			normalizeQuestionChoice(choice), questionAnsweredBy(answeredBy),
		}]++
		return nil
	}); err != nil {
		return nil, fmt.Errorf("待答问题聚合失败: %w", err)
	}
	keys := make([]key, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.kind != b.kind {
			return a.kind < b.kind
		}
		if a.subjectKind != b.subjectKind {
			return a.subjectKind < b.subjectKind
		}
		if a.status != b.status {
			return a.status < b.status
		}
		if a.choice != b.choice {
			return a.choice < b.choice
		}
		return a.answeredBy < b.answeredBy
	})
	out := make([]payload.QuestionRow, 0, len(keys))
	for _, k := range keys {
		out = append(out, payload.QuestionRow{
			Day:            c.dayStr,
			Kind:           k.kind,
			SubjectKind:    k.subjectKind,
			Status:         k.status,
			Choice:         k.choice,
			AnsweredByKind: k.answeredBy,
			Count:          payload.BucketCount(counts[k]),
		})
	}
	return out, nil
}

func normalizeQuestionKind(k string) string {
	switch k {
	case "owner", "authorization", "policy", "permission":
		return k
	default:
		return "owner"
	}
}

func normalizeQuestionSubject(s string) string {
	switch s {
	case "key", "ip", "asset", "domain", "change", "rule", "fact", "renewal":
		return s
	default:
		return "fact"
	}
}

func normalizeQuestionChoice(s string) string {
	switch s {
	case "grant", "deny", "partial", "claim", "unknown", "rule", "decision", "voided_resolved", "voided_retired", "voided_superseded", "voided_expired", "auto_lookup":
		return s
	default:
		return ""
	}
}

func questionAnsweredBy(s string) string {
	switch {
	case s == "":
		return ""
	case s == commandgate.SystemActor:
		return "system"
	default:
		return "human"
	}
}

// responseTasks 定时任务运行按状态聚合。
func (c *collector) responseTasks(ctx context.Context) ([]payload.TaskRow, error) {
	counts := map[string]int64{}
	if err := c.rows(ctx, `SELECT coalesce(status,'') FROM task_runs WHERE started_at >= $1 AND started_at < $2`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		var status string
		if err := rows.Scan(&status); err != nil {
			return err
		}
		counts[status]++
		return nil
	}); err != nil {
		return nil, fmt.Errorf("任务运行聚合失败: %w", err)
	}
	statuses := make([]string, 0, len(counts))
	for s := range counts {
		statuses = append(statuses, s)
	}
	sort.Strings(statuses)
	out := make([]payload.TaskRow, 0, len(statuses))
	for _, s := range statuses {
		out = append(out, payload.TaskRow{Day: c.dayStr, Status: s, Count: payload.BucketCount(counts[s])})
	}
	return out, nil
}

// responseSessions AI 会话按 kind/status 聚合。
func (c *collector) responseSessions(ctx context.Context) ([]payload.SessionRow, error) {
	type key struct{ kind, status string }
	counts := map[key]int64{}
	if err := c.rows(ctx, `SELECT coalesce(kind,''), coalesce(status,'') FROM agent_sessions
WHERE created_at >= $1 AND created_at < $2`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		var kind, status string
		if err := rows.Scan(&kind, &status); err != nil {
			return err
		}
		counts[key{kind, status}]++
		return nil
	}); err != nil {
		return nil, fmt.Errorf("AI 会话聚合失败: %w", err)
	}
	keys := make([]key, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.kind != b.kind {
			return a.kind < b.kind
		}
		return a.status < b.status
	})
	out := make([]payload.SessionRow, 0, len(keys))
	for _, k := range keys {
		out = append(out, payload.SessionRow{Day: c.dayStr, Kind: k.kind, Status: k.status, Count: payload.BucketCount(counts[k])})
	}
	return out, nil
}

// responseIntegrations 集成投递与尝试按启用状态聚合。
func (c *collector) responseIntegrations(ctx context.Context) ([]payload.IntegrationRow, error) {
	// 集成启用状态与订阅数
	var enabledCount, disabledCount, subsEnabled int64
	if err := c.rows(ctx, `SELECT count(*) FILTER (WHERE coalesce(enabled,false)), count(*) FILTER (WHERE NOT coalesce(enabled,false)) FROM integrations`, nil, func(rows *sql.Rows) error {
		return rows.Scan(&enabledCount, &disabledCount)
	}); err != nil {
		return nil, fmt.Errorf("集成启用聚合失败: %w", err)
	}
	if err := c.rows(ctx, `SELECT count(*) FROM integration_subscriptions WHERE enabled AND NOT coalesce(deleted,false)`, nil, func(rows *sql.Rows) error {
		return rows.Scan(&subsEnabled)
	}); err != nil {
		return nil, fmt.Errorf("集成订阅聚合失败: %w", err)
	}
	deliveries := map[string]int64{}
	if err := c.rows(ctx, `SELECT coalesce(status,''), count(*) FROM integration_deliveries
WHERE created_at >= $1 AND created_at < $2 GROUP BY 1`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		var status string
		var n int64
		if err := rows.Scan(&status, &n); err != nil {
			return err
		}
		deliveries[status] = n
		return nil
	}); err != nil {
		return nil, fmt.Errorf("集成投递聚合失败: %w", err)
	}
	attempts := map[string]int64{}
	if err := c.rows(ctx, `SELECT coalesce(result,''), count(*) FROM integration_attempts
WHERE started_at >= $1 AND started_at < $2 GROUP BY 1`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		var result string
		var n int64
		if err := rows.Scan(&result, &n); err != nil {
			return err
		}
		attempts[result] = n
		return nil
	}); err != nil {
		return nil, fmt.Errorf("集成尝试聚合失败: %w", err)
	}
	out := make([]payload.IntegrationRow, 0, 2)
	if enabledCount > 0 || subsEnabled > 0 {
		out = append(out, payload.IntegrationRow{
			Day: c.dayStr, Enabled: true,
			Subscriptions:     payload.BucketCount(subsEnabled),
			DeliveriesPending: payload.BucketCount(deliveries["pending"] + deliveries["sending"]),
			DeliveriesFailed:  payload.BucketCount(attempts["dead"]),
			DeliveriesDead:    payload.BucketCount(deliveries["dead"]),
			AttemptsOk:        payload.BucketCount(attempts["delivered"]),
			AttemptsFailed:    payload.BucketCount(attempts["dead"]),
		})
	}
	if disabledCount > 0 {
		out = append(out, payload.IntegrationRow{
			Day: c.dayStr, Enabled: false,
			Subscriptions: "0", DeliveriesPending: "0", DeliveriesFailed: "0", DeliveriesDead: "0",
			AttemptsOk: "0", AttemptsFailed: "0",
		})
	}
	return out, nil
}

// responseDeception 诱饵部署按 kind/status/installState 聚合。
func (c *collector) responseDeception(ctx context.Context) ([]payload.DeceptionRow, error) {
	type key struct{ kind, status, installState string }
	counts := map[key]int64{}
	if err := c.rows(ctx, `SELECT coalesce(kind,''), coalesce(status,''), coalesce(install_state,'')
FROM decoy_deployments WHERE created_at >= $1 AND created_at < $2`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		var kind, status, installState string
		if err := rows.Scan(&kind, &status, &installState); err != nil {
			return err
		}
		counts[key{kind, status, installState}]++
		return nil
	}); err != nil {
		return nil, fmt.Errorf("诱饵聚合失败: %w", err)
	}
	keys := make([]key, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.kind != b.kind {
			return a.kind < b.kind
		}
		if a.status != b.status {
			return a.status < b.status
		}
		return a.installState < b.installState
	})
	out := make([]payload.DeceptionRow, 0, len(keys))
	for _, k := range keys {
		out = append(out, payload.DeceptionRow{
			Day: c.dayStr, Kind: k.kind, Status: k.status, InstallState: k.installState,
			Count: payload.BucketCount(counts[k]),
		})
	}
	return out, nil
}
