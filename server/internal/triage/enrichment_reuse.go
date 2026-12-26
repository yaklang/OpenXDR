package triage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/alert"
	"openxdr/server/ent/event"
	"openxdr/server/ent/incident"
	"openxdr/server/ent/verdictrevision"
	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/automation"
	"openxdr/server/internal/incidentwork"
	"openxdr/server/internal/review"
	"openxdr/server/internal/sigma"
)

const (
	// enrichmentReuseMaxAge 核查查的是别的主机近几天有没有同源活动，本事件证据没变外面也会变，隔久了要重查
	enrichmentReuseMaxAge = 24 * time.Hour
	// fingerprintAlertLimit 告警多到这个数就不算指纹，按证据有变化处理
	fingerprintAlertLimit = 2000
)

// enrichmentFingerprint 事件证据的指纹：两次相同即证据没有实质变化，深度增强不必重跑。
// 与关联引擎认新证据同一口径：普通规则看（规则、主机、容器）；高危、高危例外与资产不明的还要看事件内容，
// 换了命令、对端或登录来源都算变化。折叠进高危告警的命中没有留下内容，次数变了就算变化。
// 说不清的（查询失败、原始事件已清理、告警太多）返回空串，照常重跑。
func (e *Engine) enrichmentFingerprint(ctx context.Context, inc *ent.Incident) string {
	if e.DB == nil {
		return ""
	}
	alerts, err := e.DB.Alert.Query().Where(alert.IncidentIDEQ(inc.ID)).Limit(fingerprintAlertLimit).All(ctx)
	if err != nil || len(alerts) == 0 || len(alerts) == fingerprintAlertLimit {
		return ""
	}
	// 告警时间就是事件时间，带上时间范围只扫相关的日分区
	first, last := alerts[0].Ts, alerts[0].Ts
	byID := map[uuid.UUID]*ent.Event{}
	for _, a := range alerts {
		if a.Ts.Before(first) {
			first = a.Ts
		}
		if a.Ts.After(last) {
			last = a.Ts
		}
	}
	events, err := e.DB.Event.Query().
		Where(event.TsGTE(first), event.TsLTE(last), event.HasAlertsWith(alert.IncidentIDEQ(inc.ID))).All(ctx)
	if err != nil {
		slog.Warn("读取事件证据失败，深度增强按证据有变化处理", "incident", inc.ID, "err", err)
		return ""
	}
	for _, ev := range events {
		byID[ev.ID] = ev
	}
	critical := e.criticalRule()
	var lines []string
	if inc.UrgentAt != nil {
		lines = append(lines, "urgent|"+inc.UrgentAt.UTC().Format(time.RFC3339Nano))
	}
	for _, a := range alerts {
		if a.EventID != nil {
			if a.Edges.Event = byID[*a.EventID]; a.Edges.Event == nil {
				return ""
			}
		}
		lines = append(lines, evidenceLines(a, critical(a.RuleID))...)
	}
	slices.Sort(lines)
	sum := sha256.Sum256([]byte(strings.Join(slices.Compact(lines), "\n")))
	return hex.EncodeToString(sum[:])
}

// criticalRule 规则是否属于高危例外；拿不到规则库时一律按是。
func (e *Engine) criticalRule() func(string) bool {
	lib, ok := e.Rules.(interface{ Rules() []*sigma.Rule })
	if !ok {
		return func(string) bool { return true }
	}
	rules := lib.Rules()
	return func(id string) bool { return automation.Watch(id, rules) }
}

// evidenceLines 一条告警对指纹的贡献
func evidenceLines(a *ent.Alert, critical bool) []string {
	var raw map[string]any
	user := ""
	if ev := a.Edges.Event; ev != nil {
		_ = json.Unmarshal(ev.Raw, &raw)
		if ev.Username != nil {
			user = *ev.Username
		}
	}
	container, _ := raw["container"].(map[string]any)
	asset := ""
	if a.AssetID != nil {
		asset = a.AssetID.String()
	}
	line := fmt.Sprintf("%s|%s|%s|%d", a.RuleID, asset, strVal(container["uid"]), a.Severity)
	if a.Severity < 4 && !critical && a.AssetID != nil {
		return []string{line}
	}
	detail := ""
	if a.Detail != nil {
		detail = *a.Detail
	}
	// json.Marshal 按键排序，同样的内容得到同样的串
	content, _ := json.Marshal([]any{user, detail, stableEvent(raw)})
	lines := []string{line + "|" + string(content)}
	if a.Count > 1 {
		lines = append(lines, fmt.Sprintf("folded|%s|%d", a.ID, a.Count))
	}
	return lines
}

// volatileFields 同一件事每次发生都会变的字段；没列进来的一律当内容，宁可多跑一次
var volatileFields = map[string]bool{"pid": true, "exit_code": true, "src_port": true, "tty": true, "fd": true}

// stableEvent 去掉进程号、会话号、临时端口这类每次都变的字段；容器的 uid 是身份，保留。
func stableEvent(raw map[string]any) map[string]any {
	out := make(map[string]any, len(raw))
	for k, v := range raw {
		if volatileFields[k] {
			continue
		}
		sub, ok := v.(map[string]any)
		if !ok {
			out[k] = v
			continue
		}
		sub = stableEvent(sub)
		switch k {
		case "process", "parent_process", "login_session":
			delete(sub, "uid")
		case "src_endpoint":
			delete(sub, "port")
		}
		out[k] = sub
	}
	return out
}

// reuseEnrichment 证据与定性相对上次成功的深度增强都没有实质变化时，把那次的核查结果带进新结论，不再重跑。
// 返回 false 表示要照常跑：没有成功过、上次没查完、隔得太久，或者任何一步说不清。
// 指纹只看平台自己的告警与事件，看不出外部流量变没变，前后任一版结论用过流量证据就重跑。
func (e *Engine) reuseEnrichment(ctx context.Context, base *ent.Incident, baseVerdict json.RawMessage, fingerprint string) bool {
	if fingerprint == "" {
		return false
	}
	last, err := e.DB.VerdictRevision.Query().
		Where(verdictrevision.IncidentIDEQ(base.ID), verdictrevision.SourceEQ(verdictrevision.SourceEnrichment)).
		Order(ent.Desc(verdictrevision.FieldRevisionNo)).First(ctx)
	if err != nil {
		return false
	}
	meta, _ := normalizeJSONMap(last.VerdictJSON)["enrichment"].(map[string]any)
	if strVal(meta["evidence_fingerprint"]) != fingerprint || meta["budget"] != nil ||
		last.Verdict != verdictLabel(baseVerdict) || time.Since(last.CreatedAt) > enrichmentReuseMaxAge ||
		verdictHasTraffic(last.VerdictJSON) || verdictHasTraffic(baseVerdict) {
		return false
	}
	if err := e.carryEnrichment(ctx, base, last, meta); err != nil {
		slog.Warn("沿用上次深度增强失败，改为重跑", "incident", base.ID, "err", err)
		return false
	}
	return true
}

// carryEnrichment 重研判会整体覆盖结论，把上次的核查元数据与说明补回来。没有新结论，不写修订记录；
// 核查时间保留原值，下次仍按真正查过的时刻判断。
func (e *Engine) carryEnrichment(ctx context.Context, base *ent.Incident, last *ent.VerdictRevision, meta map[string]any) error {
	worker := &Engine{DB: e.DB, SQL: e.SQL, investigationID: base.ID}
	var err error
	if worker.investigationMembers, err = worker.investigationMembership(ctx); err != nil {
		return err
	}
	tx, err := e.DB.Tx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	inc, err := worker.lockInvestigationScope(ctx, tx)
	if err != nil {
		return err
	}
	// 已有更新的一轮或人工接管：这一轮的核查结果没有归宿，也不必重跑
	if inc.TriageCount != base.TriageCount || !canEnrich(inc) {
		return nil
	}
	merged := normalizeJSONMap(inc.AiVerdict)
	meta["reused"] = true
	merged["enrichment"] = meta
	if review.ExternalVerdict(last.VerdictJSON) {
		merged[externalField] = true
	}
	merged["summary"] = strings.TrimSpace(strVal(merged["summary"])) + fmt.Sprintf(
		"\n\n【深度增强核查】（沿用 %s 的核查，此后证据没有实质变化；证据编号以那次会话为准）%s",
		last.CreatedAt.In(DisplayLocation).Format("2006-01-02 15:04"), strVal(meta["summary_addendum"]))
	encoded, err := json.Marshal(merged)
	if err != nil {
		return err
	}
	current, err := tx.Incident.UpdateOneID(inc.ID).Where(incident.StatusIn("open", "triaged")).SetAiVerdict(encoded).Save(ctx)
	if err != nil {
		return err
	}
	if err := incidentwork.Refresh(ctx, tx.Client(), current, time.Now().UTC()); err != nil {
		return err
	}
	groupID := worker.incidentSingleGroupID(ctx, inc.ID)
	if err := tx.Commit(); err != nil {
		return err
	}
	if e.OnVerdict != nil {
		e.OnVerdict(ctx, inc.ID, encoded)
	}
	e.Runtime.Telemetry().Publish(airuntime.TelemetryEvent{
		Type:    "incident.updated",
		GroupID: groupID,
		Data:    map[string]any{"incidentId": inc.ID.String(), "verdict": verdictLabel(encoded), "round": inc.TriageCount},
	})
	slog.Info("证据没有实质变化，沿用上次深度增强", "incident", inc.ID, "rev", last.RevisionNo)
	return nil
}
