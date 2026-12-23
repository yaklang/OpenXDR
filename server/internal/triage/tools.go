package triage

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"openxdr/server/ent"
	entalert "openxdr/server/ent/alert"
	entevent "openxdr/server/ent/event"
	"openxdr/server/internal/clockskew"
	"openxdr/server/internal/eventsearch"
)

// 调查工具集：模型像分析师一样主动查证，而不是只看摘要。
// 检索、血缘、主机历史与进程基线均为只读查询。
const eventExcerptBytes = 300

var investigationTools = []Tool{
	makeTool("query_event_raw", "按 event_id 精查本事件资产组内最近 168 小时、仍保留在热表的一条原文，最多 4096 字节（含省略标记），超限明确 raw_truncated。先用本工具核实列表中被裁剪的命令或脚本；不读取端点文件、冷归档或未采集日志，不支持调大上限或改变范围。",
		`{"type":"object","properties":{"event_id":{"type":"string","description":"查询结果或告警中的事件 UUID"}},"required":["event_id"],"additionalProperties":false}`),
	makeTool("query_event_context", "以已留存 event_id 为锚点，按 keyword 精查本事件关联主机在事发前后15分钟的热表记录（最多15条、每条正文300字节）。需要复核旧告警的同期入站连接、进程或相关行为时优先用本工具；不可指定主机、时间窗或上限。原文再用query_event_raw精查。",
		`{"type":"object","properties":{"event_id":{"type":"string"},"keyword":{"type":"string"}},"required":["event_id","keyword"],"additionalProperties":false}`),
	makeTool("collect_endpoint_evidence", "对本事件关联的受管 Linux 主机按固定只读模板补取端点证据（linux_auth_journal 读取事件时间窗口前后认证 journal 片段；linux_process_snapshot 读取当前进程快照，不是事发历史；linux_package_history 读取包管理 unit journal 与当前固定 apt/dpkg 日志末尾；linux_container_web_logs 仅读取本事件在该主机上唯一关联 agent 容器的 Docker 标准日志或 LXC Web 服务 unit journal），输出最多 4096 字节。不接受任意命令、文件路径或容器名，同一事件证据版本下重复调用只查已有回执、不重放。",
		`{"type":"object","properties":{"asset_id":{"type":"string","description":"本事件涉及主机的 asset UUID"},"event_id":{"type":"string","description":"可选：本事件该资产真实agent告警的原始事件UUID；服务端固定前后15分钟UTC窗口"},"template":{"type":"string","enum":["linux_auth_journal","linux_process_snapshot","linux_package_history","linux_container_web_logs"],"description":"固定只读取证模板"}},"required":["asset_id","template"],"additionalProperties":false}`),
	makeTool("process_baseline", "仅在本事件资产组内，按资产 ID 和可执行文件完整路径查询 UEBA 基线首次记录。不是安装时间、实际首次执行时间或恶意证明；未命中表示平台基线未知。",
		`{"type":"object","properties":{"asset_id":{"type":"string"},"exe_path":{"type":"string","description":"事件中的完整程序路径，不接受进程名猜测"}},"required":["asset_id","exe_path"]}`),
	makeTool("query_events",
		fmt.Sprintf("只在本事件资产组内按关键词搜索事件。indexed 与 raw 都只返回最近 15 条，每条 raw 正文最多 %d 字节（另加省略标记）；raw 模式只改变搜索范围，不能取消正文裁剪，不支持分页或调大返回上限。", eventExcerptBytes),
		`{"type":"object","properties":{
			"keyword":{"type":"string","description":"要搜索的子串，如 IP、域名、命令片段"},
			"hours":{"type":"integer","description":"回溯小时数，默认 24，最大 168"},
            "mode":{"type":"string","enum":["indexed","raw"],"description":"默认 indexed：搜索字段值，不含纯 UUID/32 位以上十六进制哈希值；raw：搜索完整原文，查 UUID/哈希时使用；返回正文仍会裁剪，最多等待 15 秒"}
		},"required":["keyword"]}`),
	makeTool("process_lineage",
		"只在本事件资产组内按 process_guid 查询祖先链（最多 10 层）与直接子进程（最多 10 条）。不接受时间窗口、主机或额外进程范围筛选，不提供取消裁剪选项。",
		`{"type":"object","properties":{
			"process_guid":{"type":"string","description":"事件里的进程 GUID（process.uid）"}
		},"required":["process_guid"]}`),
	makeTool("host_alerts",
		"查询本事件资产组内某主机最近的告警历史（含已关闭事件）与最近一次 agent 采集状态快照（不代表事发时状态）。用于核对已保留的历史告警；没有命中不证明首次发生。",
		`{"type":"object","properties":{
			"asset_id":{"type":"string","description":"主机的 asset ID（事件里的 asset_id，或图里 asset 节点的 id 后缀）"},
			"days":{"type":"integer","description":"回溯天数，默认 7"}
		},"required":["asset_id"]}`),
}

// isKnownInvestigationTool 判断是否为受管研判调查工具（用于 runTiming 与离线校验白名单）。
func isKnownInvestigationTool(name string) bool {
	switch name {
	case "query_events", "query_event_raw", "query_event_context", "collect_endpoint_evidence", "host_alerts", "process_lineage", "process_baseline", "ask_controller":
		return true
	default:
		return false
	}
}

// 查库的工具 15 秒足够；端点取证要评审、下发并等主机执行完，另给 30 秒
const toolTimeout, evidenceToolTimeout = 15 * time.Second, 30 * time.Second

// execTool 执行一次工具调用。错误以文本返回给模型而不是中断研判——
// 模型能理解"查询失败"并继续，半途而废的研判什么都留不下。
func (e *Engine) execTool(ctx context.Context, name, args string) string {
	started := time.Now()
	var failed bool
	var out any
	limit := toolTimeout
	if name == "collect_endpoint_evidence" {
		limit = evidenceToolTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	defer func() {
		if run := timingFrom(ctx); run != nil {
			elapsed := time.Since(started).Milliseconds()
			tool := name
			if !isKnownInvestigationTool(tool) {
				tool = "unknown"
			}
			detail := map[string]any{"tool": tool, "duration_ms": elapsed, "failed": failed}
			if m, ok := out.(map[string]any); ok {
				if n, ok := m["returned"].(int); ok {
					detail["returned"] = n
				}
				if v, ok := m["truncated"].(bool); ok {
					detail["truncated"] = v
				}
			}
			run.recordTool(detail, elapsed, failed)
		}
	}()
	var err error
	out, err = func() (any, error) {
		switch name {
		case "process_baseline":
			return e.toolProcessBaseline(ctx, args)
		case "query_events":
			return e.toolQueryEvents(ctx, args)
		case "query_event_context":
			return e.toolEventContext(ctx, args)
		case "query_event_raw":
			return e.toolEventRaw(ctx, args)
		case "collect_endpoint_evidence":
			return e.toolEndpointEvidence(ctx, args)
		case "process_lineage":
			return e.toolProcessLineage(ctx, args)
		case "host_alerts":
			return e.toolHostAlerts(ctx, args)
		case "ask_controller":
			return e.toolAskController(ctx, args)
		default:
			return nil, fmt.Errorf("未知工具 %s", name)
		}
	}()
	if err != nil {
		failed = true
		return fmt.Sprintf(`{"status":"error","coverage":"unknown","error": %q}`, err.Error())
	}
	b, _ := json.Marshal(out)
	return string(b)
}

type eventBrief struct {
	EventID           string                     `json:"event_id"`
	ProcessGUID       string                     `json:"process_guid,omitempty"`
	ParentProcessGUID string                     `json:"parent_process_guid,omitempty"`
	Ts                string                     `json:"ts"`
	Class             int                        `json:"class"`
	Source            string                     `json:"source"`
	AssetID           string                     `json:"asset_id,omitempty"`
	Host              string                     `json:"host,omitempty"`
	Raw               string                     `json:"raw"`
	RawTruncated      bool                       `json:"raw_truncated"`
	DNS               map[string]json.RawMessage `json:"dns,omitempty"`
	DNSOmitted        []string                   `json:"dns_omitted,omitempty"`
}

// processRecordBytes 血缘单级原文的上限，与 query_event_raw 精查一致；超过的多半是内联脚本，仍按摘录给出并标记裁剪。
const processRecordBytes = 4096

// ProcessRecord 血缘里单级进程的原文，去掉 process.parent_process：上一级由它自己的记录给出，
// 这样每级都能在上限内完整给出命令行、用户、容器与登录会话。超限或不是进程记录返回 nil。
func ProcessRecord(raw []byte) json.RawMessage {
	var doc map[string]json.RawMessage
	var proc map[string]json.RawMessage
	if json.Unmarshal(raw, &doc) != nil || json.Unmarshal(doc["process"], &proc) != nil || proc == nil {
		return nil
	}
	delete(proc, "parent_process")
	doc["process"] = RawJSON(proc)
	b := RawJSON(doc)
	if len(b) > processRecordBytes {
		return nil
	}
	return b
}

// RawJSON 序列化给模型看的原文：不把 < > & 转成 \u003c 之类的转义，模型照抄引用时才能与原值逐字对上
func RawJSON(v any) json.RawMessage {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if enc.Encode(v) != nil {
		return nil
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

func (e *Engine) toolQueryEvents(ctx context.Context, args string) (any, error) {
	var in struct {
		Keyword string `json:"keyword"`
		Hours   int    `json:"hours"`
		Mode    string `json:"mode"`
	}
	if json.Unmarshal([]byte(args), &in) != nil || in.Keyword == "" {
		return nil, fmt.Errorf("keyword 必填")
	}
	if in.Hours <= 0 || in.Hours > 168 {
		in.Hours = 24
	}
	if in.Mode == "" {
		in.Mode = "indexed"
	}
	if in.Mode != "indexed" && in.Mode != "raw" {
		return nil, fmt.Errorf("mode 必须为 indexed 或 raw")
	}
	match := eventsearch.ValuesKeyword(in.Keyword)
	if in.Mode == "raw" {
		match = eventsearch.RawKeyword(in.Keyword)
	}
	scope, err := e.incidentEventScope(ctx, e.investigationID)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	until := now.Add(clockskew.Max)
	since := now.Add(-time.Duration(in.Hours) * time.Hour)
	query := func() *ent.EventQuery {
		return e.DB.Event.Query().Where(entevent.TsGTE(since), entevent.TsLTE(until), scope).WithAsset()
	}
	rows, complete, err := eventsearch.Search(ctx, query, match, 16)
	if err != nil {
		return nil, err
	}
	truncated := len(rows) > 15 || !complete
	rows = rows[:min(len(rows), 15)]
	hosts := make([]*ent.Asset, len(rows))
	for i, ev := range rows {
		hosts[i] = ev.Edges.Asset
	}
	if err := e.rememberInvestigationAssets(ctx, hosts...); err != nil {
		return nil, err
	}
	out := make([]eventBrief, len(rows))
	for i, ev := range rows {
		out[i] = e.brief(ev, eventExcerptBytes)
	}
	// 归档缺口如实说：本工具只查热表，已归档冷事件（含时间窗早于归档边界的部分）搜不到。
	// 不带归档边界日期——triage 引擎没有冷层连接，写死一个日期反而会变成假话。
	return map[string]any{"status": "ok", "mode": in.Mode, "raw_mode_scope": "search_only", "raw_excerpt_limit_bytes": eventExcerptBytes, "items": out, "limit": 15, "returned": len(out), "truncated": truncated, "from": since, "to": until, "coverage": "仅覆盖本事件资产组内已采集且仍保留在热表的数据；已归档（移出热表）的冷事件不在检索范围内，时间窗早于归档边界的部分未搜索；indexed 不保证纯 UUID/32 位以上十六进制哈希值的覆盖，查这些值需用 raw。未发现不代表没有发生，截断时不能声称全量检索"}, nil
}

func (e *Engine) toolProcessLineage(ctx context.Context, args string) (any, error) {
	var in struct {
		ProcessGUID string `json:"process_guid"`
	}
	if json.Unmarshal([]byte(args), &in) != nil {
		return nil, fmt.Errorf("process_guid 必填")
	}
	guid, err := uuid.Parse(in.ProcessGUID)
	if err != nil {
		return nil, fmt.Errorf("process_guid 不是合法 UUID")
	}

	scope, err := e.incidentEventScope(ctx, e.investigationID)
	if err != nil {
		return nil, err
	}

	ancestors := []eventBrief{}
	ancestorTruncated, missingAncestor := false, false
	cur := guid
	for depth := 0; depth < 10; depth++ {
		ev, err := e.DB.Event.Query().
			Where(entevent.ProcessGUIDEQ(cur), scope).
			WithAsset().
			First(ctx)
		if err != nil {
			if !ent.IsNotFound(err) {
				return nil, err
			}
			missingAncestor = true
			break
		}
		if err := e.rememberInvestigationAssets(ctx, ev.Edges.Asset); err != nil {
			return nil, err
		}
		b := e.brief(ev, eventExcerptBytes)
		if record := ProcessRecord(ev.Raw); record != nil {
			b.Raw, b.RawTruncated = string(record), false
		}
		ancestors = append(ancestors, b)
		if ev.ParentProcessGUID == nil {
			break
		}
		cur = *ev.ParentProcessGUID
		ancestorTruncated = depth == 9
	}

	children, err := e.DB.Event.Query().
		Where(entevent.ParentProcessGUIDEQ(guid), scope).
		WithAsset().
		Limit(11).
		All(ctx)
	if err != nil {
		return nil, err
	}
	childTruncated := len(children) > 10
	children = children[:min(len(children), 10)]
	hosts := make([]*ent.Asset, len(children))
	for i, ev := range children {
		hosts[i] = ev.Edges.Asset
	}
	if err := e.rememberInvestigationAssets(ctx, hosts...); err != nil {
		return nil, err
	}
	childOut := make([]eventBrief, len(children))
	for i, ev := range children {
		childOut[i] = e.brief(ev, eventExcerptBytes)
	}
	return map[string]any{"self_and_ancestors": ancestors, "children": childOut, "status": "ok", "returned": len(ancestors) + len(childOut), "truncated": ancestorTruncated || childTruncated, "ancestors_truncated": ancestorTruncated, "children_truncated": childTruncated, "missing_ancestor": missingAncestor, "coverage": "仅限本事件资产组内已采集并保留的进程记录；血缘缺失不是正常或无父进程的证据。self_and_ancestors 每级的 raw 去掉了与上一级重复的 process.parent_process，4096 字节内完整给出，不按列表摘录裁剪；仍超限的才是摘录并标 raw_truncated"}, nil
}

func (e *Engine) toolHostAlerts(ctx context.Context, args string) (any, error) {
	var in struct {
		AssetID string `json:"asset_id"`
		Days    int    `json:"days"`
	}
	if json.Unmarshal([]byte(args), &in) != nil {
		return nil, fmt.Errorf("asset_id 必填")
	}
	assetID, err := uuid.Parse(in.AssetID)
	if err != nil {
		return nil, fmt.Errorf("asset_id 不是合法 UUID")
	}
	as, err := e.investigationAsset(ctx, assetID)
	if err != nil {
		return nil, err
	}
	if in.Days <= 0 || in.Days > 90 {
		in.Days = 7
	}
	now := time.Now().UTC()
	until := now.Add(clockskew.Max)
	since := now.AddDate(0, 0, -in.Days)
	rows, err := e.DB.Alert.Query().
		Where(
			entalert.AssetIDEQ(assetID),
			entalert.TsGTE(since), entalert.TsLTE(until),
		).
		Order(ent.Desc(entalert.FieldTs)).
		Limit(21).
		All(ctx)
	if err != nil {
		return nil, err
	}
	truncated := len(rows) > 20
	rows = rows[:min(len(rows), 20)]
	type alertBrief struct {
		Ts       string `json:"ts"`
		Rule     string `json:"rule"`
		Severity int16  `json:"severity"`
		Count    int    `json:"count"`
	}
	out := make([]alertBrief, len(rows))
	for i, a := range rows {
		e.noteExternal(a.IntegrationID != nil)
		rule := a.RuleID
		if e.Rules != nil {
			if title := e.Rules.TitleOf(a.RuleID); title != "" {
				rule = title
			}
		}
		out[i] = alertBrief{Ts: a.Ts.Format(time.RFC3339), Rule: rule, Severity: a.Severity, Count: a.Count}
	}
	result := map[string]any{"host": as.Hostname, "asset_id": assetID.String(), "alerts": out, "status": "ok", "limit": 20, "returned": len(out), "truncated": truncated, "from": since, "to": until, "coverage": "在本事件资产组内按告警首次出现时间筛选；无告警不代表没有事件或没有攻击"}
	for key, value := range collectionEvidence(as.CollectorHealth) {
		result[key] = value
	}
	return result, nil
}

// briefLimit 只做裁剪；交给模型的一律走 Engine.brief，那里记来源
func briefLimit(ev *ent.Event, limit int) eventBrief {
	raw := string(ev.Raw)
	truncated := len(raw) > limit
	if truncated {
		end := limit
		for end > 0 && !utf8.ValidString(raw[:end]) {
			end--
		}
		raw = raw[:end] + "…"
	}
	b := eventBrief{
		EventID:      ev.ID.String(),
		Ts:           ev.Ts.Format(time.RFC3339),
		Class:        ev.ClassUID,
		Source:       ev.Source,
		Raw:          raw,
		RawTruncated: truncated,
	}
	// 只给 asset ID 模型没法在结论里说出是哪台机器
	if ev.AssetID != nil {
		b.AssetID = ev.AssetID.String()
	}
	if ev.ProcessGUID != nil {
		b.ProcessGUID = ev.ProcessGUID.String()
	}
	if ev.ParentProcessGUID != nil {
		b.ParentProcessGUID = ev.ParentProcessGUID.String()
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(ev.Raw, &fields) == nil && fields["query"] != nil {
		b.DNS = make(map[string]json.RawMessage)
		for _, key := range []string{"query", "answers", "requester", "src_endpoint", "dst_endpoint", "process", "container"} {
			if value := fields[key]; len(value) > 2048 {
				b.DNSOmitted = append(b.DNSOmitted, key)
			} else if len(value) > 0 {
				b.DNS[key] = value
			}
		}
	}
	if ev.Edges.Asset != nil {
		b.Host = ev.Edges.Asset.Hostname
	}
	return b
}

// InvestigationContract 供生产研判与离线生成、评分共用，避免离线猜测工具能力。
func InvestigationContract() string {
	raw, _ := json.Marshal(investigationTools)
	return string(raw)
}

func investigationPrompt() string {
	return systemPrompt + "\n调查工具由服务端绑定当前事件，只能访问该事件资产所在组；未知归属或组外资产会拒绝，查询结果不代表全局数据。\n调查工具能力说明（不代表已执行，建议不得假设未提供的参数或能力）：\n" + InvestigationContract() + "\n服务端建议目录（未指定 verdict 的代码适用于所有结论；指定 verdict 必须匹配）：\n" + ActionContract() + TimeNote()
}
