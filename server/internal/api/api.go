// Package api 前端专用只读 API + 分析师状态操作。
package api

import (
	"context"
	stdsql "database/sql"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"entgo.io/ent/dialect/sql"
	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/alert"
	entasset "openxdr/server/ent/asset"
	"openxdr/server/ent/contact"
	"openxdr/server/ent/incident"
	"openxdr/server/ent/schema"
	"openxdr/server/internal/agentchat"
	"openxdr/server/internal/alertscope"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/auth"
	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/hostres"
	"openxdr/server/internal/incidentstate"
	"openxdr/server/internal/intel"
	"openxdr/server/internal/response"
	"openxdr/server/internal/review"
	"openxdr/server/internal/sigma"
	"openxdr/server/internal/suppress"
	"openxdr/server/internal/triage"
)

// resolutionOf 结案说明与来源。人写了就用人的（原样是 AI 结案建议的，记为 ai_proposal）；
// 没写时只有结论与 AI 研判一致才行——判良性按误报关、判恶意或可疑按属实关——说明取研判摘要，记为 ai_verdict。
// 结论与研判相反正是最该写理由的时候，不能空着
func resolutionOf(inc *ent.Incident, status, note string) (string, *string, bool) {
	src := func(s string) *string { return &s }
	if note != "" {
		if p := inc.ClosureProposal; p != nil && note == strings.TrimSpace(p.Note) {
			return note, src("ai_proposal"), true
		}
		return note, nil, true
	}
	var v struct {
		Verdict string `json:"verdict"`
		Summary string `json:"summary"`
	}
	if json.Unmarshal(inc.AiVerdict, &v) != nil || v.Verdict == "" {
		return "", nil, false
	}
	agrees := status == "false_positive" && v.Verdict == "benign" ||
		status == "closed" && (v.Verdict == "malicious" || v.Verdict == "suspicious")
	if !agrees {
		return "", nil, false
	}
	summary := strings.TrimSpace(v.Summary)
	if summary == "" {
		summary = v.Verdict
	}
	return "采纳 AI 研判：" + summary, src("ai_verdict"), true
}

// triaged 是引擎专属状态，分析师只能在这四个之间拨
var analystStatuses = []string{"open", "closed", "authorized", "false_positive"}

type incidentSummary struct {
	ID         uuid.UUID       `json:"id"`
	CreatedAt  time.Time       `json:"createdAt"`
	Status     string          `json:"status"`
	Title      *string         `json:"title"`
	AiVerdict  json.RawMessage `json:"aiVerdict"`
	AlertCount int             `json:"alertCount"`
	// 派生自告警的最高级别，列表按轻重着色用
	Severity int16 `json:"severity"`
	// 第一条有归属资产的告警所在资产的组，前端按组过滤/展示
	GroupID *uuid.UUID `json:"groupId"`
	// 结案信息：谁、何时、为什么、哪条机制
	Resolution       *string    `json:"resolution"`
	ResolvedBy       *string    `json:"resolvedBy"`
	ResolvedAt       *time.Time `json:"resolvedAt"`
	ResolutionSource *string    `json:"resolutionSource,omitempty"`
	// ClosureProposal AI 的结案建议，人采纳或忽略
	ClosureProposal *schema.ClosureProposal `json:"closureProposal"`
	Work            *schema.IncidentWork    `json:"work,omitempty"`
	WorkNextCheckAt *time.Time              `json:"workNextCheckAt,omitempty"`
	// 研判节奏：上次研判时刻与累计次数；Retriage 为 pending（有新证据，冷却到期重研判）或 urgent（升级类，立即重研判），空为无
	TriagedAt       *time.Time `json:"triagedAt"`
	TriageCount     int        `json:"triageCount"`
	TriageStartedAt *time.Time `json:"triageStartedAt,omitempty"`
	Retriage        string     `json:"retriage,omitempty"`
	// 研判连续失败次数与下次重试时刻
	TriageFailures int        `json:"triageFailures,omitempty"`
	TriageRetryAt  *time.Time `json:"triageRetryAt,omitempty"`
}

type alertRow struct {
	ID        uuid.UUID  `json:"id"`
	Ts        time.Time  `json:"ts"`
	LastTs    *time.Time `json:"lastTs"`
	Count     int        `json:"count"`
	Severity  int16      `json:"severity"`
	RuleID    string     `json:"ruleId"`
	RuleTitle *string    `json:"ruleTitle"`
	// RuleAuthor 规则作者：社区规则的许可要求命中展示时保留
	RuleAuthor string          `json:"ruleAuthor,omitempty"`
	Event      json.RawMessage `json:"event"`
	// 合成检测（心跳等）的依据，一行人读的话；规则命中为空
	Detail *string `json:"detail,omitempty"`
	// 来自登记的可信自动化来源（能出现在 incident 里的只有高危例外）
	Automation *automationRef `json:"automation,omitempty"`
	// 来自容器健康检查（能出现在 incident 里的只有高危例外）
	Healthcheck bool `json:"healthcheck,omitempty"`
	Traffic     bool `json:"traffic"`
	// 第三方连接器提交的告警来自哪个集成，第一方告警为空
	Integration *integrationRef `json:"integration,omitempty"`
	// 告警所在主机：跨主机的事件要看得出每条落在哪台上
	AssetID  *uuid.UUID `json:"assetId,omitempty"`
	Hostname string     `json:"hostname,omitempty"`
}

type incidentDetail struct {
	incidentSummary
	Graph json.RawMessage `json:"graph"`
	// 响应指令要下发到具体主机，取告警里第一个有归属的资产
	AssetID *uuid.UUID `json:"assetId"`
	Alerts  []alertRow `json:"alerts"`
}

// Handler 组装控制台的 REST 路由。conn 是冷归档读取用的原始连接（与 ent 共用同一个池），
// 为 nil 时冷层整体不参与：没有冷库连接的部署（比如绝大多数集成测试）行为与没有冷归档时一致。
func Handler(db *ent.Client, conn *stdsql.DB, rules sigma.Catalog, hub *response.Hub, suppressions *suppress.Store, intelStore *intel.Store, selfEndpoints []string, chats ...*agentchat.Service) http.Handler {
	return HandlerWithTraffic(db, conn, rules, hub, suppressions, intelStore, selfEndpoints, nil, chats...)
}

func HandlerWithTraffic(db *ent.Client, conn *stdsql.DB, rules sigma.Catalog, hub *response.Hub, suppressions *suppress.Store, intelStore *intel.Store, selfEndpoints []string, lookup *Traffic, chats ...*agentchat.Service) http.Handler {
	mux := http.NewServeMux()
	gate := &commandgate.Gate{DB: db, Hub: hub}
	var chat *agentchat.Service
	if len(chats) > 0 {
		chat = chats[0]
	}
	if chat != nil && chat.Gate != nil {
		gate = chat.Gate
	}
	mapCommands(mux, db, rules, hub, selfEndpoints, gate)
	mapCommandPolicy(mux, db, gate)
	mapAgentSessions(mux, db, chat)
	mapAIObservability(mux, db, chat)
	mapAIRevisions(mux, db, chat)
	mapAIKnowledge(mux, db, chat)
	mapSuppressions(mux, db, suppressions, rules)
	mapTrustedSources(mux, db)
	mapTrustedSourceEdits(mux, db)
	mapIntel(mux, db, intelStore)
	mapIntelAllow(mux, db, intelStore)
	mapStats(mux, db, rules)
	mapEvents(mux, db, conn)
	mapRules(mux, db, rules)
	mapAttack(mux, rules)
	mapReport(mux, db, rules)
	mapAgentConfig(mux, db)
	mapUsers(mux, db)
	var queries queryProvisioner
	if chat != nil {
		queries, _ = chat.Query.(queryProvisioner)
	}
	mapGroups(mux, db, queries)
	mapTasks(mux, db)
	mapTaskCalendar(mux, db)
	mapSSHDecoys(mux, db)
	mapFindings(mux, db)
	mapFindingDecisions(mux, db, chat)
	mapMemories(mux, db)
	mapReportRender(mux, db)
	mapReportReads(mux, db)

	mapIncidents(mux, db, rules, intelStore, lookup)
	mux.HandleFunc("GET /api/assets", listAssets(db))
	mux.HandleFunc("POST /api/assets/{id}/retire", retireAsset(db, true))
	mux.HandleFunc("POST /api/assets/{id}/restore", retireAsset(db, false))
	mux.HandleFunc("POST /api/assets/{id}/uninstall", uninstallAgent(db, hub))
	mux.HandleFunc("POST /api/assets/{id}/park", parkAsset(db, true))
	mux.HandleFunc("POST /api/assets/{id}/unpark", parkAsset(db, false))
	mux.HandleFunc("POST /api/assets/export", exportAssets(db))
	return mux
}

// mapIncidents 事件列表、按规则归并、详情、单个与批量结案、忽略结案建议。
func mapIncidents(mux *http.ServeMux, db *ent.Client, rules sigma.Catalog, intelStore *intel.Store, lookup *Traffic) {
	mux.HandleFunc("GET /api/incidents", listIncidents(db))
	mux.HandleFunc("GET /api/incidents/groups", listIncidentGroups(db, rules))
	mux.HandleFunc("POST /api/incidents/batch-status", resolveIncidents(db, intelStore))
	mux.HandleFunc("GET /api/incidents/{id}", getIncident(db, rules, lookup))
	mux.HandleFunc("GET /api/incidents/{id}/process-tree", getIncidentProcessTree(db, rules))
	mux.HandleFunc("GET /api/incidents/{id}/triage-runs", incidentTriageRuns(db))
	mux.HandleFunc("POST /api/incidents/{id}/status", setIncidentStatus(db, intelStore))
	mux.HandleFunc("GET /api/incidents/{id}/tickets", incidentTickets(db))
	mux.HandleFunc("DELETE /api/incidents/{id}/closure-proposal", dismissClosureProposal(db))
}

// filterIncidentStatus 列表的状态筛选，空串不过滤。
func filterIncidentStatus(q *ent.IncidentQuery, status string) *ent.IncidentQuery {
	switch status {
	case "":
	case "unresolved":
		// 待处置：引擎已研判但分析师还没结案的也算
		q = q.Where(incident.StatusIn("open", "triaged"))
	case "review":
		// 需人工复核：与通知推送同一口径
		q = q.Where(review.Needed())
	default:
		q = q.Where(incident.StatusEQ(status))
	}
	return q
}

// listIncidents 事件列表：按状态、资产过滤，分页，附告警数、最高级别与所属组。
func listIncidents(db *ent.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, ok := requireScope(w, r, db, "viewer")
		if !ok {
			return
		}
		q := filterIncidentStatus(db.Incident.Query().Where(s.incident()...), r.URL.Query().Get("status"))
		// 资产详情页：涉及这台主机的事件
		if v := r.URL.Query().Get("assetId"); v != "" {
			id, err := uuid.Parse(v)
			if err != nil {
				http.Error(w, "无效的 assetId", http.StatusBadRequest)
				return
			}
			q = q.Where(incident.HasAlertsWith(alert.AssetIDEQ(id)))
		}
		limit := 50
		if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil {
			limit = min(max(n, 1), 500)
		}
		offset := 0
		if n, err := strconv.Atoi(r.URL.Query().Get("offset")); err == nil && n > 0 {
			offset = n
		}
		total, err := q.Clone().Count(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		incidents, err := q.Order(ent.Desc(incident.FieldCreatedAt)).Limit(limit).Offset(offset).All(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		ids := make([]uuid.UUID, len(incidents))
		for i, inc := range incidents {
			ids[i] = inc.ID
		}
		var counts []struct {
			IncidentID uuid.UUID `json:"incident_id"`
			Count      int       `json:"count"`
			Max        int16     `json:"max"`
		}
		if err := db.Alert.Query().
			Where(alert.IncidentIDIn(ids...)).
			GroupBy(alert.FieldIncidentID).
			Aggregate(ent.Count(), ent.Max(alert.FieldSeverity)).
			Scan(r.Context(), &counts); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		countBy := map[uuid.UUID]int{}
		sevBy := map[uuid.UUID]int16{}
		for _, c := range counts {
			countBy[c.IncidentID] = c.Count
			sevBy[c.IncidentID] = c.Max
		}

		groupBy, err := incidentGroups(r.Context(), db, ids)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		out := make([]incidentSummary, len(incidents))
		for i, inc := range incidents {
			out[i] = summarize(inc, countBy[inc.ID], sevBy[inc.ID])
			out[i].GroupID = groupBy[inc.ID]
		}
		w.Header().Set("X-Total-Count", strconv.Itoa(total))
		writeJSON(w, out)
	}
}

// getIncident 事件详情：事件图与按时间排列的告警。
func getIncident(db *ent.Client, rules sigma.Catalog, lookup *Traffic) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := uuid.Parse(r.PathValue("id"))
		if err != nil {
			http.Error(w, "无效的 incident id", http.StatusBadRequest)
			return
		}
		if !incidentVisible(w, r, db, id, "viewer") {
			return
		}
		inc, err := db.Incident.Get(r.Context(), id)
		if ent.IsNotFound(err) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		alerts, err := db.Alert.Query().
			Where(alert.IncidentIDEQ(id)).
			Order(ent.Asc(alert.FieldTs)).
			Limit(500).
			WithEvent().
			WithAsset(func(q *ent.AssetQuery) { q.Select(entasset.FieldID, entasset.FieldHostname, entasset.FieldGroupID) }).
			All(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		var sources []uuid.UUID
		for _, a := range alerts {
			if a.AutomationID != nil {
				sources = append(sources, *a.AutomationID)
			}
		}
		names, err := automationNames(r.Context(), db, sources)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		refs, err := integrationRefs(r.Context(), db, alerts)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		var assetID *uuid.UUID
		var maxSev int16
		rows := make([]alertRow, len(alerts))
		for i, a := range alerts {
			if assetID == nil && a.AssetID != nil {
				assetID = a.AssetID
			}
			if a.Severity > maxSev {
				maxSev = a.Severity
			}
			row := alertRow{
				ID: a.ID, Ts: a.Ts, LastTs: a.LastTs, Count: a.Count,
				Severity: a.Severity, RuleID: a.RuleID, Detail: a.Detail, Automation: refOf(a, names), Healthcheck: a.Healthcheck,
				Integration: refs[a.ID],
			}
			if title := rules.TitleOf(a.RuleID); title != "" {
				row.RuleTitle = &title
			} else if externalRule(a.RuleID) {
				row.RuleTitle = a.Detail
			}
			row.RuleAuthor = rules.AuthorOf(a.RuleID)
			row.AssetID = a.AssetID
			if a.Edges.Asset != nil {
				row.Hostname = a.Edges.Asset.Hostname
			}
			if a.Edges.Event != nil {
				row.Event = a.Edges.Event.Raw
			}
			rows[i] = row
		}
		if err := lookup.mark(r.Context(), id, alerts, rows); err != nil {
			http.Error(w, "流量源查询失败", 500)
			return
		}
		groupBy, err := incidentGroups(r.Context(), db, []uuid.UUID{id})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		summary := summarize(inc, len(alerts), maxSev)
		summary.GroupID = groupBy[id]
		writeJSON(w, incidentDetail{
			incidentSummary: summary,
			Graph:           inc.Graph,
			AssetID:         assetID,
			Alerts:          rows,
		})
	}
}

// setIncidentStatus 结案必须写结论备注：closed 属实已处置，false_positive 误报或良性；备注会作为案例喂回研判
func setIncidentStatus(db *ent.Client, intelStore *intel.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := uuid.Parse(r.PathValue("id"))
		if err != nil {
			http.Error(w, "无效的 incident id", http.StatusBadRequest)
			return
		}
		var body struct {
			Status string `json:"status"`
			Note   string `json:"note"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || !slices.Contains(analystStatuses, body.Status) {
			http.Error(w, "status 必须是 open / closed / authorized / false_positive", http.StatusBadRequest)
			return
		}
		note := strings.TrimSpace(body.Note)
		if utf8.RuneCountInString(note) > 2000 {
			http.Error(w, "结论备注最多 2000 字", http.StatusBadRequest)
			return
		}
		tx, err := db.Tx(r.Context())
		if err != nil {
			http.Error(w, "无法开始结案事务", 500)
			return
		}
		defer tx.Rollback()
		if !incidentVisible(w, r, tx.Client(), id, "analyst") {
			return
		}
		inc, err := tx.Incident.Query().Where(incident.IDEQ(id)).Where(func(s *sql.Selector) { s.ForUpdate() }).Only(r.Context())
		if ent.IsNotFound(err) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// 人改了状态，AI 的结案建议就作废了（采纳也走这里）
		u := tx.Incident.UpdateOneID(id).SetStatus(body.Status).ClearClosureProposal()
		if body.Status == "open" {
			u.SetWork(&schema.IncidentWork{Version: 1, Owner: "human", ManualOwner: auth.From(r.Context()).Username}).ClearResolution().ClearResolvedBy().ClearResolvedAt().ClearResolutionSource().ClearWorkNextCheckAt().ClearTriageStartedAt().ClearTriageHeartbeatAt().SetTriageFailures(0).ClearTriageRetryAt()
		} else {
			resolution, source, ok := resolutionOf(inc, body.Status, note)
			if !ok {
				http.Error(w, "结论与 AI 研判不一致或事件没有研判时，须写明理由", http.StatusBadRequest)
				return
			}
			u.SetResolution(resolution).SetNillableResolutionSource(source).
				SetResolvedBy(auth.From(r.Context()).Username).SetResolvedAt(time.Now())
		}
		err = u.Exec(r.Context())
		if ent.IsNotFound(err) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := audit.Checked(r.Context(), tx.AuditLog.Create(), audit.Actor(r.Context()), audit.RemoteAddr(r), "incident_status", id.String(), strings.TrimSpace(body.Status+" "+note)); err != nil {
			http.Error(w, "结案审计失败", 500)
			return
		}
		if err := incidentstate.Record(r.Context(), tx, id, incidentstate.StatusChanged, incidentstate.Origin{Kind: "user", ID: auth.From(r.Context()).ID.String()}, inc.Status); err != nil {
			http.Error(w, "保存结案消息失败", 500)
			return
		}
		// 确认风险（closed）写入 IOC；误报、重开或授权活动撤销确认；与状态变更同事务，失败回滚
		if intelStore != nil {
			if _, err := intel.ApplyStatus(r.Context(), tx.Client(), id, body.Status, auth.From(r.Context()).Username); err != nil {
				http.Error(w, "写入威胁情报失败", 500)
				return
			}
		}
		if err := tx.Commit(); err != nil {
			http.Error(w, "结案提交失败", 500)
			return
		}
		if intelStore != nil {
			intelStore.Reload(r.Context())
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// dismissClosureProposal 忽略 AI 的结案建议
func dismissClosureProposal(db *ent.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := uuid.Parse(r.PathValue("id"))
		if err != nil {
			http.Error(w, "无效的 incident id", http.StatusBadRequest)
			return
		}
		if !incidentVisible(w, r, db, id, "analyst") {
			return
		}
		if err := db.Incident.UpdateOneID(id).ClearClosureProposal().Exec(r.Context()); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		audit.Log(r.Context(), db, r, "incident_proposal_dismissed", id.String(), "")
		w.WriteHeader(http.StatusNoContent)
	}
}

// listAssets 可见范围内的资产清单。
func listAssets(db *ent.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, ok := requireScope(w, r, db, "viewer")
		if !ok {
			return
		}
		q := db.Asset.Query().Where(s.asset()...)
		// 下线的主机默认不列出，?retired=1 连同它们一起
		if r.URL.Query().Get("retired") != "1" {
			q.Where(entasset.RetiredAtIsNil())
		}
		assets, err := q.
			WithOwnerContact(func(cq *ent.ContactQuery) {
				// 列表接口绝不查询也不返回邮箱与手机号等个人信息
				cq.Select(contact.FieldID, contact.FieldName, contact.FieldOrg)
			}).
			Order(ent.Asc(entasset.FieldHostname)).All(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		type assetRow struct {
			ID        uuid.UUID  `json:"id"`
			Hostname  string     `json:"hostname"`
			Os        *string    `json:"os"`
			OsDisplay *string    `json:"osDisplay"`
			IPAddrs   []string   `json:"ipAddrs"`
			AgentID   *uuid.UUID `json:"agentId"`
			FirstSeen time.Time  `json:"firstSeen"`
			LastSeen  time.Time  `json:"lastSeen"`
			GroupID   *uuid.UUID `json:"groupId"`
			// 失联通知已发出时的起始时刻，前端据此标红
			SilentSince     *time.Time      `json:"silentSince"`
			AgentVersion    *string         `json:"agentVersion"`
			CollectorHealth json.RawMessage `json:"collectorHealth"`
			// 流量探针：同机探针的版本、心跳与抓包状态，没有探针时为空
			SensorVersion *string         `json:"sensorVersion"`
			SensorSeen    *time.Time      `json:"sensorSeen"`
			SensorHealth  json.RawMessage `json:"sensorHealth"`
			// 下线：时间、操作人与原因，没下线时为空
			RetiredAt     *time.Time `json:"retiredAt"`
			RetiredBy     *string    `json:"retiredBy"`
			RetiredReason *string    `json:"retiredReason"`
			// 停机保留：管理员确认按计划关机保留，没设时为空
			ParkedAt     *time.Time `json:"parkedAt"`
			ParkedBy     *string    `json:"parkedBy"`
			ParkedReason *string    `json:"parkedReason"`
			// 资产台账与画像摘要字段（列表可选展示）
			Role             *string    `json:"role"`
			Criticality      *int       `json:"criticality"`
			Location         *string    `json:"location"`
			CloudRegion      *string    `json:"cloudRegion"`
			Notes            *string    `json:"notes"`
			OwnerContactID   *uuid.UUID `json:"ownerContactId"`
			OwnerContactName *string    `json:"ownerContactName"`
			OwnerContactOrg  *string    `json:"ownerContactOrg"`
			// 主机资源指标（选配），没开或没上报过时为空
			Resources *hostres.View `json:"resources"`
		}
		out := make([]assetRow, len(assets))
		now := time.Now()
		for i, a := range assets {
			var ownerName, ownerOrg *string
			if c := a.Edges.OwnerContact; c != nil {
				name := c.Name
				ownerName = &name
				ownerOrg = c.Org
			}
			var cloudRegion *string
			if len(a.Cloud) > 0 {
				var cm struct {
					Region string `json:"region"`
				}
				if json.Unmarshal(a.Cloud, &cm) == nil && cm.Region != "" {
					cloudRegion = &cm.Region
				}
			}
			out[i] = assetRow{
				ID: a.ID, Hostname: a.Hostname, Os: a.Os, OsDisplay: a.OsDisplay, IPAddrs: a.IPAddrs,
				AgentID: a.AgentID, FirstSeen: a.FirstSeen, LastSeen: a.LastSeen, GroupID: a.GroupID,
				SilentSince: a.SilentSince, AgentVersion: a.AgentVersion, CollectorHealth: a.CollectorHealth,
				SensorVersion: a.SensorVersion, SensorSeen: a.SensorSeen, SensorHealth: a.SensorHealth,
				RetiredAt: a.RetiredAt, RetiredBy: a.RetiredBy, RetiredReason: a.RetiredReason,
				ParkedAt: a.ParkedAt, ParkedBy: a.ParkedBy, ParkedReason: a.ParkedReason,
				Role: a.Role, Criticality: a.Criticality, Location: a.Location, CloudRegion: cloudRegion,
				Notes: a.Notes, OwnerContactID: a.OwnerContactID, OwnerContactName: ownerName, OwnerContactOrg: ownerOrg,
				Resources: hostres.ViewOf(a.Resources, now),
			}
		}
		writeJSON(w, out)
	}
}

func summarize(inc *ent.Incident, alertCount int, severity int16) incidentSummary {
	return incidentSummary{
		ID: inc.ID, CreatedAt: inc.CreatedAt, Status: inc.Status,
		Title: inc.Title, AiVerdict: inc.AiVerdict, AlertCount: alertCount,
		Severity: severity, Resolution: inc.Resolution, ResolvedBy: inc.ResolvedBy, ResolvedAt: inc.ResolvedAt,
		ResolutionSource: inc.ResolutionSource,
		ClosureProposal:  inc.ClosureProposal, Work: inc.Work, WorkNextCheckAt: inc.WorkNextCheckAt,
		TriagedAt: inc.TriagedAt, TriageCount: inc.TriageCount, Retriage: retriageOf(inc),
		TriageFailures: inc.TriageFailures, TriageRetryAt: inc.TriageRetryAt,
		TriageStartedAt: triage.RunningStartedAt(inc, time.Now()),
	}
}

func retriageOf(inc *ent.Incident) string {
	switch {
	case review.IsUrgent(inc):
		return "urgent"
	case review.IsRetriage(inc):
		return "pending"
	}
	return ""
}

// incidentGroups 各 incident 第一条有归属的告警的组（口径见 alertscope）。
// 按 (incident, 资产, 告警自带的组) 聚合最早时间，行数只随涉及的主机数增长，不随告警量膨胀。
func incidentGroups(ctx context.Context, db *ent.Client, ids []uuid.UUID) (map[uuid.UUID]*uuid.UUID, error) {
	var firsts []struct {
		IncidentID uuid.UUID  `json:"incident_id"`
		AssetID    *uuid.UUID `json:"asset_id"`
		GroupID    *uuid.UUID `json:"group_id"`
		Min        time.Time  `json:"min"`
	}
	err := db.Alert.Query().
		Where(alert.IncidentIDIn(ids...), alert.Or(alert.AssetIDNotNil(), alert.GroupIDNotNil())).
		GroupBy(alert.FieldIncidentID, alert.FieldAssetID, alert.FieldGroupID).
		Aggregate(ent.Min(alert.FieldTs)).
		Scan(ctx, &firsts)
	if err != nil {
		return nil, err
	}
	first := map[uuid.UUID]*ent.Alert{}
	assetIDs := make([]uuid.UUID, 0, len(firsts))
	for _, f := range firsts {
		if old, ok := first[f.IncidentID]; !ok || f.Min.Before(old.Ts) {
			first[f.IncidentID] = &ent.Alert{Ts: f.Min, AssetID: f.AssetID, GroupID: f.GroupID}
		}
		if f.AssetID != nil {
			assetIDs = append(assetIDs, *f.AssetID)
		}
	}
	assets, err := db.Asset.Query().Where(entasset.IDIn(assetIDs...)).All(ctx)
	if err != nil {
		return nil, err
	}
	byID := map[uuid.UUID]*ent.Asset{}
	for _, a := range assets {
		byID[a.ID] = a
	}
	out := make(map[uuid.UUID]*uuid.UUID, len(first))
	for inc, a := range first {
		if a.AssetID != nil {
			a.Edges.Asset = byID[*a.AssetID]
		}
		out[inc] = alertscope.Group(a)
	}
	return out, nil
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONStatus(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
