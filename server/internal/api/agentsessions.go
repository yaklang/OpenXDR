package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"openxdr/server/ent"
	"openxdr/server/ent/agentsession"
	entalert "openxdr/server/ent/alert"
	entasset "openxdr/server/ent/asset"
	"openxdr/server/ent/finding"
	entincident "openxdr/server/ent/incident"
	"openxdr/server/ent/report"
	"openxdr/server/ent/sessionmessage"
	"openxdr/server/internal/agentchat"
	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/auth"
)

// piModel 当前 Pi 模型，未启用为空
func piModel(service *agentchat.Service) string {
	if service == nil {
		return ""
	}
	_, _, model := service.Endpoint()
	return model
}

func mapAgentSessions(mux *http.ServeMux, db *ent.Client, service *agentchat.Service) {
	mux.HandleFunc("POST /api/agent-sessions", func(w http.ResponseWriter, r *http.Request) {
		if piModel(service) == "" {
			http.Error(w, "Pi 未启用", 503)
			return
		}
		var body struct {
			GroupID  uuid.UUID `json:"groupId"`
			Title    string    `json:"title"`
			Subjects []string  `json:"subjects"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body) != nil || len(body.Title) > 200 {
			http.Error(w, "请求无效", 400)
			return
		}
		if !requireGroup(w, r, db, body.GroupID, "analyst") {
			return
		}
		if err := checkSubjects(r.Context(), db, body.GroupID, body.Subjects); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		create := db.AgentSession.Create().SetKind("chat").SetGroupID(body.GroupID).SetInitiator(auth.From(r.Context()).Username).SetModel(piModel(service)).SetTitle(body.Title).SetStatus("idle")
		if len(body.Subjects) > 0 {
			create.SetSubjects(body.Subjects)
		}
		session, err := create.Save(r.Context())
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.WriteHeader(201)
		writeJSON(w, session)
	})
	mux.HandleFunc("GET /api/agent-sessions", func(w http.ResponseWriter, r *http.Request) {
		id, err := uuid.Parse(r.URL.Query().Get("groupId"))
		if err != nil {
			http.Error(w, "groupId 必填", 400)
			return
		}
		if !requireGroup(w, r, db, id, "viewer") {
			return
		}
		rows, err := db.AgentSession.Query().Where(agentsession.GroupIDEQ(id)).Order(ent.Desc(agentsession.FieldCreatedAt)).Limit(100).All(r.Context())
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		writeJSON(w, rows)
	})
	mux.HandleFunc("GET /api/agent-sessions/{id}", func(w http.ResponseWriter, r *http.Request) {
		session, ok := getByPath(w, r, "id", "session", db.AgentSession.Get)
		if !ok {
			return
		}
		if !requireGroup(w, r, db, session.GroupID, "viewer") {
			return
		}
		writeJSON(w, session)
	})
	mux.HandleFunc("GET /api/agent-sessions/{id}/messages", func(w http.ResponseWriter, r *http.Request) {
		session, ok := getByPath(w, r, "id", "session", db.AgentSession.Get)
		if !ok {
			return
		}
		if !requireGroup(w, r, db, session.GroupID, "viewer") {
			return
		}
		after := 0
		if raw := r.URL.Query().Get("afterSeq"); raw != "" {
			var err error
			after, err = strconv.Atoi(raw)
			if err != nil || after < 0 {
				http.Error(w, "afterSeq 必须为非负整数", 400)
				return
			}
		}
		rows, err := db.SessionMessage.Query().Where(sessionmessage.SessionIDEQ(session.ID), sessionmessage.SeqGT(after)).Order(ent.Asc(sessionmessage.FieldSeq)).Limit(1000).All(r.Context())
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		writeJSON(w, rows)
	})
	mux.HandleFunc("POST /api/agent-sessions/{id}/messages", func(w http.ResponseWriter, r *http.Request) {
		if piModel(service) == "" {
			http.Error(w, "Pi 未启用", 503)
			return
		}
		session, ok := getByPath(w, r, "id", "session", db.AgentSession.Get)
		if !ok {
			return
		}
		if !requireGroup(w, r, db, session.GroupID, "analyst") {
			return
		}
		u := auth.From(r.Context())
		if session.Initiator != u.Username {
			http.Error(w, "只能继续自己发起的会话", 403)
			return
		}
		if !agentchat.Resumable(session) {
			http.Error(w, "会话正在运行，或不是可以继续的对话", 409)
			return
		}
		var body struct {
			Prompt          string                     `json:"prompt"`
			AttachedContext *agentchat.AttachedContext `json:"attachedContext"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&body) != nil || strings.TrimSpace(body.Prompt) == "" {
			http.Error(w, "prompt 必填且不超过 64 KiB", 400)
			return
		}
		// 运行在后台：请求只负责把会话切到 running，前端切页、断开都不影响；进度靠实时 SSE 与消息同步
		if err := service.StartWithContext(r.Context(), session.ID, u, body.Prompt, body.AttachedContext); err != nil {
			http.Error(w, err.Error(), 409)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		writeJSON(w, map[string]any{"id": session.ID})
	})
	// 实时 SSE 事件流：推送增量 delta、工具执行态、TaskBoard、ask_user 交互与上下文压紧通知。
	mux.HandleFunc("GET /api/agent-sessions/{id}/events", func(w http.ResponseWriter, r *http.Request) {
		session, ok := getByPath(w, r, "id", "session", db.AgentSession.Get)
		if !ok {
			return
		}
		if !requireGroup(w, r, db, session.GroupID, "viewer") {
			return
		}
		if service == nil {
			http.Error(w, "AI 助手未启用", 503)
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "不支持流式输出", 500)
			return
		}
		snap, ch, unsub, active := service.SubscribeEvents(r.Context(), session)
		defer unsub()

		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)

		writeSSEFrame := func(ev agentchat.LiveEvent) bool {
			raw, err := json.Marshal(ev)
			if err != nil {
				return false
			}
			if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, raw); err != nil {
				return false
			}
			flusher.Flush()
			return true
		}

		if !writeSSEFrame(snap) || !active {
			return
		}
		heartbeat := time.NewTicker(25 * time.Second)
		defer heartbeat.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-heartbeat.C:
				if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
					return
				}
				flusher.Flush()
			case ev, open := <-ch:
				if !open {
					return
				}
				if !writeSSEFrame(ev) {
					return
				}
			}
		}
	})
	// 中途纠偏（Solaris Steer）：对话运行中直接向模型注入新指导，无需中断停机。
	mux.HandleFunc("POST /api/agent-sessions/{id}/steer", func(w http.ResponseWriter, r *http.Request) {
		session, ok := getByPath(w, r, "id", "session", db.AgentSession.Get)
		if !ok {
			return
		}
		if !requireGroup(w, r, db, session.GroupID, "analyst") {
			return
		}
		u := auth.From(r.Context())
		if session.Initiator != u.Username {
			http.Error(w, "只能引导自己发起的会话", 403)
			return
		}
		if service == nil {
			http.Error(w, "AI 助手未启用", 503)
			return
		}
		var body struct {
			Prompt string `json:"prompt"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&body) != nil || strings.TrimSpace(body.Prompt) == "" {
			http.Error(w, "prompt 必填且不超过 16 KiB", 400)
			return
		}
		if err := service.Steer(r.Context(), session.ID, u, body.Prompt); err != nil {
			http.Error(w, err.Error(), 409)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		writeJSON(w, map[string]any{"id": session.ID, "steered": true})
	})
	// 人机交互回复：回答运行中 AI 通过 Solaris ask_user 提出的澄清或决策问题。
	mux.HandleFunc("POST /api/agent-sessions/{id}/interactions/{interactionId}", func(w http.ResponseWriter, r *http.Request) {
		session, ok := getByPath(w, r, "id", "session", db.AgentSession.Get)
		if !ok {
			return
		}
		if !requireGroup(w, r, db, session.GroupID, "analyst") {
			return
		}
		u := auth.From(r.Context())
		if session.Initiator != u.Username && !auth.Allowed(auth.GroupRole(r.Context(), db, u, session.GroupID), "admin") {
			http.Error(w, "无权回复该会话的提问", 403)
			return
		}
		if service == nil {
			http.Error(w, "AI 助手未启用", 503)
			return
		}
		interactionID := strings.TrimSpace(r.PathValue("interactionId"))
		if interactionID == "" {
			http.Error(w, "interactionId 无效", 400)
			return
		}
		var resolution map[string]any
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&resolution) != nil || len(resolution) == 0 {
			http.Error(w, "回复内容必须是有效的 JSON 对象", 400)
			return
		}
		rec, err := service.ResolveInteraction(r.Context(), session.ID, u, interactionID, resolution)
		if err != nil {
			http.Error(w, err.Error(), 409)
			return
		}
		writeJSON(w, rec)
	})
	// 读取当前会话的 Solaris 任务看板（TaskBoard）。
	mux.HandleFunc("GET /api/agent-sessions/{id}/tasks", func(w http.ResponseWriter, r *http.Request) {
		session, ok := getByPath(w, r, "id", "session", db.AgentSession.Get)
		if !ok {
			return
		}
		if !requireGroup(w, r, db, session.GroupID, "viewer") {
			return
		}
		if service == nil {
			writeJSON(w, map[string]any{"items": []any{}})
			return
		}
		tb, err := service.ReadTaskBoard(r.Context(), session.ID)
		if err != nil || tb == nil {
			writeJSON(w, map[string]any{"items": []any{}})
			return
		}
		writeJSON(w, tb)
	})
	// 分片读取 Solaris 工具大输出产物（Artifact）。
	mux.HandleFunc("GET /api/agent-sessions/{id}/artifacts/{ref}", func(w http.ResponseWriter, r *http.Request) {
		session, ok := getByPath(w, r, "id", "session", db.AgentSession.Get)
		if !ok {
			return
		}
		if !requireGroup(w, r, db, session.GroupID, "viewer") {
			return
		}
		if service == nil {
			http.Error(w, "AI 助手未启用", 503)
			return
		}
		ref := strings.TrimSpace(r.PathValue("ref"))
		if ref == "" {
			http.Error(w, "artifactRef 无效", 400)
			return
		}
		var offset uint64
		if raw := r.URL.Query().Get("offset"); raw != "" {
			v, err := strconv.ParseUint(raw, 10, 64)
			if err != nil {
				http.Error(w, "offset 必须为非负整数", 400)
				return
			}
			offset = v
		}
		limit := 65536
		if raw := r.URL.Query().Get("limit"); raw != "" {
			v, err := strconv.Atoi(raw)
			if err != nil || v < 1 || v > 262144 {
				http.Error(w, "limit 须为 1–262144 的整数", 400)
				return
			}
			limit = v
		}
		sl, err := service.ReadArtifact(r.Context(), session.ID, ref, offset, limit)
		if err != nil {
			http.Error(w, err.Error(), 404)
			return
		}
		writeJSON(w, map[string]any{
			"artifactRef": sl.ArtifactRef,
			"sha256":      sl.SHA256,
			"kind":        sl.Kind,
			"text":        airuntime.RedactSecretText(string(sl.Bytes)),
			"offset":      sl.Offset,
			"byteLength":  uint64(len(sl.Bytes)),
			"nextOffset":  sl.Offset + uint64(len(sl.Bytes)),
			"totalBytes":  sl.TotalBytes,
			"done":        sl.Done,
		})
	})
	// 停止：发起人或组 admin；只写停止请求，运行所在节点轮询到后收手，会话回到 idle 可接着问
	mux.HandleFunc("POST /api/agent-sessions/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		session, ok := getByPath(w, r, "id", "session", db.AgentSession.Get)
		if !ok {
			return
		}
		if !requireGroup(w, r, db, session.GroupID, "analyst") {
			return
		}
		u := auth.From(r.Context())
		if session.Initiator != u.Username && !auth.Allowed(auth.GroupRole(r.Context(), db, u, session.GroupID), "admin") {
			http.Error(w, "只能停止自己发起的会话", 403)
			return
		}
		if service == nil {
			http.Error(w, "Pi 未启用", 503)
			return
		}
		if err := service.Cancel(r.Context(), session.ID); err != nil {
			http.Error(w, err.Error(), 409)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /api/agent-reports", func(w http.ResponseWriter, r *http.Request) {
		id, err := uuid.Parse(r.URL.Query().Get("groupId"))
		if err != nil {
			http.Error(w, "groupId 必填", 400)
			return
		}
		if !requireGroup(w, r, db, id, "viewer") {
			return
		}
		rows, err := db.Report.Query().Where(report.GroupIDEQ(id)).Order(ent.Desc(report.FieldCreatedAt)).Limit(100).All(r.Context())
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		read, err := readOf(r.Context(), db, auth.From(r.Context()).ID, rows)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		out := make([]reportRow, len(rows))
		for i, row := range rows {
			out[i] = reportRow{row, read[row.ID]}
		}
		writeJSON(w, out)
	})
	mux.HandleFunc("GET /api/agent-reports/{id}", func(w http.ResponseWriter, r *http.Request) {
		row, ok := getByPath(w, r, "id", "report", db.Report.Get)
		if !ok {
			return
		}
		if !requireGroup(w, r, db, row.GroupID, "viewer") {
			return
		}
		writeJSON(w, row)
	})
}

// checkSubjects 「交给 AI」绑定的对象：incident:<id> 或 finding:<id>，最多 10 个，必须都属于会话所在组。
// 组内角色已在调用前检查过，这里与 scope.go 保持同一口径：跨组或含无归属告警的事件不得塞进本组会话。
func checkSubjects(ctx context.Context, db *ent.Client, group uuid.UUID, subjects []string) error {
	if len(subjects) > 10 {
		return errors.New("一次最多交给 AI 10 条")
	}
	var incidents, findings []uuid.UUID
	seenInc, seenFind := map[uuid.UUID]bool{}, map[uuid.UUID]bool{}
	for _, s := range subjects {
		kind, raw, _ := strings.Cut(s, ":")
		id, err := uuid.Parse(raw)
		if err != nil || (kind != "incident" && kind != "finding") {
			return fmt.Errorf("无效的对象 %q", s)
		}
		if kind == "incident" {
			if !seenInc[id] {
				seenInc[id] = true
				incidents = append(incidents, id)
			}
		} else {
			if !seenFind[id] {
				seenFind[id] = true
				findings = append(findings, id)
			}
		}
	}
	if len(incidents) > 0 {
		assets, err := db.Asset.Query().Where(entasset.GroupIDEQ(group)).IDs(ctx)
		if err != nil {
			return err
		}
		n, err := db.Incident.Query().
			Where(
				entincident.IDIn(incidents...),
				entincident.HasAlerts(),
				entincident.Not(entincident.HasAlertsWith(
					entalert.Or(entalert.AssetIDIsNil(), entalert.AssetIDNotIn(assets...)),
				)),
			).
			Count(ctx)
		if err != nil {
			return err
		}
		if n != len(incidents) {
			return errors.New("所选事件不都属于当前组")
		}
	}
	if len(findings) > 0 {
		n, err := db.Finding.Query().Where(finding.IDIn(findings...), finding.GroupIDEQ(group)).Count(ctx)
		if err != nil {
			return err
		}
		if n != len(findings) {
			return errors.New("所选待办不都属于当前组")
		}
	}
	return nil
}
