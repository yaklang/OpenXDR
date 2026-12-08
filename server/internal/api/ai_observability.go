package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/aisessionbinding"
	"openxdr/server/internal/agentchat"
	"openxdr/server/internal/airuntime"
)

func runtimeOf(chat *agentchat.Service) *airuntime.Runtime {
	if chat == nil {
		return nil
	}
	return chat.AIRuntime
}

// mapAIObservability 注册全局 AI 实时遥测、全站 SSE、无锁 Trace 投影与脱敏产物读取接口。
func mapAIObservability(mux *http.ServeMux, db *ent.Client, chat *agentchat.Service) {
	mux.HandleFunc("GET /api/ai/live-agents", func(w http.ResponseWriter, r *http.Request) {
		sc, ok := requireScope(w, r, db, "viewer")
		if !ok {
			return
		}
		rt := runtimeOf(chat)
		if rt == nil {
			writeJSON(w, airuntime.LiveAgentsSnapshot{
				Status:         "idle",
				SolarisVersion: airuntime.SolarisAgentVersion(),
				Runs:           []airuntime.TelemetryRun{},
			})
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, rt.Telemetry().Snapshot(sc.all, sc.groups))
	})

	// 全局 AI 实时事件流（<100ms 合并防抖，按用户资产组权限严格隔离）
	mux.HandleFunc("GET /api/ai/events", func(w http.ResponseWriter, r *http.Request) {
		sc, ok := requireScope(w, r, db, "viewer")
		if !ok {
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "不支持流式输出", http.StatusInternalServerError)
			return
		}
		rt := runtimeOf(chat)
		if rt == nil {
			http.Error(w, "AI 运行时未启用", http.StatusServiceUnavailable)
			return
		}

		snap, ch, unsub := rt.Telemetry().Subscribe(sc.all, sc.groups)
		defer unsub()

		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)

		writeFrame := func(eventName string, payload any) bool {
			raw, err := json.Marshal(payload)
			if err != nil {
				return false
			}
			if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", eventName, raw); err != nil {
				return false
			}
			flusher.Flush()
			return true
		}

		if !writeFrame("agents.update", snap) {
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
				var payload any = ev
				if ev.Type == "agents.update" && ev.Data != nil {
					payload = ev.Data
				}
				if !writeFrame(ev.Type, payload) {
					return
				}
			}
		}
	})

	// 事件无锁 AI Trace 投影（基于 Solaris SessionInspector + TelemetryHub 实时叠加）
	mux.HandleFunc("GET /api/incidents/{id}/trace", func(w http.ResponseWriter, r *http.Request) {
		id, err := uuid.Parse(r.PathValue("id"))
		if err != nil {
			http.Error(w, "事件 ID 无效", http.StatusBadRequest)
			return
		}
		if !incidentVisible(w, r, db, id, "viewer") {
			return
		}
		rt := runtimeOf(chat)
		if rt == nil {
			writeJSON(w, airuntime.EntityTrace{
				EntityKind: "incident",
				EntityID:   id.String(),
				Stages:     []string{},
				Sessions:   []airuntime.TraceSessionSummary{},
				TaskBoards: []airuntime.TraceTaskBoard{},
				ToolCalls:  []airuntime.TraceToolCall{},
			})
			return
		}
		rows, err := db.AISessionBinding.Query().
			Where(
				aisessionbinding.EntityKindEQ("incident"),
				aisessionbinding.EntityIDEQ(id),
			).
			Order(ent.Asc(aisessionbinding.FieldCreatedAt)).
			All(r.Context())
		if err != nil {
			http.Error(w, "查询会话绑定失败", http.StatusInternalServerError)
			return
		}
		refs := bindingsToRefs(rows)
		trace, err := rt.ProjectEntityTrace(r.Context(), "incident", id.String(), refs)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, trace)
	})

	// 定时任务执行记录的无锁 Trace 投影
	mux.HandleFunc("GET /api/tasks/runs/{sessionId}/trace", func(w http.ResponseWriter, r *http.Request) {
		session, ok := getByPath(w, r, "sessionId", "session", db.AgentSession.Get)
		if !ok {
			return
		}
		if !requireGroup(w, r, db, session.GroupID, "viewer") {
			return
		}
		rt := runtimeOf(chat)
		if rt == nil {
			writeJSON(w, airuntime.EntityTrace{
				EntityKind: "task_run",
				EntityID:   session.ID.String(),
				Sessions:   []airuntime.TraceSessionSummary{},
				Stages:     []string{},
				TaskBoards: []airuntime.TraceTaskBoard{},
				ToolCalls:  []airuntime.TraceToolCall{},
				Timeline: airuntime.TraceTimeline{
					Agents:   []airuntime.TraceAgent{},
					Spans:    []airuntime.TraceSpan{},
					Handoffs: []airuntime.TraceHandoff{},
				},
			})
			return
		}
		rows, err := db.AISessionBinding.Query().
			Where(
				aisessionbinding.EntityKindEQ("task_run"),
				aisessionbinding.EntityIDEQ(session.ID),
			).
			Order(ent.Asc(aisessionbinding.FieldCreatedAt)).
			All(r.Context())
		if err != nil {
			http.Error(w, "查询会话绑定失败", http.StatusInternalServerError)
			return
		}
		refs := bindingsToRefs(rows)
		if len(refs) == 0 {
			refs = append(refs, airuntime.SessionBindingRef{
				Stage:            "task",
				StageLabel:       "定时任务",
				SolarisSessionID: "chat-" + session.ID.String(),
				Model:            session.Model,
				Status:           "archived",
				CreatedAt:        session.CreatedAt,
				UpdatedAt:        session.CreatedAt,
			})
		}
		trace, err := rt.ProjectEntityTrace(r.Context(), "task_run", session.ID.String(), refs)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, trace)
	})

	// 脱敏产物切片懒加载（严格校验组/事件可见性，绝不越权读取跨组产物）
	mux.HandleFunc("GET /api/ai/sessions/{sessionId}/artifacts/{ref}", func(w http.ResponseWriter, r *http.Request) {
		sid := strings.TrimSpace(r.PathValue("sessionId"))
		ref := strings.TrimSpace(r.PathValue("ref"))
		if sid == "" || ref == "" {
			http.Error(w, "参数无效", http.StatusBadRequest)
			return
		}
		rt := runtimeOf(chat)
		if rt == nil {
			http.Error(w, "AI 运行时未启用", http.StatusServiceUnavailable)
			return
		}

		// 鉴权：优先从 AISessionBinding 核验，其次兼容 chat-<uuid> 交互会话。
		authorized := false
		targetNode := ""
		if b, err := db.AISessionBinding.Query().Where(aisessionbinding.SolarisSessionIDEQ(sid)).Only(r.Context()); err == nil {
			targetNode = b.NodeID
			switch b.EntityKind {
			case "incident":
				if !incidentVisible(w, r, db, b.EntityID, "viewer") {
					return
				}
				authorized = true
			default:
				if b.GroupID != nil {
					if !requireGroup(w, r, db, *b.GroupID, "viewer") {
						return
					}
					authorized = true
				} else {
					sc, ok := requireScope(w, r, db, "viewer")
					if !ok {
						return
					}
					if !sc.all {
						deny(w, r, "admin")
						return
					}
					authorized = true
				}
			}
		} else if rawUUID, ok := strings.CutPrefix(sid, "chat-"); ok {
			if sessID, pErr := uuid.Parse(rawUUID); pErr == nil {
				sess, sErr := db.AgentSession.Get(r.Context(), sessID)
				if sErr == nil {
					if !requireGroup(w, r, db, sess.GroupID, "viewer") {
						return
					}
					if sess.OwnerNodeID != nil {
						targetNode = strings.TrimSpace(*sess.OwnerNodeID)
					}
					authorized = true
				}
			}
		}
		if !authorized {
			http.NotFound(w, r)
			return
		}

		var offset uint64
		if raw := r.URL.Query().Get("offset"); raw != "" {
			v, err := strconv.ParseUint(raw, 10, 64)
			if err != nil {
				http.Error(w, "offset 无效", http.StatusBadRequest)
				return
			}
			offset = v
		}
		limit := 16384
		if raw := r.URL.Query().Get("limit"); raw != "" {
			v, err := strconv.Atoi(raw)
			if err != nil || v <= 0 {
				http.Error(w, "limit 无效", http.StatusBadRequest)
				return
			}
			limit = min(v, 65536)
		}

		var res *airuntime.ArtifactReadResult
		if targetNode != "" && targetNode != rt.Accessor().NodeID() && chat != nil && chat.NodeRouter != nil {
			var remote airuntime.ArtifactReadResult
			if err := chat.NodeRouter.Call(r.Context(), targetNode, airuntime.NodeSessionRequest{
				Op:               "artifact",
				SolarisSessionID: sid,
				ArtifactRef:      ref,
				Offset:           offset,
				Limit:            limit,
			}, &remote); err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			res = &remote
		} else {
			localRes, err := rt.ReadSessionArtifact(r.Context(), sid, ref, offset, limit)
			if err != nil {
				http.Error(w, err.Error(), http.StatusNotFound)
				return
			}
			res = localRes
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, res)
	})
}

func bindingsToRefs(rows []*ent.AISessionBinding) []airuntime.SessionBindingRef {
	refs := make([]airuntime.SessionBindingRef, 0, len(rows))
	for _, row := range rows {
		refs = append(refs, airuntime.SessionBindingRef{
			Stage:            row.Stage,
			StageLabel:       airuntime.StageLabelFor(row.Stage),
			SolarisSessionID: row.SolarisSessionID,
			NodeID:           row.NodeID,
			Model:            row.Model,
			Status:           string(row.Status),
			EvidenceKey:      row.EvidenceKey,
			CreatedAt:        row.CreatedAt,
			UpdatedAt:        row.UpdatedAt,
		})
	}
	return refs
}
