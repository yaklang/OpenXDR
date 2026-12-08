package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/agentsession"
	"openxdr/server/ent/aisessionbinding"
	"openxdr/server/ent/verdictrevision"
	"openxdr/server/internal/agentchat"
	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/auth"
	"openxdr/server/internal/triage"
)

// mapAIRevisions 注册研判版本演进、零拷贝延续分叉与单线程悬浮 Copilot 会话管理接口。
func mapAIRevisions(mux *http.ServeMux, db *ent.Client, chat *agentchat.Service) {
	// 安全事件研判版本演进历史（含 Diff 变更摘要）
	mux.HandleFunc("GET /api/incidents/{id}/revisions", func(w http.ResponseWriter, r *http.Request) {
		id, err := uuid.Parse(r.PathValue("id"))
		if err != nil {
			http.Error(w, "事件 ID 无效", http.StatusBadRequest)
			return
		}
		if !incidentVisible(w, r, db, id, "viewer") {
			return
		}
		rows, err := db.VerdictRevision.Query().
			Where(verdictrevision.IncidentIDEQ(id)).
			Order(ent.Desc(verdictrevision.FieldRevisionNo)).
			Limit(50).
			All(r.Context())
		if err != nil {
			http.Error(w, "查询研判演进记录失败", http.StatusInternalServerError)
			return
		}
		if rows == nil {
			rows = []*ent.VerdictRevision{}
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, rows)
	})

	// 零拷贝分叉原研判会话进入 Copilot 延续排查（彻底消除「交给 AI」空白重查）
	mux.HandleFunc("POST /api/incidents/{id}/fork-copilot", func(w http.ResponseWriter, r *http.Request) {
		if piModel(chat) == "" {
			http.Error(w, "AI 助手未启用", http.StatusServiceUnavailable)
			return
		}
		incID, err := uuid.Parse(r.PathValue("id"))
		if err != nil {
			http.Error(w, "事件 ID 无效", http.StatusBadRequest)
			return
		}
		if !incidentVisible(w, r, db, incID, "analyst") {
			return
		}
		var body struct {
			GroupID uuid.UUID `json:"groupId"`
			Title   string    `json:"title"`
			Task    string    `json:"task"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&body) != nil || body.GroupID == uuid.Nil {
			http.Error(w, "groupId 必填", http.StatusBadRequest)
			return
		}
		if !requireGroup(w, r, db, body.GroupID, "analyst") {
			return
		}
		subject := "incident:" + incID.String()
		if err := checkSubjects(r.Context(), db, body.GroupID, []string{subject}); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		title := strings.TrimSpace(body.Title)
		if len(title) > 200 {
			http.Error(w, "title 长度不得超过 200", http.StatusBadRequest)
			return
		}
		if title == "" {
			title = "延续研判排查"
		}
		session, err := db.AgentSession.Create().
			SetKind("chat").
			SetGroupID(body.GroupID).
			SetInitiator(auth.From(r.Context()).Username).
			SetModel(piModel(chat)).
			SetTitle(title).
			SetStatus("idle").
			SetSubjects([]string{subject}).
			Save(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		// 查找该事件最新已归档的 triage Solaris 会话并尝试提取零拷贝交接摘要
		forked := false
		seedContext := ""
		if binding, bErr := db.AISessionBinding.Query().
			Where(
				aisessionbinding.EntityKindEQ("incident"),
				aisessionbinding.EntityIDEQ(incID),
				aisessionbinding.StageEQ("triage"),
				aisessionbinding.StatusNEQ(aisessionbinding.StatusPruned),
			).
			Order(ent.Desc(aisessionbinding.FieldUpdatedAt)).
			First(r.Context()); bErr == nil && chat != nil {
			tempSID := "fork-copilot-" + session.ID.String()[:12]
			var seed triage.ForkSeedResult
			req := airuntime.NodeSessionRequest{
				Op:               "fork_seed",
				SolarisSessionID: binding.SolarisSessionID,
				ConversationID:   tempSID,
				Prompt:           body.Task,
			}
			var callErr error
			if chat.NodeRouter != nil {
				callErr = chat.NodeRouter.Call(r.Context(), binding.NodeID, req, &seed)
			} else if chat.Triage != nil {
				seed, callErr = chat.Triage.ForkSeedSession(r.Context(), binding.SolarisSessionID, tempSID, body.Task)
			}
			if callErr == nil && seed.Forked {
				forked = true
				seedContext = seed.SeedContext
				if chat.AIRuntime != nil && (binding.NodeID == "" || binding.NodeID == chat.AIRuntime.Accessor().NodeID()) {
					_ = chat.AIRuntime.Accessor().DeleteSession(r.Context(), tempSID)
				}
			}
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		writeJSON(w, map[string]any{
			"session":     session,
			"forked":      forked,
			"seedContext": seedContext,
		})
	})

	// 获取当前用户在指定资产组的活跃单线程 Copilot 会话（无独立对话列表页）
	mux.HandleFunc("GET /api/copilot/active", func(w http.ResponseWriter, r *http.Request) {
		gid, err := uuid.Parse(r.URL.Query().Get("groupId"))
		if err != nil {
			http.Error(w, "groupId 必填", http.StatusBadRequest)
			return
		}
		if !requireGroup(w, r, db, gid, "viewer") {
			return
		}
		u := auth.From(r.Context())
		row, err := db.AgentSession.Query().
			Where(
				agentsession.GroupIDEQ(gid),
				agentsession.KindEQ("chat"),
				agentsession.InitiatorEQ(u.Username),
			).
			Order(ent.Desc(agentsession.FieldCreatedAt)).
			First(r.Context())
		if ent.IsNotFound(err) {
			writeJSON(w, map[string]any{"session": nil})
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"session": row})
	})

	// 重置/新建当前资产组的干净 Copilot 会话线程
	mux.HandleFunc("POST /api/copilot/reset", func(w http.ResponseWriter, r *http.Request) {
		if piModel(chat) == "" {
			http.Error(w, "AI 助手未启用", http.StatusServiceUnavailable)
			return
		}
		var body struct {
			GroupID  uuid.UUID `json:"groupId"`
			Title    string    `json:"title"`
			Subjects []string  `json:"subjects"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body) != nil || body.GroupID == uuid.Nil {
			http.Error(w, "groupId 必填", http.StatusBadRequest)
			return
		}
		if !requireGroup(w, r, db, body.GroupID, "analyst") {
			return
		}
		if err := checkSubjects(r.Context(), db, body.GroupID, body.Subjects); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		title := strings.TrimSpace(body.Title)
		if len(title) > 200 {
			http.Error(w, "title 长度不得超过 200", http.StatusBadRequest)
			return
		}
		if title == "" {
			title = "Copilot"
		}
		create := db.AgentSession.Create().
			SetKind("chat").
			SetGroupID(body.GroupID).
			SetInitiator(auth.From(r.Context()).Username).
			SetModel(piModel(chat)).
			SetTitle(title).
			SetStatus("idle")
		if len(body.Subjects) > 0 {
			create.SetSubjects(body.Subjects)
		}
		session, err := create.Save(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		writeJSON(w, session)
	})
}
