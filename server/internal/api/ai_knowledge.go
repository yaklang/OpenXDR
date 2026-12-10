package api

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/aipolicy"
	"openxdr/server/ent/aiskill"
	"openxdr/server/internal/agentchat"
	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/aiskills"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/auth"
)

func skillManagerOf(chat *agentchat.Service) *aiskills.Manager {
	if chat == nil || chat.SkillManager == nil {
		return nil
	}
	m, _ := chat.SkillManager.(*aiskills.Manager)
	return m
}

// mapAIKnowledge 注册 L1' 组织防御策略（defense-scope.md）与 L2/L3 Skill 控制面接口。
// 仅管理员可写（修改自动落审计并触发本节点与 NATS 集群热生效）；L0 底座安全红线不可由此削弱。
func mapAIKnowledge(mux *http.ServeMux, db *ent.Client, chat *agentchat.Service) {
	// 列出组织防御策略（全局 + 所属组覆写）
	mux.HandleFunc("GET /api/ai/policies", func(w http.ResponseWriter, r *http.Request) {
		sc, ok := requireScope(w, r, db, "viewer")
		if !ok {
			return
		}
		q := db.AIPolicy.Query().Order(ent.Asc(aipolicy.FieldScopeKey))
		if !sc.all {
			q = q.Where(aipolicy.Or(aipolicy.ScopeKeyEQ("global"), aipolicy.GroupIDIn(sc.groups...)))
		}
		rows, err := q.All(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if rows == nil {
			rows = []*ent.AIPolicy{}
		}
		writeJSON(w, rows)
	})

	// 更新或新建指定作用域的 L1' 防御策略（global 需平台 admin；group:<uuid> 需该组 admin）
	mux.HandleFunc("PUT /api/ai/policies/{scopeKey}", func(w http.ResponseWriter, r *http.Request) {
		scopeKey := strings.TrimSpace(r.PathValue("scopeKey"))
		if scopeKey == "" || len(scopeKey) > 80 {
			http.Error(w, "无效的 scopeKey", http.StatusBadRequest)
			return
		}
		u := auth.From(r.Context())
		var groupID *uuid.UUID
		if scopeKey == "global" {
			if u.Role != "admin" {
				deny(w, r, "admin")
				return
			}
		} else if rawGID, ok := strings.CutPrefix(scopeKey, "group:"); ok {
			gid, err := uuid.Parse(rawGID)
			if err != nil {
				http.Error(w, "无效的资产组 ID", http.StatusBadRequest)
				return
			}
			if !requireGroup(w, r, db, gid, "admin") {
				return
			}
			scopeKey = "group:" + gid.String()
			groupID = &gid
		} else {
			http.Error(w, "scopeKey 仅支持 global 或 group:<uuid>", http.StatusBadRequest)
			return
		}

		var body struct {
			Title   string `json:"title"`
			Content string `json:"content"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 128*1024)).Decode(&body) != nil {
			http.Error(w, "请求体无效", http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(body.Content) == "" {
			http.Error(w, "策略正文不能为空", http.StatusBadRequest)
			return
		}
		now := time.Now().UTC()

		var saved *ent.AIPolicy
		existing, err := db.AIPolicy.Query().Where(aipolicy.ScopeKeyEQ(scopeKey)).Only(r.Context())
		if ent.IsNotFound(err) {
			create := db.AIPolicy.Create().
				SetScopeKey(scopeKey).
				SetTitle(nonEmpty(body.Title, "组织防御策略")).
				SetContent(body.Content).
				SetVersion(1).
				SetUpdatedBy(u.Username).
				SetUpdatedAt(now)
			if groupID != nil {
				create.SetGroupID(*groupID)
			}
			saved, err = create.Save(r.Context())
		} else if err == nil {
			upd := db.AIPolicy.UpdateOneID(existing.ID).
				SetContent(body.Content).
				AddVersion(1).
				SetUpdatedBy(u.Username).
				SetUpdatedAt(now)
			if strings.TrimSpace(body.Title) != "" {
				upd.SetTitle(strings.TrimSpace(body.Title))
			}
			saved, err = upd.Save(r.Context())
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		audit.Log(r.Context(), db, r, "ai.policy.update", scopeKey, fmt.Sprintf("version=%d", saved.Version))
		if mgr := skillManagerOf(chat); mgr != nil {
			if rErr := mgr.ReloadAndBroadcast(r.Context()); rErr != nil {
				slog.Warn("更新 AI 策略后热重载失败", "scope", scopeKey, "err", rErr)
			}
		}
		writeJSON(w, saved)
	})

	// 列出全部 L2/L3 Skill 及 Solaris SkillLoader 实时加载诊断
	mux.HandleFunc("GET /api/ai/skills", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireScope(w, r, db, "viewer"); !ok {
			return
		}
		rows, err := db.AISkill.Query().Order(ent.Desc(aiskill.FieldBuiltin), ent.Asc(aiskill.FieldSkillID)).All(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if rows == nil {
			rows = []*ent.AISkill{}
		}
		var loadedCount int
		var diags any = []any{}
		if mgr := skillManagerOf(chat); mgr != nil {
			sums, ds := mgr.LoadedStatus()
			loadedCount = len(sums)
			if ds != nil {
				diags = ds
			}
		}
		writeJSON(w, map[string]any{
			"items":       rows,
			"loadedCount": loadedCount,
			"diagnostics": diags,
		})
	})

	// 创建自定义 L3 Skill（仅平台 admin）
	mux.HandleFunc("POST /api/ai/skills", func(w http.ResponseWriter, r *http.Request) {
		u := auth.From(r.Context())
		if u.Role != "admin" {
			deny(w, r, "admin")
			return
		}
		var body struct {
			SkillID     string `json:"skillId"`
			Name        string `json:"name"`
			Description string `json:"description"`
			WhenToUse   string `json:"whenToUse"`
			Markdown    string `json:"markdown"`
			Enabled     *bool  `json:"enabled"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&body) != nil {
			http.Error(w, "请求体无效", http.StatusBadRequest)
			return
		}
		body.SkillID = strings.TrimSpace(body.SkillID)
		if err := aiskills.ValidateSkillMarkdown(body.SkillID, body.Name, body.Description, body.WhenToUse, body.Markdown); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if !airuntime.SkillDiscoverable(body.SkillID) {
			http.Error(w, fmt.Sprintf("Skill ID %q 必须以 domains/ 或 custom/ 开头：模型只能按需发现这两个作用域下的 Skill，其他前缀建了也用不上", body.SkillID), http.StatusBadRequest)
			return
		}
		enabled := true
		if body.Enabled != nil {
			enabled = *body.Enabled
		}
		saved, err := db.AISkill.Create().
			SetSkillID(body.SkillID).
			SetName(nonEmpty(body.Name, body.SkillID)).
			SetDescription(strings.TrimSpace(body.Description)).
			SetWhenToUse(strings.TrimSpace(body.WhenToUse)).
			SetMarkdown(body.Markdown).
			SetBuiltin(false).
			SetEnabled(enabled).
			SetVersion(1).
			SetUpdatedBy(u.Username).
			Save(r.Context())
		if ent.IsConstraintError(err) {
			http.Error(w, "该 Skill ID 已存在", http.StatusConflict)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		audit.Log(r.Context(), db, r, "ai.skill.create", saved.SkillID, saved.Name)
		if mgr := skillManagerOf(chat); mgr != nil {
			if rErr := mgr.ReloadAndBroadcast(r.Context()); rErr != nil {
				slog.Warn("变更 Skill 后热重载失败", "err", rErr)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		writeJSON(w, saved)
	})

	// 更新 Skill 内容或启用开关（热重载生效，仅平台 admin）
	mux.HandleFunc("PUT /api/ai/skills/{id}", func(w http.ResponseWriter, r *http.Request) {
		u := auth.From(r.Context())
		if u.Role != "admin" {
			deny(w, r, "admin")
			return
		}
		id, err := uuid.Parse(r.PathValue("id"))
		if err != nil {
			http.Error(w, "无效的 Skill ID", http.StatusBadRequest)
			return
		}
		existing, err := db.AISkill.Get(r.Context(), id)
		if ent.IsNotFound(err) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		var body struct {
			Name        *string `json:"name"`
			Description *string `json:"description"`
			WhenToUse   *string `json:"whenToUse"`
			Markdown    *string `json:"markdown"`
			Enabled     *bool   `json:"enabled"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&body) != nil {
			http.Error(w, "请求体无效", http.StatusBadRequest)
			return
		}
		nextName := existing.Name
		if body.Name != nil {
			nextName = strings.TrimSpace(*body.Name)
		}
		nextDesc := existing.Description
		if body.Description != nil {
			nextDesc = strings.TrimSpace(*body.Description)
		}
		nextWhen := existing.WhenToUse
		if body.WhenToUse != nil {
			nextWhen = strings.TrimSpace(*body.WhenToUse)
		}
		nextMD := existing.Markdown
		if body.Markdown != nil {
			nextMD = *body.Markdown
		}
		if err := aiskills.ValidateSkillMarkdown(existing.SkillID, nextName, nextDesc, nextWhen, nextMD); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		upd := db.AISkill.UpdateOneID(existing.ID).
			SetName(nonEmpty(nextName, existing.SkillID)).
			SetDescription(nextDesc).
			SetWhenToUse(nextWhen).
			SetMarkdown(nextMD).
			AddVersion(1).
			SetUpdatedBy(u.Username).
			SetUpdatedAt(time.Now().UTC())
		if body.Enabled != nil {
			upd.SetEnabled(*body.Enabled)
		}
		saved, err := upd.Save(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		audit.Log(r.Context(), db, r, "ai.skill.update", saved.SkillID, saved.Name)
		if mgr := skillManagerOf(chat); mgr != nil {
			if rErr := mgr.ReloadAndBroadcast(r.Context()); rErr != nil {
				slog.Warn("变更 Skill 后热重载失败", "err", rErr)
			}
		}
		writeJSON(w, saved)
	})

	// 删除自定义 L3 Skill（内置 L2 Skill 只允许停用或重置，不可删除）
	mux.HandleFunc("DELETE /api/ai/skills/{id}", func(w http.ResponseWriter, r *http.Request) {
		u := auth.From(r.Context())
		if u.Role != "admin" {
			deny(w, r, "admin")
			return
		}
		id, err := uuid.Parse(r.PathValue("id"))
		if err != nil {
			http.Error(w, "无效的 Skill ID", http.StatusBadRequest)
			return
		}
		existing, err := db.AISkill.Get(r.Context(), id)
		if ent.IsNotFound(err) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if existing.Builtin {
			http.Error(w, "内置 L2 Skill 不可删除，可选择停用或重置为默认内容", http.StatusBadRequest)
			return
		}
		if err := db.AISkill.DeleteOneID(id).Exec(r.Context()); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		audit.Log(r.Context(), db, r, "ai.skill.delete", existing.SkillID, existing.Name)
		if mgr := skillManagerOf(chat); mgr != nil {
			if rErr := mgr.ReloadAndBroadcast(r.Context()); rErr != nil {
				slog.Warn("变更 Skill 后热重载失败", "err", rErr)
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})

	// 重置内置 L2 Skill 为默认模板
	mux.HandleFunc("POST /api/ai/skills/{id}/reset", func(w http.ResponseWriter, r *http.Request) {
		u := auth.From(r.Context())
		if u.Role != "admin" {
			deny(w, r, "admin")
			return
		}
		id, err := uuid.Parse(r.PathValue("id"))
		if err != nil {
			http.Error(w, "无效的 Skill ID", http.StatusBadRequest)
			return
		}
		existing, err := db.AISkill.Get(r.Context(), id)
		if ent.IsNotFound(err) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		var seed *aiskills.BuiltinSkillSeed
		for _, s := range aiskills.BuiltinSkills() {
			if s.SkillID == existing.SkillID {
				cp := s
				seed = &cp
				break
			}
		}
		if seed == nil {
			http.Error(w, "仅内置 Skill 支持恢复默认", http.StatusBadRequest)
			return
		}
		saved, err := db.AISkill.UpdateOneID(existing.ID).
			SetName(seed.Name).
			SetDescription(seed.Description).
			SetWhenToUse(seed.WhenToUse).
			SetMarkdown(seed.Markdown).
			SetEnabled(true).
			AddVersion(1).
			SetUpdatedBy(u.Username).
			SetUpdatedAt(time.Now().UTC()).
			Save(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		audit.Log(r.Context(), db, r, "ai.skill.reset", saved.SkillID, saved.Name)
		if mgr := skillManagerOf(chat); mgr != nil {
			if rErr := mgr.ReloadAndBroadcast(r.Context()); rErr != nil {
				slog.Warn("变更 Skill 后热重载失败", "err", rErr)
			}
		}
		writeJSON(w, saved)
	})
}

func nonEmpty(v, fallback string) string {
	if s := strings.TrimSpace(v); s != "" {
		return s
	}
	return fallback
}
