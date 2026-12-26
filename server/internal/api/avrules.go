package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/avrule"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/auth"
)

const (
	maxAVRuleContent = 256 << 10
	maxAVRuleBody    = 512 << 10
)

var avRuleName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

type avRuleRow struct {
	ID        uuid.UUID `json:"id"`
	Engine    string    `json:"engine"`
	Name      string    `json:"name"`
	Version   int       `json:"version"`
	SHA256    string    `json:"sha256"`
	Content   string    `json:"content"`
	Enabled   bool      `json:"enabled"`
	UpdatedBy string    `json:"updatedBy"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

func toAVRuleRow(r *ent.AVRule) avRuleRow {
	return avRuleRow{
		ID: r.ID, Engine: string(r.Engine), Name: r.Name, Version: r.Version,
		SHA256: r.Sha256, Content: r.Content, Enabled: r.Enabled,
		UpdatedBy: r.UpdatedBy, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
	}
}

func avContentHash(content string) string {
	h := sha256.Sum256([]byte(content))
	return hex.EncodeToString(h[:])
}

// AVRules 平台下发给扫描节点的 AV 规则管理：读开放给已登录用户，写删仅全局 admin。
func AVRules(db *ent.Client) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/av/rules", func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.AVRule.Query().Order(avrule.ByEngine(), avrule.ByName()).All(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		out := make([]avRuleRow, len(rows))
		for i, row := range rows {
			out[i] = toAVRuleRow(row)
		}
		writeJSON(w, out)
	})
	mux.HandleFunc("POST /api/av/rules", func(w http.ResponseWriter, r *http.Request) {
		u := auth.From(r.Context())
		if u == nil || !auth.Allowed(u.Role, "admin") {
			http.Error(w, "仅全局管理员可管理 AV 规则", http.StatusForbidden)
			return
		}
		var body struct {
			Engine  string `json:"engine"`
			Name    string `json:"name"`
			Content string `json:"content"`
		}
		if !decodeAVRuleBody(w, r, &body) {
			return
		}
		if body.Engine != "clamav" && body.Engine != "yara" {
			http.Error(w, "engine 只能是 clamav 或 yara", http.StatusBadRequest)
			return
		}
		if !avRuleName.MatchString(body.Name) {
			http.Error(w, "name 只能包含字母、数字与 . _ -，最长 64 个字符", http.StatusBadRequest)
			return
		}
		if err := validateAVContent(body.Content); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		row, err := db.AVRule.Create().
			SetEngine(avrule.Engine(body.Engine)).
			SetName(body.Name).
			SetVersion(1).
			SetContent(body.Content).
			SetSha256(avContentHash(body.Content)).
			SetEnabled(true).
			SetUpdatedBy(audit.Actor(r.Context())).
			Save(r.Context())
		if ent.IsConstraintError(err) {
			http.Error(w, "同引擎下已有同名规则", http.StatusConflict)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		audit.Log(r.Context(), db, r, "av_rule_created", row.ID.String(), string(row.Engine)+":"+row.Name+" v"+itoa(row.Version))
		w.WriteHeader(http.StatusCreated)
		writeJSON(w, toAVRuleRow(row))
	})
	mux.HandleFunc("PUT /api/av/rules/{id}", func(w http.ResponseWriter, r *http.Request) {
		u := auth.From(r.Context())
		if u == nil || !auth.Allowed(u.Role, "admin") {
			http.Error(w, "仅全局管理员可管理 AV 规则", http.StatusForbidden)
			return
		}
		id, err := uuid.Parse(r.PathValue("id"))
		if err != nil {
			http.Error(w, "无效的 id", http.StatusBadRequest)
			return
		}
		var body struct {
			Content *string `json:"content"`
			Enabled *bool   `json:"enabled"`
		}
		if !decodeAVRuleBody(w, r, &body) {
			return
		}
		if body.Content == nil && body.Enabled == nil {
			http.Error(w, "至少提供 content 或 enabled", http.StatusBadRequest)
			return
		}
		if body.Content != nil {
			if err := validateAVContent(*body.Content); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
		row, err := db.AVRule.Get(r.Context(), id)
		if ent.IsNotFound(err) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// 两个人同时改时后提交的按版本冲突拒绝：版本号是扫描节点判断规则变没变的依据，不能两份内容同一个版本
		upd := db.AVRule.UpdateOneID(id).Where(avrule.VersionEQ(row.Version))
		changed := false
		if body.Content != nil && *body.Content != row.Content {
			upd.SetContent(*body.Content).
				SetSha256(avContentHash(*body.Content)).
				SetVersion(row.Version + 1).
				SetUpdatedBy(audit.Actor(r.Context()))
			changed = true
		}
		if body.Enabled != nil && *body.Enabled != row.Enabled {
			upd.SetEnabled(*body.Enabled)
			changed = true
		}
		if changed {
			err := upd.Exec(r.Context())
			if ent.IsNotFound(err) {
				http.Error(w, "规则刚被其他人修改或删除，请刷新后重试", http.StatusConflict)
				return
			}
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			row, err = db.AVRule.Get(r.Context(), id)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			audit.Log(r.Context(), db, r, "av_rule_updated", row.ID.String(),
				string(row.Engine)+":"+row.Name+" v"+itoa(row.Version)+" enabled="+boolText(row.Enabled))
		}
		writeJSON(w, toAVRuleRow(row))
	})
	mux.HandleFunc("DELETE /api/av/rules/{id}", func(w http.ResponseWriter, r *http.Request) {
		u := auth.From(r.Context())
		if u == nil || !auth.Allowed(u.Role, "admin") {
			http.Error(w, "仅全局管理员可管理 AV 规则", http.StatusForbidden)
			return
		}
		id, err := uuid.Parse(r.PathValue("id"))
		if err != nil {
			http.Error(w, "无效的 id", http.StatusBadRequest)
			return
		}
		row, err := db.AVRule.Get(r.Context(), id)
		if ent.IsNotFound(err) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := db.AVRule.DeleteOneID(id).Exec(r.Context()); err != nil && !ent.IsNotFound(err) {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		audit.Log(r.Context(), db, r, "av_rule_deleted", id.String(), string(row.Engine)+":"+row.Name)
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

func decodeAVRuleBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAVRuleBody))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "请求体超过 512 KiB", http.StatusRequestEntityTooLarge)
			return false
		}
		http.Error(w, "请求体读取失败", http.StatusBadRequest)
		return false
	}
	if json.Unmarshal(raw, dst) != nil {
		http.Error(w, "请求体不是合法 JSON", http.StatusBadRequest)
		return false
	}
	return true
}

func validateAVContent(content string) error {
	if strings.TrimSpace(content) == "" {
		return errors.New("content 不能为空")
	}
	if len(content) > maxAVRuleContent {
		return errors.New("content 不能超过 256 KiB")
	}
	if !utf8.ValidString(content) {
		return errors.New("content 必须是合法 UTF-8 文本")
	}
	return nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

func boolText(v bool) string {
	if v {
		return "true"
	}
	return "false"
}
