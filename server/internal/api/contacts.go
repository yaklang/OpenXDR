package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	entasset "openxdr/server/ent/asset"
	"openxdr/server/ent/contact"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/auth"
)

// ContactPaths 由 Contacts 处理的路径，main 逐个挂到总路由上。
var ContactPaths = []string{"/api/contacts", "/api/contacts/", "/api/assets/{id}/metadata"}

// Contacts 组内联系人管理与资产元数据（负责人、地理位置、备注）更新。
// 联系人写操作要组 admin；资产元数据更新要组 analyst；
// 邮箱与手机号属个人信息，viewer 读联系人列表与资产详情时不返回。
func Contacts(db *ent.Client) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/contacts", listContacts(db))
	mux.HandleFunc("POST /api/contacts", createContact(db))
	mux.HandleFunc("PUT /api/contacts/{id}", updateContact(db))
	mux.HandleFunc("DELETE /api/contacts/{id}", deleteContact(db))
	mux.HandleFunc("PUT /api/assets/{id}/metadata", updateAssetMetadata(db))
	return mux
}

type contactView struct {
	ID         uuid.UUID `json:"id"`
	GroupID    uuid.UUID `json:"groupId"`
	Name       string    `json:"name"`
	Email      *string   `json:"email,omitempty"`
	Phone      *string   `json:"phone,omitempty"`
	Org        *string   `json:"org,omitempty"`
	Note       *string   `json:"note,omitempty"`
	AssetCount int       `json:"assetCount"`
	CreatedAt  time.Time `json:"createdAt"`
	UpdatedAt  time.Time `json:"updatedAt"`
}

// toContactView 按是否允许查看 PII（邮箱/手机）裁剪联系人字段。
func toContactView(c *ent.Contact, includePII bool, assetCount int) contactView {
	v := contactView{
		ID:         c.ID,
		GroupID:    c.GroupID,
		Name:       c.Name,
		Org:        c.Org,
		Note:       c.Note,
		AssetCount: assetCount,
		CreatedAt:  c.CreatedAt,
		UpdatedAt:  c.UpdatedAt,
	}
	if includePII {
		v.Email = c.Email
		v.Phone = c.Phone
	}
	return v
}

func canViewContactPII(r *http.Request, db *ent.Client, groupID *uuid.UUID) bool {
	u := auth.From(r.Context())
	if u == nil {
		return false
	}
	if u.Role == "admin" {
		return true
	}
	if groupID == nil {
		return false
	}
	return auth.Allowed(auth.GroupRole(r.Context(), db, u, *groupID), "analyst")
}

func listContacts(db *ent.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		gid, ok := assetMapGroup(w, r, db)
		if !ok {
			return
		}
		rows, err := db.Contact.Query().
			Where(contact.GroupIDEQ(gid)).
			Order(ent.Asc(contact.FieldName)).
			All(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// 统计每个联系人当前关联的未下线资产数
		var counts []struct {
			OwnerContactID uuid.UUID `json:"owner_contact_id"`
			Count          int       `json:"count"`
		}
		if err := db.Asset.Query().
			Where(entasset.GroupIDEQ(gid), entasset.OwnerContactIDNotNil(), entasset.RetiredAtIsNil()).
			GroupBy(entasset.FieldOwnerContactID).
			Aggregate(ent.Count()).
			Scan(r.Context(), &counts); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		byID := make(map[uuid.UUID]int, len(counts))
		for _, c := range counts {
			byID[c.OwnerContactID] = c.Count
		}
		includePII := canViewContactPII(r, db, &gid)
		out := make([]contactView, len(rows))
		for i, c := range rows {
			out[i] = toContactView(c, includePII, byID[c.ID])
		}
		writeJSON(w, out)
	}
}

type contactBody struct {
	GroupID uuid.UUID `json:"groupId"`
	Name    string    `json:"name"`
	Email   *string   `json:"email"`
	Phone   *string   `json:"phone"`
	Org     *string   `json:"org"`
	Note    *string   `json:"note"`
}

func (b *contactBody) decode(w http.ResponseWriter, r *http.Request) bool {
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(b) != nil {
		http.Error(w, "请求无效", http.StatusBadRequest)
		return false
	}
	b.Name = strings.TrimSpace(b.Name)
	if b.Name == "" || len([]rune(b.Name)) > 64 {
		http.Error(w, "姓名须为 1-64 字", http.StatusBadRequest)
		return false
	}
	b.Email = trimOptional(b.Email)
	if b.Email != nil && len([]rune(*b.Email)) > 128 {
		http.Error(w, "邮箱不超过 128 字", http.StatusBadRequest)
		return false
	}
	b.Phone = trimOptional(b.Phone)
	if b.Phone != nil && len([]rune(*b.Phone)) > 32 {
		http.Error(w, "电话不超过 32 字", http.StatusBadRequest)
		return false
	}
	b.Org = trimOptional(b.Org)
	if b.Org != nil && len([]rune(*b.Org)) > 128 {
		http.Error(w, "所属组织不超过 128 字", http.StatusBadRequest)
		return false
	}
	b.Note = trimOptional(b.Note)
	if b.Note != nil && len([]rune(*b.Note)) > 500 {
		http.Error(w, "备注不超过 500 字", http.StatusBadRequest)
		return false
	}
	return true
}

func trimOptional(s *string) *string {
	if s == nil {
		return nil
	}
	v := strings.TrimSpace(*s)
	if v == "" {
		return nil
	}
	return &v
}

func createContact(db *ent.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body contactBody
		if !body.decode(w, r) {
			return
		}
		if body.GroupID == uuid.Nil {
			http.Error(w, "缺少 groupId", http.StatusBadRequest)
			return
		}
		if !requireGroup(w, r, db, body.GroupID, "admin") {
			return
		}
		row, err := db.Contact.Create().
			SetGroupID(body.GroupID).
			SetName(body.Name).
			SetNillableEmail(body.Email).
			SetNillablePhone(body.Phone).
			SetNillableOrg(body.Org).
			SetNillableNote(body.Note).
			Save(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		audit.Log(r.Context(), db, r, "contact_created", row.ID.String(), row.Name)
		w.WriteHeader(http.StatusCreated)
		writeJSON(w, toContactView(row, true, 0))
	}
}

func updateContact(db *ent.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		row, ok := getByPath(w, r, "id", "contact", db.Contact.Get)
		if !ok {
			return
		}
		body := contactBody{GroupID: row.GroupID}
		if !body.decode(w, r) || !requireGroup(w, r, db, row.GroupID, "admin") {
			return
		}
		upd := row.Update().SetName(body.Name)
		if body.Email == nil {
			upd.ClearEmail()
		} else {
			upd.SetEmail(*body.Email)
		}
		if body.Phone == nil {
			upd.ClearPhone()
		} else {
			upd.SetPhone(*body.Phone)
		}
		if body.Org == nil {
			upd.ClearOrg()
		} else {
			upd.SetOrg(*body.Org)
		}
		if body.Note == nil {
			upd.ClearNote()
		} else {
			upd.SetNote(*body.Note)
		}
		row, err := upd.Save(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		audit.Log(r.Context(), db, r, "contact_updated", row.ID.String(), row.Name)
		n, err := db.Asset.Query().Where(entasset.OwnerContactIDEQ(row.ID), entasset.RetiredAtIsNil()).Count(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, toContactView(row, true, n))
	}
}

func deleteContact(db *ent.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		row, ok := getByPath(w, r, "id", "contact", db.Contact.Get)
		if !ok || !requireGroup(w, r, db, row.GroupID, "admin") {
			return
		}
		if err := withTx(r, db, func(tx *ent.Tx) error {
			if _, err := tx.Asset.Update().Where(entasset.OwnerContactIDEQ(row.ID)).ClearOwnerContactID().Save(r.Context()); err != nil {
				return err
			}
			return tx.Contact.DeleteOneID(row.ID).Exec(r.Context())
		}); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		audit.Log(r.Context(), db, r, "contact_deleted", row.ID.String(), row.Name)
		w.WriteHeader(http.StatusNoContent)
	}
}

type assetMetadataBody struct {
	OwnerContactID *string `json:"ownerContactId"`
	Location       *string `json:"location"`
	Notes          *string `json:"notes"`
}

// updateAssetMetadata 更新资产负责人、地理位置与备注，要求资产所在组 analyst 及以上权限。
// 未传入的字段保持不变；传入空字符串表示清空。
func updateAssetMetadata(db *ent.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, ok := getByPath(w, r, "id", "asset", db.Asset.Get)
		if !ok || !assetInScope(w, r, db, a.ID, "analyst") {
			return
		}
		var body assetMetadataBody
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&body) != nil {
			http.Error(w, "请求无效", http.StatusBadRequest)
			return
		}
		upd := db.Asset.Update().Where(entasset.IDEQ(a.ID))
		var changed []string
		var checkGroup bool
		if body.OwnerContactID != nil {
			raw := strings.TrimSpace(*body.OwnerContactID)
			if raw == "" {
				upd.ClearOwnerContactID()
				changed = append(changed, "ownerContactId=null")
			} else {
				cid, err := uuid.Parse(raw)
				if err != nil {
					http.Error(w, "无效的联系人 ID", http.StatusBadRequest)
					return
				}
				if a.GroupID == nil {
					http.Error(w, "未分组资产不能指定负责人", http.StatusBadRequest)
					return
				}
				c, err := db.Contact.Get(r.Context(), cid)
				if ent.IsNotFound(err) || (err == nil && c.GroupID != *a.GroupID) {
					http.Error(w, "联系人不存在或不属于当前组", http.StatusBadRequest)
					return
				}
				if err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				// 并发迁组兜底：写入时再限定资产仍在该组，防止把旧组联系人写到迁走后的资产上
				upd.Where(entasset.GroupIDEQ(*a.GroupID)).SetOwnerContactID(c.ID)
				checkGroup = true
				changed = append(changed, "ownerContact="+c.Name)
			}
		}
		if body.Location != nil {
			v := strings.TrimSpace(*body.Location)
			if len([]rune(v)) > 128 {
				http.Error(w, "地理位置不超过 128 字", http.StatusBadRequest)
				return
			}
			if v == "" {
				upd.ClearLocation()
			} else {
				upd.SetLocation(v)
			}
			changed = append(changed, "location")
		}
		if body.Notes != nil {
			v := strings.TrimSpace(*body.Notes)
			if len([]rune(v)) > 2000 {
				http.Error(w, "备注不超过 2000 字", http.StatusBadRequest)
				return
			}
			if v == "" {
				upd.ClearNotes()
			} else {
				upd.SetNotes(v)
			}
			changed = append(changed, "notes")
		}
		if len(changed) > 0 {
			n, err := upd.Save(r.Context())
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if checkGroup && n == 0 {
				http.Error(w, "资产所属组已变更，请重试", http.StatusConflict)
				return
			}
			audit.Log(r.Context(), db, r, "asset_metadata_updated", a.ID.String(), a.Hostname+" "+strings.Join(changed, ","))
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
