//go:build integration

package api

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"entgo.io/ent"
	"github.com/google/uuid"

	"openxdr/server/internal/testdb"
)

func TestContactUpdateValidation(t *testing.T) {
	ctx, db := testdb.New(t)
	group := db.Group.Create().SetName("ops").SaveX(ctx)
	row := db.Contact.Create().SetGroupID(group.ID).SetName("值班人").SetPhone("123").SaveX(ctx)
	h := Contacts(db)
	path := "/api/contacts/" + row.ID.String()
	for _, tc := range []struct {
		name, method, path, body string
		status                   int
	}{
		{"更新内容不完整", "PUT", path, "{", 400},
		{"姓名全空白", "PUT", path, `{"name":" "}`, 400},
		{"姓名超长", "PUT", path, `{"name":"` + strings.Repeat("名", 65) + `"}`, 400},
		{"邮箱超长", "PUT", path, `{"name":"修改","email":"` + strings.Repeat("邮", 129) + `"}`, 400},
		{"电话超长", "PUT", path, `{"name":"修改","phone":"` + strings.Repeat("1", 33) + `"}`, 400},
		{"组织超长", "PUT", path, `{"name":"修改","org":"` + strings.Repeat("组", 129) + `"}`, 400},
		{"备注超长", "PUT", path, `{"name":"修改","note":"` + strings.Repeat("注", 501) + `"}`, 400},
		{"创建缺少组", "POST", "/api/contacts", `{"name":"联系人"}`, 400},
		{"创建指定未知组", "POST", "/api/contacts", `{"groupId":"` + uuid.NewString() + `","name":"联系人"}`, 404},
		{"更新未知联系人", "PUT", "/api/contacts/" + uuid.NewString(), `{"name":"修改"}`, 404},
		{"删除未知联系人", "DELETE", "/api/contacts/" + uuid.NewString(), "", 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			adminRequest(t, h, tc.method, tc.path, tc.body, tc.status)
			saved := db.Contact.Query().OnlyX(ctx)
			if saved.ID != row.ID || saved.Name != row.Name || saved.Phone == nil || *saved.Phone != "123" || db.AuditLog.Query().CountX(ctx) != 0 {
				t.Fatal("拒绝请求后联系人或审计被修改")
			}
		})
	}
}

func TestContactReplaceAndAssetCount(t *testing.T) {
	ctx, db := testdb.New(t)
	group := db.Group.Create().SetName("east").SaveX(ctx)
	other := db.Group.Create().SetName("west").SaveX(ctx)
	row := db.Contact.Create().SetGroupID(group.ID).SetName("旧名").SaveX(ctx)
	db.Asset.Create().SetHostname("online").SetGroupID(group.ID).SetOwnerContactID(row.ID).ExecX(ctx)
	db.Asset.Create().SetHostname("retired").SetGroupID(group.ID).SetOwnerContactID(row.ID).SetRetiredAt(time.Now()).ExecX(ctx)
	h := Contacts(db)
	path := "/api/contacts/" + row.ID.String()
	name := "平台值班人"
	raw := adminRequest(t, h, "PUT", path, `{"groupId":"`+other.ID.String()+`","name":" `+name+` ","email":" ops@example.test ","phone":" 123 ","org":" 平台 ","note":" 值班 "}`, 200)
	var view contactView
	if err := json.Unmarshal(raw, &view); err != nil {
		t.Fatal(err)
	}
	if view.AssetCount != 1 || view.GroupID != group.ID || view.Name != name {
		t.Fatalf("关联资产数或联系人组异常：%s", raw)
	}
	saved := db.Contact.GetX(ctx, row.ID)
	if saved.GroupID != group.ID || saved.Email == nil || *saved.Email != "ops@example.test" || saved.Phone == nil || *saved.Phone != "123" || saved.Org == nil || *saved.Org != "平台" || saved.Note == nil || *saved.Note != "值班" {
		t.Fatalf("清理空白后的联系人错误：%+v", saved)
	}
	adminRequest(t, h, "PUT", path, `{"name":"独立值班","email":" ","note":""}`, 200)
	saved = db.Contact.GetX(ctx, row.ID)
	if saved.Email != nil || saved.Phone != nil || saved.Org != nil || saved.Note != nil || saved.Name != "独立值班" {
		t.Fatal("完整更新遗留了上一任联系人的字段")
	}
}

func TestAssetMetadataPartialUpdate(t *testing.T) {
	ctx, db := testdb.New(t)
	group := db.Group.Create().SetName("ops").SaveX(ctx)
	owner := db.Contact.Create().SetGroupID(group.ID).SetName("维护").SaveX(ctx)
	a := db.Asset.Create().SetHostname("node").SetGroupID(group.ID).SetOwnerContactID(owner.ID).SetLocation("原机房").SetNotes("原备注").SaveX(ctx)
	h := Contacts(db)
	path := "/api/assets/" + a.ID.String() + "/metadata"
	for _, tc := range []struct {
		name, body string
		status     int
	}{
		{"损坏的JSON", "{", 400},
		{"空更新", `{}`, 204},
		{"负责人ID无效", `{"ownerContactId":"bad"}`, 400},
		{"负责人不存在", `{"ownerContactId":"` + uuid.NewString() + `"}`, 400},
		{"清空负责人后位置超长", `{"ownerContactId":"","location":"` + strings.Repeat("位", 129) + `"}`, 400},
		{"更新位置后备注超长", `{"location":"新机房","notes":"` + strings.Repeat("x", 2001) + `"}`, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			adminRequest(t, h, "PUT", path, tc.body, tc.status)
			fresh := db.Asset.GetX(ctx, a.ID)
			if fresh.OwnerContactID == nil || *fresh.OwnerContactID != owner.ID || fresh.Location == nil || *fresh.Location != "原机房" || fresh.Notes == nil || *fresh.Notes != "原备注" || db.AuditLog.Query().CountX(ctx) != 0 {
				t.Fatal("无效或空的更新更改了资产或审计")
			}
		})
	}
	t.Run("清空与省略字段", func(t *testing.T) {
		adminRequest(t, h, "PUT", path, `{"ownerContactId":" ","location":"","notes":" 修订 "}`, 204)
		fresh := db.Asset.GetX(ctx, a.ID)
		if fresh.OwnerContactID != nil || fresh.Location != nil || fresh.Notes == nil || *fresh.Notes != "修订" {
			t.Fatal("清空负责人和机房后资产状态错误")
		}
		adminRequest(t, h, "PUT", path, `{"location":"新机房"}`, 204)
		fresh = db.Asset.GetX(ctx, a.ID)
		if fresh.Notes == nil || *fresh.Notes != "修订" {
			t.Fatal("省略的备注被覆盖")
		}
		adminRequest(t, h, "PUT", path, `{"notes":""}`, 204)
		fresh = db.Asset.GetX(ctx, a.ID)
		if fresh.Notes != nil || fresh.Location == nil || *fresh.Location != "新机房" {
			t.Fatal("清除备注影响了机房")
		}
	})
}

func TestAssetMetadataGroupChangeDuringAssignment(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("旧组").SaveX(ctx)
	newGroup := db.Group.Create().SetName("新组").SaveX(ctx)
	owner := db.Contact.Create().SetGroupID(g.ID).SetName("旧组负责人").SaveX(ctx)
	a := db.Asset.Create().SetHostname("node").SetGroupID(g.ID).SaveX(ctx)
	// 在处理器完成归属检查后、真正写入前迁组，固定两次写入的先后关系。
	db.Asset.Use(func(next ent.Mutator) ent.Mutator {
		return ent.MutateFunc(func(ctx context.Context, m ent.Mutation) (ent.Value, error) {
			if m.Op() == ent.OpUpdate {
				if err := db.Asset.UpdateOneID(a.ID).SetGroupID(newGroup.ID).Exec(ctx); err != nil {
					return nil, err
				}
			}
			return next.Mutate(ctx, m)
		})
	})
	adminRequest(t, Contacts(db), "PUT", "/api/assets/"+a.ID.String()+"/metadata", `{"ownerContactId":"`+owner.ID.String()+`","notes":"旧组资料"}`, 409)
	fresh := db.Asset.GetX(ctx, a.ID)
	if fresh.GroupID == nil || *fresh.GroupID != newGroup.ID || fresh.OwnerContactID != nil || fresh.Notes != nil || db.AuditLog.Query().CountX(ctx) != 0 {
		t.Fatal("迁组后写入了旧组资料或记录了成功操作")
	}
}
