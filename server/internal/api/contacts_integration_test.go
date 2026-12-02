//go:build integration

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"openxdr/server/internal/testdb"
)

func TestContactsAndAssetMetadata(t *testing.T) {
	ctx, client := testdb.New(t)
	gA := client.Group.Create().SetName("team-a").SaveX(ctx)
	gB := client.Group.Create().SetName("team-b").SaveX(ctx)
	host := client.Asset.Create().SetHostname("web-01").SetGroupID(gA.ID).SaveX(ctx)

	viewer := client.User.Create().SetUsername("v1").SetPasswordHash("x").SetRole("viewer").SaveX(ctx)
	analyst := client.User.Create().SetUsername("a1").SetPasswordHash("x").SetRole("viewer").SaveX(ctx)
	gAdmin := client.User.Create().SetUsername("ga1").SetPasswordHash("x").SetRole("viewer").SaveX(ctx)
	client.GroupMember.Create().SetGroupID(gA.ID).SetUserID(viewer.ID).SetRole("viewer").SaveX(ctx)
	client.GroupMember.Create().SetGroupID(gA.ID).SetUserID(analyst.ID).SetRole("analyst").SaveX(ctx)
	client.GroupMember.Create().SetGroupID(gA.ID).SetUserID(gAdmin.ID).SetRole("admin").SaveX(ctx)

	mux := http.NewServeMux()
	for _, p := range ContactPaths {
		mux.Handle(p, Contacts(client))
	}
	h := Handler(client, nil, nil, nil, nil, nil, nil)
	mux.Handle("/api/assets", h)
	mux.Handle("/api/groups/", h)

	srvAdmin := httptest.NewServer(asAdmin(mux))
	srvGAdmin := httptest.NewServer(as(gAdmin, mux))
	srvAnalyst := httptest.NewServer(as(analyst, mux))
	srvViewer := httptest.NewServer(as(viewer, mux))
	t.Cleanup(func() { srvAdmin.Close(); srvGAdmin.Close(); srvAnalyst.Close(); srvViewer.Close() })

	// 1. 仅组 admin 可新建联系人
	body := `{"groupId":"` + gA.ID.String() + `","name":"张三","email":"zhang@example.com","phone":"13800001111","org":"SRE"}`
	if code := send(t, srvAnalyst, "POST", "/api/contacts", body); code != http.StatusForbidden {
		t.Fatalf("analyst 不应能建联系人: %d", code)
	}
	if code := send(t, srvGAdmin, "POST", "/api/contacts", body); code != http.StatusCreated {
		t.Fatalf("组 admin 建联系人失败: %d", code)
	}
	cA := client.Contact.Query().OnlyX(ctx)
	cB := client.Contact.Create().SetGroupID(gB.ID).SetName("李四").SaveX(ctx)

	// 2. viewer 看联系人列表不含邮箱和手机，analyst 看得到
	_, viewerRaw := get(t, srvViewer, "/api/contacts?groupId="+gA.ID.String())
	if strings.Contains(string(viewerRaw), "zhang@example.com") || strings.Contains(string(viewerRaw), "13800001111") {
		t.Fatalf("viewer 列表泄露了邮箱或手机: %s", viewerRaw)
	}
	_, analystRaw := get(t, srvAnalyst, "/api/contacts?groupId="+gA.ID.String())
	if !strings.Contains(string(analystRaw), "zhang@example.com") || !strings.Contains(string(analystRaw), "13800001111") {
		t.Fatalf("analyst 应可见联系方式: %s", analystRaw)
	}

	// 3. 资产元数据：禁止跨组指派联系人；同组 analyst 可设负责人/位置/备注
	if code := send(t, srvAnalyst, "PUT", "/api/assets/"+host.ID.String()+"/metadata", `{"ownerContactId":"`+cB.ID.String()+`"}`); code != http.StatusBadRequest {
		t.Fatalf("跨组联系人应返回 400: %d", code)
	}
	if code := send(t, srvViewer, "PUT", "/api/assets/"+host.ID.String()+"/metadata", `{"location":"北京机房"}`); code != http.StatusForbidden {
		t.Fatalf("viewer 不应能改资产元数据: %d", code)
	}
	if code := send(t, srvAnalyst, "PUT", "/api/assets/"+host.ID.String()+"/metadata",
		`{"ownerContactId":"`+cA.ID.String()+`","location":"北京机房","notes":"核心入口"}`); code != http.StatusNoContent {
		t.Fatalf("analyst 更新资产元数据失败: %d", code)
	}

	// 4. GET /api/assets 返回负责人姓名/组织与位置/备注，但不含邮箱/手机
	_, assetsRaw := get(t, srvAnalyst, "/api/assets")
	if strings.Contains(string(assetsRaw), "zhang@example.com") || strings.Contains(string(assetsRaw), "13800001111") {
		t.Fatalf("资产列表不应包含负责人邮箱或手机: %s", assetsRaw)
	}
	var rows []map[string]any
	if err := json.Unmarshal(assetsRaw, &rows); err != nil || len(rows) != 1 {
		t.Fatalf("解析资产列表失败: err=%v body=%s", err, assetsRaw)
	}
	if rows[0]["ownerContactName"] != "张三" || rows[0]["location"] != "北京机房" || rows[0]["notes"] != "核心入口" {
		t.Fatalf("资产列表字段不符: %+v", rows[0])
	}

	// 5. 资产迁组必须清空 owner_contact_id
	if code := send(t, srvAdmin, "PUT", "/api/groups/"+gB.ID.String()+"/assets/"+host.ID.String(), ``); code != http.StatusNoContent {
		t.Fatalf("迁组失败: %d", code)
	}
	got := client.Asset.GetX(ctx, host.ID)
	if got.OwnerContactID != nil {
		t.Fatalf("迁组后应清空负责人: %v", got.OwnerContactID)
	}

	// 6. 挂回 gB 联系人后退组也应清空，再挂回并删联系人也应清空
	client.Asset.UpdateOneID(host.ID).SetOwnerContactID(cB.ID).ExecX(ctx)
	if code := send(t, srvAdmin, "DELETE", "/api/groups/"+gB.ID.String()+"/assets/"+host.ID.String(), ``); code != http.StatusNoContent {
		t.Fatalf("退组失败: %d", code)
	}
	if client.Asset.GetX(ctx, host.ID).OwnerContactID != nil {
		t.Fatalf("退组后应清空负责人")
	}

	client.Asset.UpdateOneID(host.ID).SetGroupID(gA.ID).SetOwnerContactID(cA.ID).ExecX(ctx)
	if code := send(t, srvGAdmin, "DELETE", "/api/contacts/"+cA.ID.String(), ``); code != http.StatusNoContent {
		t.Fatalf("删联系人失败: %d", code)
	}
	if client.Asset.GetX(ctx, host.ID).OwnerContactID != nil {
		t.Fatalf("删除联系人后资产负责人应置空")
	}

	// 7. 删除资产组必须清空组内资产的负责人并删除该组联系人（不留孤儿 PII）
	client.Asset.UpdateOneID(host.ID).SetGroupID(gB.ID).SetOwnerContactID(cB.ID).ExecX(ctx)
	if code := send(t, srvAdmin, "DELETE", "/api/groups/"+gB.ID.String(), ``); code != http.StatusNoContent {
		t.Fatalf("删组失败: %d", code)
	}
	gotAfterDel := client.Asset.GetX(ctx, host.ID)
	if gotAfterDel.GroupID != nil || gotAfterDel.OwnerContactID != nil {
		t.Fatalf("删组后资产的 groupId 与 ownerContactId 均应清空: group=%v owner=%v", gotAfterDel.GroupID, gotAfterDel.OwnerContactID)
	}
	if exists, err := client.Contact.Query().Exist(ctx); err != nil || exists {
		t.Fatalf("删组后该组联系人不应残留: exists=%v err=%v", exists, err)
	}
}
