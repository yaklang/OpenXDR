//go:build integration

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	entcommand "openxdr/server/ent/command"
	"openxdr/server/internal/assetretire"
	"openxdr/server/internal/intel"
	"openxdr/server/internal/response"
	"openxdr/server/internal/suppress"
	"openxdr/server/internal/testdb"
	"openxdr/server/pb"
)

// 卸载 agent：组 admin、必须写原因；还有生效中的处置就拒绝；通用指令接口不接；
// 回执成功才下线主机（记在下发人名下），失败的不动
func TestUninstallAgent(t *testing.T) {
	ctx, client := testdb.New(t)
	group := client.Group.Create().SetName("prod").SaveX(ctx)
	webAgent, dbAgent := uuid.New(), uuid.New()
	web := client.Asset.Create().SetHostname("web").SetGroupID(group.ID).SetAgentID(webAgent).SaveX(ctx)
	dbHost := client.Asset.Create().SetHostname("db").SetGroupID(group.ID).SetAgentID(dbAgent).SaveX(ctx)
	bob := client.User.Create().SetUsername("bob").SetPasswordHash("x").SetRole("viewer").SaveX(ctx)
	client.GroupMember.Create().SetGroupID(group.ID).SetUserID(bob.ID).SetRole("admin").SaveX(ctx)
	ana := client.User.Create().SetUsername("ana").SetPasswordHash("x").SetRole("viewer").SaveX(ctx)
	client.GroupMember.Create().SetGroupID(group.ID).SetUserID(ana.ID).SetRole("analyst").SaveX(ctx)
	block := client.Containment.Create().SetAssetID(web.ID).SetGroupID(group.ID).SetKind("block_network").SetTarget("192.0.2.7").
		SetKey("k").SetSignal("s").SetAlertID(uuid.New()).SetRole("victim").SetState("active").SetReason("封锁").SaveX(ctx)

	hub := response.NewHub(client, true)
	hub.Uninstalled = func(ctx context.Context, cmd *ent.Command) { assetretire.Uninstalled(ctx, client, cmd, time.Now()) }
	webInbox, dbInbox := hub.Attach(webAgent), hub.Attach(dbAgent)
	h := Handler(client, nil, loadRules(t), hub, suppress.New(client, time.Hour), intel.New(client, time.Hour), nil)
	groupAdmin := httptest.NewServer(as(bob, h))
	t.Cleanup(groupAdmin.Close)
	analyst := httptest.NewServer(as(ana, h))
	t.Cleanup(analyst.Close)
	post := func(srv *httptest.Server, path, body string) int {
		t.Helper()
		resp, err := http.Post(srv.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	uninstall := func(srv *httptest.Server, a *ent.Asset, body string) int {
		return post(srv, "/api/assets/"+a.ID.String()+"/uninstall", body)
	}

	if code := uninstall(analyst, web, `{"reason":"迁移"}`); code != http.StatusForbidden {
		t.Fatalf("analyst 不能卸载，得到 %d", code)
	}
	if code := uninstall(groupAdmin, web, `{"reason":"  "}`); code != http.StatusBadRequest {
		t.Fatalf("没写原因应 400，得到 %d", code)
	}
	if code := uninstall(groupAdmin, web, `{"reason":"迁移"}`); code != http.StatusConflict {
		t.Fatalf("还在封锁应拒绝，得到 %d", code)
	}
	if code := post(groupAdmin, "/api/commands", `{"assetId":"`+web.ID.String()+`","kind":"uninstall_agent"}`); code != http.StatusBadRequest {
		t.Fatalf("通用指令接口不接卸载，得到 %d", code)
	}
	if n := client.Command.Query().CountX(ctx); n != 0 {
		t.Fatalf("被拒绝的请求不应建指令：%d", n)
	}

	client.Containment.UpdateOne(block).SetState("lifted").ExecX(ctx)
	if code := uninstall(groupAdmin, web, `{"reason":"主机迁移到新平台"}`); code != http.StatusAccepted {
		t.Fatalf("应下发卸载，得到 %d", code)
	}
	sent := <-webInbox
	if sent.Kind != pb.CommandKind_UNINSTALL_AGENT {
		t.Fatalf("下发的应是卸载指令：%v", sent.Kind)
	}
	if client.Asset.GetX(ctx, web.ID).RetiredAt != nil {
		t.Fatal("没收到回执不能先下线")
	}
	if err := hub.Complete(ctx, webAgent, &pb.CommandResult{CommandId: sent.Id, Status: pb.CommandResult_SUCCEEDED, Detail: "已安排卸载"}); err != nil {
		t.Fatal(err)
	}
	got := client.Asset.GetX(ctx, web.ID)
	if got.RetiredAt == nil || got.AgentID != nil || got.RetiredBy == nil || *got.RetiredBy != "bob" || !strings.Contains(*got.RetiredReason, sent.Id) {
		t.Fatalf("卸载成功应下线并记下发人：%+v", got)
	}
	if code := uninstall(groupAdmin, web, `{"reason":"再来一次"}`); code != http.StatusConflict {
		t.Fatalf("已下线的主机应 409，得到 %d", code)
	}

	// agent 发现本机还有处置、拒绝卸载：主机保持在线
	if code := uninstall(groupAdmin, dbHost, `{"reason":"迁移"}`); code != http.StatusAccepted {
		t.Fatalf("应下发卸载，得到 %d", code)
	}
	sent = <-dbInbox
	if err := hub.Complete(ctx, dbAgent, &pb.CommandResult{CommandId: sent.Id, Status: pb.CommandResult_FAILED, Detail: "本机还有生效中的处置：隔离文件"}); err != nil {
		t.Fatal(err)
	}
	if got := client.Asset.GetX(ctx, dbHost.ID); got.RetiredAt != nil || got.AgentID == nil {
		t.Fatalf("卸载失败不能下线：%+v", got)
	}
	if n := client.Command.Query().Where(entcommand.KindEQ("uninstall_agent")).CountX(ctx); n != 2 {
		t.Fatalf("应有两条卸载指令：%d", n)
	}
}
