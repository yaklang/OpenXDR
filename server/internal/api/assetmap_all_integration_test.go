//go:build integration

package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"openxdr/server/ent"
	"openxdr/server/internal/testdb"
)

// 全部组视图会露出别组主机名，只给全局 admin；组管理员拿 403
func TestAssetMapAllGroupsAdminOnly(t *testing.T) {
	ctx, client := testdb.New(t)
	g := client.Group.Create().SetName("ops").SaveX(ctx)
	client.Asset.Create().SetHostname("h1").SetGroupID(g.ID).SetLastSeen(time.Now()).SaveX(ctx)
	lead := client.User.Create().SetUsername("lead").SetPasswordHash("x").SetRole("analyst").SaveX(ctx)
	client.GroupMember.Create().SetGroupID(g.ID).SetUserID(lead.ID).SetRole("admin").SaveX(ctx)
	h := AssetMap(client, func() bool { return false }, func() bool { return false })

	asLead := httptest.NewServer(as(lead, h))
	t.Cleanup(asLead.Close)
	resp, err := http.Get(asLead.URL + "/api/asset-map?groupId=all")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("组管理员请求全部组视图应 403，实际 %d", resp.StatusCode)
	}

	admin := httptest.NewServer(as(&ent.User{Username: "admin", Role: "admin"}, h))
	t.Cleanup(admin.Close)
	resp, err = http.Get(admin.URL + "/api/asset-map?groupId=all")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var graph struct {
		Nodes []struct{ Label string } `json:"nodes"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&graph); err != nil || resp.StatusCode != http.StatusOK || len(graph.Nodes) != 1 || graph.Nodes[0].Label != "h1" {
		t.Fatalf("全局 admin 应看到全部资产: %d %+v %v", resp.StatusCode, graph, err)
	}
}

// 未纳管地址是别组的虚拟机时，组成员默认只看到厂商；全局管理员、或打开跨组显示后才看到名称
func TestDeviceNamesAcrossGroups(t *testing.T) {
	ctx, client := testdb.New(t)
	now := time.Now()
	biz := client.Group.Create().SetName("biz").SaveX(ctx)
	virt := client.Group.Create().SetName("virt").SaveX(ctx)
	web := client.Asset.Create().SetHostname("web").SetGroupID(biz.ID).SetIPAddrs([]string{"10.66.1.10"}).SetLastSeen(now).SaveX(ctx)
	client.Asset.Create().SetHostname("pve1").SetGroupID(virt.ID).SetIPAddrs([]string{"10.66.1.5"}).SetLastSeen(now).
		SetNetwork(json.RawMessage(`{"interfaces":[],"guests":[{"runtime":"qemu","uid":"177","name":"secret-vm","macs":["bc:24:11:00:00:77"]}]}`)).SaveX(ctx)
	client.Neighbor.Create().SetAssetID(web.ID).SetIP("10.66.1.42").SetMAC("bc:24:11:00:00:77").SetFirstSeen(now).SetLastSeen(now).SaveX(ctx)
	client.AssetLink.Create().SetSrcIP("10.66.1.10").SetSrcAssetID(web.ID).SetDstIP("10.66.1.42").SetDstPort(443).SetProto("tcp").SetCount(1).SetFirstSeen(now).SetLastSeen(now).SaveX(ctx)
	member := client.User.Create().SetUsername("member").SetPasswordHash("x").SetRole("viewer").SaveX(ctx)
	client.GroupMember.Create().SetGroupID(biz.ID).SetUserID(member.ID).SetRole("viewer").SaveX(ctx)
	for _, c := range []struct {
		user   *ent.User
		shared bool
		want   bool
	}{{member, false, false}, {member, true, true}, {&ent.User{Username: "admin", Role: "admin"}, false, true}} {
		srv := httptest.NewServer(as(c.user, AssetMap(client, func() bool { return false }, func() bool { return c.shared })))
		for _, path := range []string{"/api/asset-map", "/api/attack-surface"} {
			resp, err := http.Get(srv.URL + path + "?groupId=" + biz.ID.String())
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "secret-vm") != c.want || strings.Contains(string(body), "pve1") != c.want || !strings.Contains(string(body), "Proxmox") {
				t.Errorf("%s 看 %s（跨组显示 %v）：名称可见应为 %v：%d %s", c.user.Username, path, c.shared, c.want, resp.StatusCode, body)
			}
		}
		srv.Close()
	}
}
