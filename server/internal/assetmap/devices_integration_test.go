//go:build integration

package assetmap

import (
	"database/sql"
	"encoding/json"
	"net/netip"
	"os"
	"testing"
	"time"

	"openxdr/server/ent/neighbor"
	"openxdr/server/internal/devices"
	"openxdr/server/internal/testdb"
)

// 邻居与虚拟机清单从上报落库到图谱、攻击面；另一个组里同一段地址的说法不混进来
func TestNeighborsNameUnmanagedAddresses(t *testing.T) {
	ctx, client := testdb.New(t)
	db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	here := client.Group.Create().SetName("here").SaveX(ctx)
	there := client.Group.Create().SetName("there").SaveX(ctx)
	pve := client.Asset.Create().SetHostname("pve1").SetIPAddrs([]string{"10.66.1.5"}).SetGroupID(here.ID).SaveX(ctx)
	other := client.Asset.Create().SetHostname("elsewhere").SetIPAddrs([]string{"10.66.1.6"}).SetGroupID(there.ID).SaveX(ctx)
	now := time.Now()
	report := func(ts time.Time, a string, body string) {
		c := client.Event.Create().SetTs(ts).SetClassUID(ClassInventory).SetSource("agent").SetRaw(json.RawMessage(body))
		if a == "pve1" {
			c.SetAssetID(pve.ID)
		} else {
			c.SetAssetID(other.ID)
		}
		c.ExecX(ctx)
	}
	report(now.Add(-time.Hour), "pve1", `{"device":{"listening":[],"network":{"interfaces":[{"name":"vmbr0","mac":"6c:b1:58:00:00:01","addrs":["10.66.1.5/24"]}],
		"neighbors":[{"ip":"10.66.1.42","mac":"bc:24:11:00:00:77"}],"guests":[{"runtime":"qemu","uid":"177","name":"probe","macs":["bc:24:11:00:00:77"]}]}}}`)
	report(now.Add(-time.Hour), "elsewhere", `{"device":{"listening":[],"network":{"interfaces":[],"guests":[],"neighbors":[{"ip":"10.66.1.42","mac":"00:d0:b4:00:00:01"}]}}}`)
	client.Event.Create().SetTs(now.Add(-time.Minute)).SetClassUID(classNetwork).SetSource("agent").SetAssetID(pve.ID).
		SetRaw(json.RawMessage(`{"src_endpoint":{"ip":"10.66.1.5","port":40001},"dst_endpoint":{"ip":"10.66.1.42","port":8443}}`)).ExecX(ctx)

	e := &Engine{DB: client, SQL: db, Interval: time.Second}
	e.cursor, e.cursorID = e.loadCursor(ctx)
	if _, err := e.batch(ctx); err != nil {
		t.Fatal(err)
	}
	// 再报一次只刷新时间；降级回旧 agent 不丢已知的虚拟机
	report(now.Add(-30*time.Second), "pve1", `{"device":{"listening":[],"network":{"interfaces":[{"name":"vmbr0","mac":"6c:b1:58:00:00:01","addrs":["10.66.1.5/24"]}],
		"neighbors":[{"ip":"10.66.1.42","mac":"bc:24:11:00:00:77"}],"guests":[{"runtime":"qemu","uid":"177","name":"probe","macs":["bc:24:11:00:00:77"]}]}}}`)
	if _, err := e.batch(ctx); err != nil {
		t.Fatal(err)
	}
	report(now.Add(-10*time.Second), "pve1", `{"device":{"listening":[]}}`)
	if _, err := e.batch(ctx); err != nil {
		t.Fatal(err)
	}
	n := client.Neighbor.Query().Where(neighbor.AssetIDEQ(pve.ID)).OnlyX(ctx)
	if n.LastSeen.Sub(n.FirstSeen) < 50*time.Minute {
		t.Fatalf("首次与最近时间不对：%s %s", n.FirstSeen, n.LastSeen)
	}

	g, err := LoadGroup(ctx, client, here.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	s := g.Surface()
	if len(s.Blind) != 1 || !s.Blind[0].Confirmed || s.Summary.Blind != 1 || s.Blind[0].Device == nil || s.Blind[0].Device.Name != "probe" || s.Blind[0].Device.Host != "pve1" {
		t.Fatalf("只连过一次，但邻居表里有，应算盲区并认出虚拟机：%+v", s.Blind)
	}
	var named bool
	for _, n := range g.Graph(now).Nodes {
		named = named || n.Label == "10.66.1.42" && n.Device != nil && n.Device.UID == "177"
	}
	if !named {
		t.Fatal("图谱节点应带设备")
	}
	// 全部组视图里也只问和它有往来的组；另一个组也连过，就不知道指哪台了
	look := func() Blind {
		all, err := LoadAll(ctx, client)
		if err != nil {
			t.Fatal(err)
		}
		b := all.Surface().Blind
		if len(b) != 1 || !b[0].Confirmed {
			t.Fatalf("应只有一个盲区：%+v", b)
		}
		return b[0]
	}
	if b := look(); b.Device == nil || b.Device.Name != "probe" {
		t.Fatalf("只有 here 连过它，应按 here 的说法：%+v", b)
	}
	client.AssetLink.Create().SetSrcIP("10.66.1.6").SetSrcAssetID(other.ID).SetDstIP("10.66.1.42").SetDstPort(8443).SetProto("tcp").
		SetCount(1).SetFirstSeen(now).SetLastSeen(now).ExecX(ctx)
	if b := look(); b.Device != nil {
		t.Fatalf("两个组说法不同时不给设备：%+v", b)
	}
}

// 同一批里先后两份清单给同一地址报了不同 MAC：两条都要留下，算冲突；主机时钟快了也不记到将来；
// 后一份来自旧 agent 时，前一份的网卡与虚拟机照样落库
func TestNeighborsInOneBatch(t *testing.T) {
	ctx, client := testdb.New(t)
	db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	group := client.Group.Create().SetName("here").SaveX(ctx)
	host := client.Asset.Create().SetHostname("pve1").SetIPAddrs([]string{"10.66.1.5"}).SetGroupID(group.ID).SaveX(ctx)
	now := time.Now()
	for at, body := range map[time.Duration]string{
		-20 * time.Minute: `{"device":{"listening":[],"network":{"interfaces":[],"guests":[{"runtime":"qemu","uid":"177","name":"probe","macs":["bc:24:11:00:00:77"]}],"neighbors":[{"ip":"10.66.1.42","mac":"bc:24:11:00:00:77"}]}}}`,
		-10 * time.Minute: `{"device":{"listening":[],"network":{"interfaces":[],"guests":[{"runtime":"qemu","uid":"178","name":"new","macs":["bc:24:11:00:00:78"]}],"neighbors":[{"ip":"10.66.1.42","mac":"00:d0:b4:00:00:01"}]}}}`,
		12 * time.Hour:    `{"device":{"listening":[],"network":{"interfaces":[],"guests":[{"runtime":"qemu","uid":"178","name":"new","macs":["bc:24:11:00:00:78"]}],"neighbors":[{"ip":"10.66.1.43","mac":"bc:24:11:00:00:78"}]}}}`,
		13 * time.Hour:    `{"device":{"listening":[]}}`,
	} {
		client.Event.Create().SetTs(now.Add(at)).SetClassUID(ClassInventory).SetSource("agent").SetAssetID(host.ID).SetRaw(json.RawMessage(body)).ExecX(ctx)
	}
	e := &Engine{DB: client, SQL: db, Interval: time.Second}
	e.cursor, e.cursorID = e.loadCursor(ctx)
	if _, err := e.batch(ctx); err != nil {
		t.Fatal(err)
	}
	set, err := devices.Load(ctx, client, group.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if d := set.At(netip.MustParseAddr("10.66.1.42")); d == nil || len(d.Conflict) != 2 {
		t.Fatalf("同批的两个 MAC 都要留下：%+v", d)
	}
	if d := set.At(netip.MustParseAddr("10.66.1.43")); d == nil || d.Name != "new" {
		t.Fatalf("虚拟机清单应取最新带这个键的一份：%+v", d)
	}
	if n := client.Neighbor.Query().Where(neighbor.IPEQ("10.66.1.43")).OnlyX(ctx); n.LastSeen.After(time.Now().Add(time.Minute)) {
		t.Fatalf("看到的时间记到了将来：%s", n.LastSeen)
	}
}
