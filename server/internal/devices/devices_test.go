package devices

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
)

func TestParse(t *testing.T) {
	raw := json.RawMessage(`{"device":{"network":{
		"interfaces":[{"name":"eth0","mac":"BC:24:11:4A:5B:C0","addrs":["10.66.1.198/24","bad"]},{"name":"docker0","addrs":["172.17.0.1/16"],"container":true}],
		"neighbors":[{"ip":"10.66.1.1","mac":"00:D0:B4:06:50:EE"},{"ip":"x","mac":"00:d0:b4:06:50:ee"},{"ip":"10.66.1.2","mac":"ff:ff:ff:ff:ff:ff"},{"ip":"10.66.1.3","mac":"00:00:00:00:00:00"},{"ip":"127.0.0.1","mac":"00:d0:b4:06:50:ee"}],
		"guests":[{"runtime":"qemu","uid":"148","name":"win\n2025","macs":["BC:24:11:AA:BB:01"]},{"runtime":"docker","uid":"1","macs":["bc:24:11:aa:bb:02"]},{"runtime":"lxc","uid":"2","macs":["nope"]}]}}}`)
	network, neighbors := Parse(raw)
	var n Network
	if err := json.Unmarshal(network, &n); err != nil {
		t.Fatal(err)
	}
	if len(n.Interfaces) != 2 || n.Interfaces[0].MAC != "bc:24:11:4a:5b:c0" || len(n.Interfaces[0].Addrs) != 1 || !n.Interfaces[1].Container {
		t.Fatalf("网卡不对：%+v", n.Interfaces)
	}
	if len(n.Guests) != 1 || n.Guests[0].Name != "win2025" || n.Guests[0].MACs[0] != "bc:24:11:aa:bb:01" {
		t.Fatalf("虚拟机不对：%+v", n.Guests)
	}
	if len(neighbors) != 1 || neighbors[0] != (Neighbor{"10.66.1.1", "00:d0:b4:06:50:ee"}) {
		t.Fatalf("邻居不对：%+v", neighbors)
	}
	if network, neighbors := Parse(json.RawMessage(`{"device":{"listening":[]}}`)); network != nil || neighbors != nil {
		t.Fatal("旧 agent 不报这个键，应保留库里原有的")
	}
}

func TestVendor(t *testing.T) {
	for mac, want := range map[string]string{
		"bc:24:11:00:00:01": "Proxmox Server Solutions GmbH",
		"00:50:56:00:00:01": "VMware, Inc.",
		"52:54:00:00:00:01": "QEMU/KVM",
		"5a:9a:11:00:00:01": "",
		"":                  "",
	} {
		if got := vendorOf(mac); got != want {
			t.Errorf("%s 得到 %q，应为 %q", mac, got, want)
		}
	}
}

func host(name, network string) *ent.Asset {
	return &ent.Asset{ID: uuid.New(), Hostname: name, Network: json.RawMessage(network)}
}

func TestAt(t *testing.T) {
	now := time.Now()
	pve := host("pve1", `{"interfaces":[{"name":"eno1","mac":"6c:b1:58:00:00:01","addrs":[]},{"name":"vmbr0","mac":"6c:b1:58:00:00:01","addrs":["10.66.1.5/24"]}],
		"guests":[{"runtime":"qemu","uid":"177","name":"probe","macs":["bc:24:11:00:00:77"]},
			{"runtime":"qemu","uid":"110","name":"web-vm","macs":["bc:24:11:00:00:10"]},
			{"runtime":"qemu","uid":"201","name":"clone-a","macs":["bc:24:11:00:00:cc"]},{"runtime":"qemu","uid":"202","name":"clone-b","macs":["bc:24:11:00:00:cc"]},
			{"runtime":"qemu","uid":"204","name":"clone-c","macs":["bc:24:11:00:00:dd"]},{"runtime":"qemu","uid":"205","name":"clone-d","macs":["bc:24:11:00:00:dd"]},
			{"runtime":"lxc","uid":"203","name":"router","macs":["bc:24:11:00:00:99"]}]}`)
	web := host("web-01", `{"interfaces":[{"name":"eth0","mac":"bc:24:11:00:00:10","addrs":["10.66.1.10/24"]},{"name":"docker0","addrs":["172.17.0.1/16"],"container":true},{"name":"br-x","addrs":["10.66.1.1/25"],"container":true}]}`)
	web.IPAddrs = []string{"10.66.1.10"}
	// 克隆出来的两台里只有一台装了 agent
	clone := host("clone-c", `{"interfaces":[{"name":"eth0","mac":"bc:24:11:00:00:dd","addrs":["10.66.1.61/24"]}]}`)
	seen := func(ip, mac string, ago time.Duration) *ent.Neighbor {
		return &ent.Neighbor{AssetID: web.ID, IP: ip, MAC: mac, LastSeen: now.Add(-ago)}
	}
	rows := []*ent.Neighbor{
		seen("10.66.1.42", "bc:24:11:00:00:77", 0),
		seen("10.66.1.199", "bc:24:11:00:00:10", 0),
		seen("10.66.1.5", "6c:b1:58:00:00:01", 0),
		seen("10.66.1.60", "bc:24:11:00:00:cc", 0),
		seen("10.66.1.62", "bc:24:11:00:00:dd", 0),
		seen("10.66.1.1", "00:d0:b4:00:00:01", 0),
		seen("10.66.1.254", "00:00:5e:00:01:0a", 0),
		// 换过机器：旧 MAC 早就不在了，按新的算
		seen("10.66.1.70", "bc:24:11:00:00:77", 0), seen("10.66.1.70", "bc:24:11:00:00:10", 48*time.Hour),
		// 同时有两个 MAC 应答
		seen("10.66.1.80", "bc:24:11:00:00:77", 0), seen("10.66.1.80", "00:d0:b4:00:00:01", time.Hour),
	}
	for i := range maxAddrsPerMAC + 1 {
		rows = append(rows, seen(netip.AddrFrom4([4]byte{10, 66, 2, byte(i + 1)}).String(), "bc:24:11:00:00:99", 0))
	}
	d := Build([]*ent.Asset{pve, web, clone}, nil, rows)
	for ip, want := range map[string]Device{
		"10.66.1.42":  {Kind: "guest", Name: "probe", Host: "pve1", Runtime: "qemu", UID: "177"},
		"10.66.1.70":  {Kind: "guest", Name: "probe", Host: "pve1", Runtime: "qemu", UID: "177"},
		"10.66.1.199": {Kind: "asset", Name: "web-01"}, // 既是虚拟机又装了 agent，按纳管主机算
		"10.66.1.5":   {Kind: "asset", Name: "pve1"},   // 网桥与网卡同一个 MAC 不算冲突
		"10.66.1.60":  {},                              // 克隆出来的两台同 MAC，谁也不算
		"10.66.1.62":  {},
		"10.66.1.1":   {},
		"10.66.1.254": {Kind: "virtual"},
		"10.66.2.1":   {}, // 一个 MAC 应答了太多地址
		"172.17.0.9":  {Kind: "container"},
	} {
		got := d.At(netip.MustParseAddr(ip))
		if got == nil {
			t.Fatalf("%s 应认得出", ip)
		}
		if got.Kind != want.Kind || got.Name != want.Name || got.Host != want.Host || got.Runtime != want.Runtime || got.UID != want.UID || len(got.Conflict) != 0 {
			t.Errorf("%s 得到 %+v，应为 %+v", ip, *got, want)
		}
	}
	if got := d.At(netip.MustParseAddr("10.66.1.80")); len(got.Conflict) != 2 || got.Name != "" || got.Kind != "" {
		t.Errorf("两个 MAC 同时应答时不能给名称：%+v", got)
	}
	if got := d.At(netip.MustParseAddr("10.66.1.90")); got != nil {
		t.Errorf("容器网段与局域网重叠时按局域网算：%+v", got)
	}
	if !d.Managed(netip.MustParseAddr("10.66.1.10")) || d.Managed(netip.MustParseAddr("10.66.1.42")) {
		t.Error("纳管地址判断不对")
	}
	if s := d.At(netip.MustParseAddr("10.66.1.42")).Describe(); !strings.Contains(s, `"pve1" 上编号 177 的虚拟机 "probe"`) || !strings.Contains(s, "Proxmox") {
		t.Errorf("描述不对：%s", s)
	}
}

func TestDescribeCapsConflict(t *testing.T) {
	d := Device{Conflict: make([]string, 100)}
	for i := range d.Conflict {
		d.Conflict[i] = "bc:24:11:00:00:01"
	}
	if s := d.Describe(); !strings.Contains(s, "100 个 MAC") || len(s) > 200 {
		t.Fatalf("MAC 再多也只举几个：%s", s)
	}
}

// 别组主机的清单只在允许时拿来认 MAC，它们的地址、网段不算本组的
func TestOwnersFromOtherGroups(t *testing.T) {
	now := time.Now()
	web := host("web", `{"interfaces":[{"name":"eth0","mac":"bc:24:11:00:00:10","addrs":["10.66.1.10/24"]}]}`)
	pve := host("pve1", `{"interfaces":[{"name":"docker0","addrs":["172.17.0.1/16"],"container":true}],"guests":[{"runtime":"qemu","uid":"177","name":"probe","macs":["bc:24:11:00:00:77"]}]}`)
	pve.IPAddrs = []string{"10.66.1.5"}
	rows := []*ent.Neighbor{{AssetID: web.ID, IP: "10.66.1.42", MAC: "bc:24:11:00:00:77", LastSeen: now}}
	ip := netip.MustParseAddr("10.66.1.42")
	if d := Build([]*ent.Asset{web}, nil, rows).At(ip); d == nil || d.Kind != "" || d.Name != "" || d.Host != "" || d.Vendor == "" {
		t.Fatalf("不允许时只给厂商：%+v", d)
	}
	set := Build([]*ent.Asset{web}, []*ent.Asset{pve}, rows)
	if d := set.At(ip); d == nil || d.Name != "probe" || d.Host != "pve1" {
		t.Fatalf("允许时应认出虚拟机：%+v", d)
	}
	if set.Managed(netip.MustParseAddr("10.66.1.5")) || set.At(netip.MustParseAddr("172.17.0.9")) != nil {
		t.Fatal("别组的地址与容器网段不算本组的")
	}
}
