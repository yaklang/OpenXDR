// Package devices 未纳管的内网地址是哪台设备：主机邻居表（ARP）里的 MAC，对上纳管主机的网卡、
// 虚拟化平台的虚拟机清单或厂商前缀。全部来自 agent 已有的数据，不扫描。
// 结果只供展示与研判参考，不用于资产归属、关联与处置。
package devices

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/asset"
	"openxdr/server/ent/neighbor"
)

const (
	maxInterfaces = 64
	maxNeighbors  = 512
	maxGuests     = 512
	// agent 6 小时内至少重报一次还在的邻居：最近一次看到的时间相差在这之内的，算同时存在
	neighborRefresh = 7 * time.Hour
	// 一个 MAC 应答了这么多地址以上，多半在替别的设备代答或转发，不能说这些地址就是它
	maxAddrsPerMAC = 8
	// 邻居与依赖边一样只看最近 30 天
	TTL = 30 * 24 * time.Hour
)

// Network 主机的网卡与上面的虚拟机，物化在 assets.network
type Network struct {
	Interfaces []Interface `json:"interfaces"`
	Guests     []Guest     `json:"guests"`
}

type Interface struct {
	Name  string   `json:"name"`
	MAC   string   `json:"mac,omitempty"`
	Addrs []string `json:"addrs"` // 地址/前缀长度
	// 容器网桥：地址段是本机容器用的，不是局域网
	Container bool `json:"container,omitempty"`
}

// Guest Proxmox 上的一台虚拟机或 LXC 容器
type Guest struct {
	Runtime string   `json:"runtime"`
	UID     string   `json:"uid"`
	Name    string   `json:"name,omitempty"`
	MACs    []string `json:"macs"`
}

type Neighbor struct {
	IP  string `json:"ip"`
	MAC string `json:"mac"`
}

func macOf(s string) string {
	m, err := net.ParseMAC(s)
	if err != nil || len(m) != 6 || m[0]&1 == 1 || slices.Equal(m, make(net.HardwareAddr, 6)) {
		return ""
	}
	return m.String()
}

// Parse 清单里的网卡、虚拟机与邻居，逐个校验；事件没有这个键（旧 agent、Windows）返回 nil
func Parse(raw json.RawMessage) (json.RawMessage, []Neighbor) {
	var body struct {
		Device struct {
			Network *struct {
				Network
				Neighbors []Neighbor `json:"neighbors"`
			} `json:"network"`
		} `json:"device"`
	}
	if json.Unmarshal(raw, &body) != nil || body.Device.Network == nil {
		return nil, nil
	}
	in := body.Device.Network
	out := Network{Interfaces: []Interface{}, Guests: []Guest{}}
	for _, i := range in.Interfaces[:min(len(in.Interfaces), maxInterfaces)] {
		v := Interface{Name: clean(i.Name, 32), MAC: macOf(i.MAC), Addrs: []string{}, Container: i.Container}
		for _, a := range i.Addrs[:min(len(i.Addrs), 32)] {
			if p, err := netip.ParsePrefix(a); err == nil {
				v.Addrs = append(v.Addrs, p.String())
			}
		}
		out.Interfaces = append(out.Interfaces, v)
	}
	for _, g := range in.Guests[:min(len(in.Guests), maxGuests)] {
		v := Guest{Runtime: g.Runtime, UID: clean(g.UID, 16), Name: clean(g.Name, 64)}
		for _, m := range g.MACs[:min(len(g.MACs), 32)] {
			if m = macOf(m); m != "" {
				v.MACs = append(v.MACs, m)
			}
		}
		if (v.Runtime == "qemu" || v.Runtime == "lxc") && v.UID != "" && len(v.MACs) > 0 {
			out.Guests = append(out.Guests, v)
		}
	}
	var neighbors []Neighbor
	for _, n := range in.Neighbors[:min(len(in.Neighbors), maxNeighbors)] {
		ip, err := netip.ParseAddr(n.IP)
		if mac := macOf(n.MAC); err == nil && mac != "" && !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsMulticast() {
			neighbors = append(neighbors, Neighbor{ip.Unmap().String(), mac})
		}
	}
	b, _ := json.Marshal(out)
	return b, neighbors
}

// Device 未纳管地址背后的设备。名称是对方自己起的，只供展示与参考
type Device struct {
	// asset 与某台纳管主机同一块网卡 / guest 虚拟机或 LXC 容器 / virtual VRRP 虚拟地址 /
	// container 本机容器网段里的地址 / 空：只知道 MAC
	Kind string `json:"kind,omitempty"`
	// 纳管主机名，或虚拟机名
	Name string `json:"name,omitempty"`
	// 虚拟机所在的宿主机与编号
	Host    string `json:"host,omitempty"`
	Runtime string `json:"runtime,omitempty"`
	UID     string `json:"uid,omitempty"`
	MAC     string `json:"mac,omitempty"`
	Vendor  string `json:"vendor,omitempty"`
	// 同一地址同时有几个 MAC 应答：地址冲突、代答或欺骗，说不清是哪台，不给名称
	Conflict []string `json:"conflict,omitempty"`
}

type owner struct {
	id     string
	device Device
	many   bool // 几台都有这个 MAC（克隆出来的虚拟机），谁也不算
}

// Set 一个组里主机看到的邻居，与认得出的主机、虚拟机。不同组的内网常是两个地方的同一段地址，邻居不跨组合并
type Set struct {
	byIP       map[netip.Addr][]*ent.Neighbor // 新的在前
	perMAC     map[string]int
	owners     map[string]*owner
	containers []netip.Prefix
	lan        []netip.Prefix
	managed    map[netip.Addr]bool
}

// Load 一个组里未退役主机的邻居；shared 时别组的主机与虚拟机也能认出来
func Load(ctx context.Context, db *ent.Client, group uuid.UUID, shared bool) (*Set, error) {
	q := db.Asset.Query().Where(asset.RetiredAtIsNil())
	if !shared {
		q = q.Where(asset.GroupIDEQ(group))
	}
	all, err := q.Select(asset.FieldHostname, asset.FieldIPAddrs, asset.FieldNetwork, asset.FieldGroupID).All(ctx)
	if err != nil {
		return nil, err
	}
	var assets, others []*ent.Asset
	for _, a := range all {
		if a.GroupID != nil && *a.GroupID == group {
			assets = append(assets, a)
		} else {
			others = append(others, a)
		}
	}
	return Of(ctx, db, assets, others)
}

// Of assets 是同一个组的主机，只用它们看到的邻居；others 是别组的主机，只拿来认 MAC。
// 认出来会露出别组的主机名与虚拟机名，看的人无权时别传
func Of(ctx context.Context, db *ent.Client, assets, others []*ent.Asset) (*Set, error) {
	retired := func(a *ent.Asset) bool { return a.RetiredAt != nil }
	assets = slices.DeleteFunc(slices.Clone(assets), retired)
	others = slices.DeleteFunc(slices.Clone(others), retired)
	if len(assets) == 0 {
		return Build(nil, nil, nil), nil
	}
	ids := make([]uuid.UUID, len(assets))
	for i, a := range assets {
		ids[i] = a.ID
	}
	rows, err := db.Neighbor.Query().Where(neighbor.AssetIDIn(ids...), neighbor.LastSeenGT(time.Now().Add(-TTL))).All(ctx)
	if err != nil {
		return nil, err
	}
	return Build(assets, others, rows), nil
}

// Build 由主机与它们看到的邻居拼出来，参数含义见 Of
func Build(assets, others []*ent.Asset, rows []*ent.Neighbor) *Set {
	d := &Set{byIP: map[netip.Addr][]*ent.Neighbor{}, perMAC: map[string]int{}, owners: map[string]*owner{}, managed: map[netip.Addr]bool{}}
	own := map[string]*owner{}
	guests := map[string]*owner{}
	add := func(m map[string]*owner, mac, id string, dev Device) {
		if prev := m[mac]; prev != nil {
			// 同一台主机的网桥与网卡共用一个 MAC，不算重复
			prev.many = prev.many || prev.id != id
			return
		}
		m[mac] = &owner{id: id, device: dev}
	}
	for idx, a := range slices.Concat(assets, others) {
		mine := idx < len(assets)
		for _, s := range a.IPAddrs {
			if ip, err := netip.ParseAddr(s); err == nil && mine {
				d.managed[ip.Unmap()] = true
			}
		}
		var n Network
		if len(a.Network) == 0 || json.Unmarshal(a.Network, &n) != nil {
			continue
		}
		for _, i := range n.Interfaces {
			for _, s := range i.Addrs {
				if p, err := netip.ParsePrefix(s); err == nil && !p.IsSingleIP() && mine {
					if i.Container {
						d.containers = append(d.containers, p.Masked())
					} else {
						d.lan = append(d.lan, p.Masked())
					}
				}
			}
			if i.MAC != "" && !i.Container {
				add(own, i.MAC, a.ID.String(), Device{Kind: "asset", Name: a.Hostname})
			}
		}
		for _, g := range n.Guests {
			for _, m := range g.MACs {
				add(guests, m, a.ID.String()+"/"+g.UID, Device{Kind: "guest", Name: g.Name, Host: a.Hostname, Runtime: g.Runtime, UID: g.UID})
			}
		}
	}
	// 装了 agent 的虚拟机两边都有，按纳管主机算；几台虚拟机共用一个 MAC 时，其中一台装了 agent 也说不清是谁
	for mac, o := range guests {
		d.owners[mac] = o
	}
	for mac, o := range own {
		if g := guests[mac]; g == nil || !g.many {
			d.owners[mac] = o
		}
	}
	macs := map[string]map[string]bool{}
	for _, r := range rows {
		ip, err := netip.ParseAddr(r.IP)
		if err != nil {
			continue
		}
		d.byIP[ip] = append(d.byIP[ip], r)
		if macs[r.MAC] == nil {
			macs[r.MAC] = map[string]bool{}
		}
		macs[r.MAC][r.IP] = true
	}
	for mac, ips := range macs {
		d.perMAC[mac] = len(ips)
	}
	for _, list := range d.byIP {
		slices.SortFunc(list, func(a, b *ent.Neighbor) int {
			return cmp.Or(b.LastSeen.Compare(a.LastSeen), cmp.Compare(a.MAC, b.MAC))
		})
	}
	return d
}

// Seen 地址在某台主机的邻居表里出现过：上面真有设备
func (d *Set) Seen(ip netip.Addr) bool { return len(d.byIP[ip]) > 0 }

// Managed 地址是本组哪台纳管主机登记的
func (d *Set) Managed(ip netip.Addr) bool { return d.managed[ip] }

// At 地址背后是哪台设备，什么都不知道返回 nil
func (d *Set) At(ip netip.Addr) *Device {
	rows := d.byIP[ip]
	if len(rows) == 0 {
		in := func(list []netip.Prefix) bool {
			return slices.ContainsFunc(list, func(p netip.Prefix) bool { return p.Contains(ip) })
		}
		if in(d.containers) && !in(d.lan) {
			return &Device{Kind: "container"}
		}
		return nil
	}
	var macs []string
	for _, r := range rows {
		if rows[0].LastSeen.Sub(r.LastSeen) <= neighborRefresh && !slices.Contains(macs, r.MAC) {
			macs = append(macs, r.MAC)
		}
	}
	if len(macs) > 1 {
		slices.Sort(macs)
		return &Device{Conflict: macs}
	}
	mac := macs[0]
	dev := Device{}
	switch o := d.owners[mac]; {
	case strings.HasPrefix(mac, "00:00:5e:00:01:"):
		dev.Kind = "virtual"
	case o != nil && !o.many && d.perMAC[mac] <= maxAddrsPerMAC:
		dev = o.device
	}
	dev.MAC, dev.Vendor = mac, vendorOf(mac)
	return &dev
}

// Describe 一句话写清设备与依据，给研判模型看。名称来自对方配置，加引号
func (d *Device) Describe() string {
	var s string
	switch d.Kind {
	case "asset":
		s = fmt.Sprintf("与纳管主机 %q 是同一块网卡", d.Name)
	case "guest":
		kind := "虚拟机"
		if d.Runtime == "lxc" {
			kind = "LXC 容器"
		}
		s = fmt.Sprintf("%q 上编号 %s 的%s %q", d.Host, d.UID, kind, d.Name)
	case "virtual":
		s = "VRRP 虚拟地址，背后是哪台不固定"
	case "container":
		return "本组主机容器网段里的地址，不是独立设备"
	}
	if len(d.Conflict) > 0 {
		return fmt.Sprintf("同时有 %d 个 MAC 应答（%s 等），说不清是哪台设备", len(d.Conflict), strings.Join(d.Conflict[:min(len(d.Conflict), 3)], "、"))
	}
	mac := "MAC " + d.MAC
	if d.Vendor != "" {
		mac += fmt.Sprintf("，网卡厂商 %q", d.Vendor)
	}
	if s == "" {
		return mac
	}
	return s + "（" + mac + "）"
}

// clean 去掉不可打印字符并截断，模型和页面都会看到这些字符串
func clean(s string, max int) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s))
	if r := []rune(s); len(r) > max {
		s = string(r[:max])
	}
	return s
}
