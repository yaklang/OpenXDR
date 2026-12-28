//! 本机所在网络的样子：自己的网卡、邻居表（ARP）里的设备、Proxmox 上的虚拟机与容器。
//! 随资产清单上报，server 据此认出图谱里没装 agent 的地址是哪台设备。
//!
//! 只读内核与 Proxmox 已有的数据，不发任何探测包。邻居表只有 IPv4（/proc/net/arp），
//! 也只有本机打过交道的设备。容器网桥上的邻居是本机自己的容器，不算设备，跳过。

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const MAX_INTERFACES: usize = 64;
const MAX_NEIGHBORS: usize = 512;
const MAX_GUESTS: usize = 512;

/// 只是多了邻居时，两次上报至少隔这么久：访问量大的机器上邻居一直在变
const NEIGHBOR_INTERVAL: Duration = Duration::from_secs(600);
/// 报过的邻居隔这么久再报一次，server 才知道它还在
const REFRESH: Duration = Duration::from_secs(6 * 3600);

/// 邻居表条目已解析出 MAC（ATF_COM）
const ATF_COM: u32 = 0x02;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub mac: Option<String>,
    /// 地址/前缀长度
    pub addrs: Vec<String>,
    /// 容器网桥：上面的地址段是本机容器用的，不是局域网
    pub container: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Neighbor {
    pub ip: Ipv4Addr,
    pub mac: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guest {
    pub runtime: &'static str,
    pub uid: String,
    pub name: Option<String>,
    pub macs: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Network {
    pub interfaces: Vec<Interface>,
    pub neighbors: Vec<Neighbor>,
    pub guests: Vec<Guest>,
}

pub fn snapshot() -> Network {
    Network {
        interfaces: interfaces(),
        neighbors: std::fs::read_to_string("/proc/net/arp")
            .map(|t| parse_arp(&t))
            .unwrap_or_default(),
        guests: guests(Path::new("/etc/pve")),
    }
}

/// 决定要不要因为网络变化重报清单
#[derive(Default)]
pub struct Reported {
    interfaces: Vec<Interface>,
    guests: Vec<Guest>,
    seen: HashMap<Neighbor, Instant>,
    at: Option<Instant>,
}

impl Reported {
    pub fn due(&self, now: &Network) -> bool {
        let Some(at) = self.at else {
            return true;
        };
        if self.interfaces != now.interfaces || self.guests != now.guests {
            return true;
        }
        at.elapsed() >= NEIGHBOR_INTERVAL
            && now
                .neighbors
                .iter()
                .any(|n| self.seen.get(n).is_none_or(|t| t.elapsed() >= REFRESH))
    }

    pub fn sent(&mut self, now: Network) {
        let t = Instant::now();
        self.seen.retain(|_, at| at.elapsed() < REFRESH);
        self.seen.extend(now.neighbors.into_iter().map(|n| (n, t)));
        self.interfaces = now.interfaces;
        self.guests = now.guests;
        self.at = Some(t);
    }
}

pub fn to_json(n: &Network) -> Value {
    let interfaces: Vec<Value> = n
        .interfaces
        .iter()
        .map(|i| {
            let mut v = json!({"name": i.name, "addrs": i.addrs});
            if let Some(mac) = &i.mac {
                v["mac"] = mac.clone().into();
            }
            if i.container {
                v["container"] = true.into();
            }
            v
        })
        .collect();
    let guests: Vec<Value> = n
        .guests
        .iter()
        .map(|g| {
            let mut v = json!({"runtime": g.runtime, "uid": g.uid, "macs": g.macs});
            if let Some(name) = &g.name {
                v["name"] = name.clone().into();
            }
            v
        })
        .collect();
    let neighbors: Vec<Value> = n
        .neighbors
        .iter()
        .map(|x| json!({"ip": x.ip.to_string(), "mac": x.mac}))
        .collect();
    json!({"interfaces": interfaces, "neighbors": neighbors, "guests": guests})
}

/// 小写冒号分隔的单播 MAC；全零、广播、组播与格式不对的都不要
fn mac(s: &str) -> Option<String> {
    let parts: Vec<u8> = s
        .trim()
        .split(':')
        .map(|p| {
            // from_str_radix 收 "+c" 这种写法，先看是不是两位十六进制
            (p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
                .then(|| u8::from_str_radix(p, 16).ok())?
        })
        .collect::<Option<_>>()?;
    (parts.len() == 6 && parts.iter().any(|b| *b != 0) && parts[0] & 1 == 0)
        .then(|| s.trim().to_ascii_lowercase())
}

/// 容器与本机虚拟网络的网桥、隧道：上面的地址是本机自己的容器，各台机器还常用同一段。
/// Proxmox 的 vmbr 桥着真实网络，不算
fn container_interface(name: &str) -> bool {
    let docker = name
        .strip_prefix("br-")
        .is_some_and(|id| id.len() == 12 && id.bytes().all(|b| b.is_ascii_hexdigit()));
    docker
        || [
            "docker",
            "cni",
            "flannel",
            "cali",
            "vxlan.calico",
            "kube-",
            "nodelocaldns",
            "podman",
            "lxcbr",
            "lxdbr",
            "incusbr",
            "virbr",
            "nerdctl",
            "veth",
        ]
        .iter()
        .any(|p| name.starts_with(p))
}

/// /proc/net/arp：IP address, HW type, Flags, HW address, Mask, Device
fn parse_arp(text: &str) -> Vec<Neighbor> {
    let mut out: Vec<Neighbor> = text
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let [ip, _, flags, hw, _, dev] = f[..] else {
                return None;
            };
            let flags = u32::from_str_radix(flags.trim_start_matches("0x"), 16).ok()?;
            if flags & ATF_COM == 0 || container_interface(dev) {
                return None;
            }
            Some(Neighbor {
                ip: ip.parse().ok()?,
                mac: mac(hw)?,
            })
        })
        .collect();
    out.sort();
    out.dedup();
    out.truncate(MAX_NEIGHBORS);
    out
}

/// 有地址的网卡，和没有地址的物理网卡（常是网桥的成员）
fn interfaces() -> Vec<Interface> {
    let mut addrs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for i in if_addrs::get_if_addrs().unwrap_or_default() {
        if i.is_loopback() {
            continue;
        }
        let (ip, prefix) = match &i.addr {
            if_addrs::IfAddr::V4(a) => (IpAddr::V4(a.ip), a.prefixlen),
            if_addrs::IfAddr::V6(a) => (IpAddr::V6(a.ip), a.prefixlen),
        };
        addrs
            .entry(i.name)
            .or_default()
            .push(format!("{ip}/{prefix}"));
    }
    let class = Path::new("/sys/class/net");
    for e in std::fs::read_dir(class).into_iter().flatten().flatten() {
        if e.path().join("device").exists()
            && let Ok(name) = e.file_name().into_string()
        {
            addrs.entry(name).or_default();
        }
    }
    addrs
        .into_iter()
        .filter(|(name, _)| !name.starts_with("veth"))
        .take(MAX_INTERFACES)
        .map(|(name, mut addrs)| {
            addrs.sort();
            let container = container_interface(&name);
            let mac = std::fs::read_to_string(class.join(&name).join("address"))
                .ok()
                .and_then(|s| mac(&s))
                .filter(|_| !container);
            Interface {
                name,
                mac,
                addrs,
                container,
            }
        })
        .collect()
}

/// Proxmox 本节点的虚拟机与 LXC 容器配置：名称与网卡 MAC。没装 Proxmox 就是空的
fn guests(root: &Path) -> Vec<Guest> {
    let mut out = Vec::new();
    for (runtime, dir, key) in [("qemu", "qemu-server", "name"), ("lxc", "lxc", "hostname")] {
        for entry in std::fs::read_dir(root.join(dir))
            .into_iter()
            .flatten()
            .flatten()
        {
            let file = entry.file_name();
            let Some(uid) = file.to_str().and_then(|f| f.strip_suffix(".conf")) else {
                continue;
            };
            if uid.is_empty() || !uid.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(entry.path()) else {
                continue;
            };
            let (name, macs) = guest_conf(&text, key);
            if !macs.is_empty() {
                out.push(Guest {
                    runtime,
                    uid: uid.to_string(),
                    name,
                    macs,
                });
            }
        }
    }
    out.sort_by(|a, b| (a.runtime, &a.uid).cmp(&(b.runtime, &b.uid)));
    out.truncate(MAX_GUESTS);
    out
}

/// 当前配置里的名称与 netN 网卡 MAC；[快照] 之后是历史配置，不看。
/// 虚拟机写成 virtio=BC:24:11:…，LXC 写成 hwaddr=BC:24:11:…
fn guest_conf(text: &str, name_key: &str) -> (Option<String>, Vec<String>) {
    let (mut name, mut macs) = (None, Vec::new());
    for line in text.lines().take_while(|l| !l.starts_with('[')) {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if key == name_key {
            name = Some(value.trim().to_string()).filter(|v| !v.is_empty());
        } else if key
            .strip_prefix("net")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        {
            macs.extend(
                value
                    .split(',')
                    .filter_map(|kv| kv.split_once('='))
                    .filter_map(|(_, v)| mac(v)),
            );
        }
    }
    (name, macs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arp_keeps_resolved_lan_devices() {
        let out = parse_arp(
            "IP address       HW type     Flags       HW address            Mask     Device\n\
             10.66.1.9        0x1         0x2         BC:24:11:00:e1:64     *        eth0\n\
             10.66.1.1        0x1         0x6         00:d0:b4:06:50:ee     *        eth0\n\
             10.66.1.7        0x1         0x0         00:00:00:00:00:00     *        eth0\n\
             10.66.1.8        0x1         0x2         00:00:00:00:00:00     *        eth0\n\
             172.17.0.2       0x1         0x2         02:42:ac:11:00:02     *        docker0\n\
             172.19.0.2       0x1         0x2         02:42:ac:13:00:02     *        br-bc05e45cc106\n\
             10.66.2.9        0x1         0x2         52:54:00:12:34:56     *        vmbr0\n\
             bad line\n",
        );
        let got: Vec<_> = out
            .iter()
            .map(|n| (n.ip.to_string(), n.mac.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("10.66.1.1".to_string(), "00:d0:b4:06:50:ee"),
                ("10.66.1.9".to_string(), "bc:24:11:00:e1:64"),
                ("10.66.2.9".to_string(), "52:54:00:12:34:56"),
            ]
        );
    }

    #[test]
    fn macs_are_normalized_or_dropped() {
        assert_eq!(
            mac("BC:24:11:0A:0b:0C\n").as_deref(),
            Some("bc:24:11:0a:0b:0c")
        );
        for bad in [
            "",
            "ff:ff:ff:ff:ff:ff",
            "01:00:5e:00:00:01",
            "bc:24:11:0a:0b",
            "+c:24:11:0a:0b:0c",
            "bc:24:11:0a:0b:zz",
        ] {
            assert_eq!(mac(bad), None, "{bad}");
        }
    }

    #[test]
    fn guest_config_ignores_snapshots() {
        let vm = "name: win2025\nnet0: virtio=BC:24:11:AA:BB:01,bridge=vmbr0,firewall=1\nnet1: e1000=BC:24:11:AA:BB:02,bridge=vmbr1\nnetwork: x=BC:24:11:AA:BB:09\n\n[before]\nname: old\nnet0: virtio=BC:24:11:AA:BB:03,bridge=vmbr0\n";
        assert_eq!(
            guest_conf(vm, "name"),
            (
                Some("win2025".into()),
                vec!["bc:24:11:aa:bb:01".into(), "bc:24:11:aa:bb:02".into()]
            )
        );
        let ct = "hostname: gateway\nnet0: name=eth0,bridge=vmbr0,gw=10.66.1.1,hwaddr=BC:24:11:AA:BB:04,ip=10.66.1.100/24,type=veth\n";
        assert_eq!(
            guest_conf(ct, "hostname"),
            (Some("gateway".into()), vec!["bc:24:11:aa:bb:04".into()])
        );
    }

    #[test]
    fn only_new_devices_trigger_a_report() {
        let one = Neighbor {
            ip: "10.66.1.9".parse().unwrap(),
            mac: "bc:24:11:00:e1:64".into(),
        };
        let mut net = Network {
            neighbors: vec![one],
            ..Default::default()
        };
        let mut r = Reported::default();
        assert!(r.due(&net), "头一次要报");
        r.sent(net.clone());
        assert!(!r.due(&net));
        net.neighbors.push(Neighbor {
            ip: "10.66.1.10".parse().unwrap(),
            mac: "bc:24:11:00:e1:65".into(),
        });
        assert!(!r.due(&net), "刚报过，攒一会儿再报");
        r.at = Instant::now().checked_sub(NEIGHBOR_INTERVAL);
        assert!(r.at.is_some() && r.due(&net));
        net.neighbors.clear();
        assert!(!r.due(&net), "邻居过期不用报");
        net.guests.push(Guest {
            runtime: "qemu",
            uid: "148".into(),
            name: None,
            macs: vec!["bc:24:11:aa:bb:01".into()],
        });
        r.at = Some(Instant::now());
        assert!(r.due(&net), "虚拟机变了马上报");
    }

    #[test]
    fn json_shape() {
        let v = to_json(&Network {
            interfaces: vec![
                Interface {
                    name: "eth0".into(),
                    mac: Some("bc:24:11:4a:5b:c0".into()),
                    addrs: vec!["10.66.1.198/24".into()],
                    container: false,
                },
                Interface {
                    name: "docker0".into(),
                    mac: None,
                    addrs: vec!["172.17.0.1/16".into()],
                    container: true,
                },
            ],
            neighbors: vec![Neighbor {
                ip: "10.66.1.1".parse().unwrap(),
                mac: "00:d0:b4:06:50:ee".into(),
            }],
            guests: vec![Guest {
                runtime: "lxc",
                uid: "203".into(),
                name: Some("gateway".into()),
                macs: vec!["bc:24:11:aa:bb:04".into()],
            }],
        });
        assert_eq!(
            v,
            json!({
                "interfaces": [
                    {"name": "eth0", "mac": "bc:24:11:4a:5b:c0", "addrs": ["10.66.1.198/24"]},
                    {"name": "docker0", "addrs": ["172.17.0.1/16"], "container": true},
                ],
                "neighbors": [{"ip": "10.66.1.1", "mac": "00:d0:b4:06:50:ee"}],
                "guests": [{"runtime": "lxc", "uid": "203", "name": "gateway", "macs": ["bc:24:11:aa:bb:04"]}],
            })
        );
    }
}
