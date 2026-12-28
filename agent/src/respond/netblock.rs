//! 网络封锁：断开本机与指定地址的进出通信。目标可以是 IP、网段（CIDR）或域名，域名在执行时解析成地址。
//!
//! 自保：不封 server 自己（封了就再也收不到解除指令）、回环、未指定地址，也不封过宽的网段。
//! Linux 用 nftables 独立表 `openxdr_block`，Windows 用防火墙规则组「OpenXDR Block」；
//! 每条规则带着原始目标，解除时按目标整组删除，封锁和解除都可以重复下发。

use std::net::{IpAddr, ToSocketAddrs};

use super::Outcome;
use crate::pb::Command;

/// 网段下限：比这更宽的封锁更像误操作，挡掉的正常流量远多于攻击者
const MIN_PREFIX_V4: u8 = 16;
const MIN_PREFIX_V6: u8 = 48;
/// 域名解析出的地址上限，防止通配解析把整片地址都封了
const MAX_RESOLVED: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct Net {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl Net {
    /// 规范化网段：按前缀长度清零主机位，保证同一网段只有唯一表示
    pub fn canonical(addr: IpAddr, prefix: u8) -> Self {
        let addr = match addr {
            IpAddr::V4(v4) => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX.checked_shl(32 - prefix as u32).unwrap_or(0)
                };
                IpAddr::V4(std::net::Ipv4Addr::from(u32::from(v4) & mask))
            }
            IpAddr::V6(v6) => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX.checked_shl(128 - prefix as u32).unwrap_or(0)
                };
                IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v6) & mask))
            }
        };
        Self { addr, prefix }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX.checked_shl(32 - self.prefix as u32).unwrap_or(0)
                };
                u32::from(n) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX.checked_shl(128 - self.prefix as u32).unwrap_or(0)
                };
                u128::from(n) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }

    #[cfg(target_os = "linux")]
    fn contains_net(&self, other: &Net) -> bool {
        self.addr.is_ipv4() == other.addr.is_ipv4()
            && self.prefix <= other.prefix
            && self.contains(other.addr)
    }

    pub fn render(&self) -> String {
        format!("{}/{}", self.addr, self.prefix)
    }
}

/// 规范化目标字符串（IP / CIDR / 域名）：IPv6 压缩为 RFC 5952 标准形式，CIDR 清零主机位
fn normalize_target_str(raw: &str) -> Result<String, String> {
    let target = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if target.is_empty() || target.len() > 253 {
        return Err("未指定封锁目标".into());
    }
    if let Some((addr, prefix)) = target.split_once('/') {
        let addr: IpAddr = addr.parse().map_err(|_| "网段格式应为 地址/前缀长度")?;
        let prefix: u8 = prefix.parse().map_err(|_| "网段格式应为 地址/前缀长度")?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err("前缀长度超出范围".into());
        }
        return Ok(Net::canonical(addr, prefix).render());
    }
    if let Ok(addr) = target.parse::<IpAddr>() {
        return Ok(addr.to_string());
    }
    if !target
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b".:/-".contains(&b))
    {
        return Err("目标必须是 IP、网段或域名".into());
    }
    Ok(target)
}

/// Windows 防火墙规则名里认得出的封锁目标：规则名是「组名 目标」，目标是封锁时的写法。
/// 旧版 agent 原样用 server 下发的串（只去空白、去末尾点、转小写，不清零主机位、不压缩 IPv6），
/// 所以不能按规范化后的目标直接拼规则名，要把组里每条规则的目标规范化后再比。
/// 只认字母、数字与 `.:/-`：名字要原样嵌进 PowerShell 单引号串，也不能带通配符
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn matching_rule_names(listing: &str, group: &str, target: &str) -> Vec<String> {
    let mut names: Vec<String> = listing
        .lines()
        .map(str::trim)
        .filter(|name| {
            name.strip_prefix(group)
                .and_then(|rest| rest.strip_prefix(' '))
                .is_some_and(|t| {
                    t.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".:/-".contains(&b))
                        && normalize_target_str(t).as_deref() == Ok(target)
                })
        })
        .map(str::to_string)
        .collect();
    names.sort();
    names.dedup();
    names
}

/// 解析封锁目标：IP、CIDR，或者域名（交给系统解析器）。返回规范化的目标与地址
pub fn parse_target(target: &str) -> Result<(String, Vec<Net>), String> {
    let target = target.trim().trim_end_matches('.').to_ascii_lowercase();
    if target.is_empty() || target.len() > 253 {
        return Err("未指定封锁目标".into());
    }
    if let Some((addr, prefix)) = target.split_once('/') {
        let addr: IpAddr = addr.parse().map_err(|_| "网段格式应为 地址/前缀长度")?;
        let prefix: u8 = prefix.parse().map_err(|_| "网段格式应为 地址/前缀长度")?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err("前缀长度超出范围".into());
        }
        let net = Net::canonical(addr, prefix);
        return Ok((net.render(), vec![net]));
    }
    if let Ok(addr) = target.parse::<IpAddr>() {
        let prefix = if addr.is_ipv4() { 32 } else { 128 };
        return Ok((addr.to_string(), vec![Net::canonical(addr, prefix)]));
    }
    if !hostname(&target) {
        return Err("目标必须是 IP、网段或域名".into());
    }
    let mut nets: Vec<Net> = (target.as_str(), 0)
        .to_socket_addrs()
        .map_err(|e| format!("域名 {target} 解析失败：{e}"))?
        .map(|a| {
            let addr = a.ip();
            let prefix = if addr.is_ipv4() { 32 } else { 128 };
            Net::canonical(addr, prefix)
        })
        .collect();
    nets.sort_by_key(|n| n.render());
    nets.dedup();
    if nets.is_empty() || nets.len() > MAX_RESOLVED {
        return Err(format!(
            "域名 {target} 解析出 {} 个地址，拒绝封锁",
            nets.len()
        ));
    }
    Ok((target, nets))
}

fn hostname(s: &str) -> bool {
    s.contains('.')
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// 自保检查：过宽、回环、未指定，或者覆盖了 server 地址、本机地址的，一律拒绝。
/// protected 是地址与它的称呼（「server 地址」「本机地址」）
pub fn check(nets: &[Net], protected: &[(IpAddr, &str)]) -> Result<(), String> {
    for n in nets {
        let min = if n.addr.is_ipv4() {
            MIN_PREFIX_V4
        } else {
            MIN_PREFIX_V6
        };
        if n.prefix < min {
            return Err(format!(
                "{} 范围过宽（IPv4 至少 /{MIN_PREFIX_V4}、IPv6 至少 /{MIN_PREFIX_V6}）",
                n.render()
            ));
        }
        if n.addr.is_loopback() || n.addr.is_unspecified() || n.addr.is_multicast() {
            return Err(format!("{} 不能封锁", n.render()));
        }
        if let Some((ip, what)) = protected.iter().find(|(ip, _)| n.contains(*ip)) {
            return Err(format!(
                "{} 包含{what} {ip}，封锁后本机会断网、收不到解除指令",
                n.render()
            ));
        }
    }
    Ok(())
}

/// 不能封的地址：本机网卡上的地址（反弹 shell 连回本机这类信号的对端就是自己），
/// 加上 OPENXDR_SERVER 里的主机名解析出来的全部地址
fn protected() -> Vec<(IpAddr, &'static str)> {
    let own = if_addrs::get_if_addrs().unwrap_or_default();
    let server = server_addrs();
    own.into_iter()
        .map(|i| (i.ip(), "本机地址"))
        .chain(server.into_iter().map(|ip| (ip, "server 地址")))
        .collect()
}

fn server_addrs() -> Vec<IpAddr> {
    let Ok(url) = std::env::var("OPENXDR_SERVER") else {
        return Vec::new();
    };
    let rest = url.split("://").last().unwrap_or_default();
    let authority = rest.split('/').next().unwrap_or_default();
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default().to_string(),
        None => authority
            .rsplit_once(':')
            .map_or(authority, |(h, _)| h)
            .to_string(),
    };
    (host.as_str(), 0)
        .to_socket_addrs()
        .map(|it| it.map(|a| a.ip()).collect())
        .unwrap_or_default()
}

#[cfg(target_os = "linux")]
mod lease;

pub fn lease_available() -> bool {
    #[cfg(target_os = "linux")]
    return lease::available();
    #[cfg(not(target_os = "linux"))]
    false
}

pub fn block(cmd: &Command) -> Outcome {
    #[cfg(not(target_os = "linux"))]
    if cmd.lease_expires_unix != 0 {
        return Outcome::unsupported("本平台不支持网络封锁本地到期");
    }
    let (target, nets) = match parse_target(&cmd.target) {
        Ok(v) => v,
        Err(e) => return Outcome::failed(e),
    };
    if let Err(e) = check(&nets, &protected()) {
        return Outcome::failed(format!("拒绝执行：{e}"));
    }
    let list = nets.iter().map(Net::render).collect::<Vec<_>>().join(", ");
    #[cfg(target_os = "linux")]
    let result = lease::block(&target, &nets, cmd.lease_expires_unix);
    #[cfg(not(target_os = "linux"))]
    let result = platform::add(&target, &nets).map(|_| String::new());
    match result {
        Ok(note) => Outcome::ok(format!("已封锁 {target}（{list}）的进出通信{note}")),
        Err(e) if e.starts_with("already_blocked:") => Outcome::failed(e),
        Err(e) => Outcome::failed(format!("封锁失败：{e}")),
    }
}

pub fn unblock(cmd: &Command) -> Outcome {
    // 解除不解析域名，但做与封锁一致的 IP/IPv6/CIDR 规范化与字符集校验
    let target = match normalize_target_str(&cmd.target) {
        Ok(t) => t,
        Err(_) => return Outcome::failed("解除目标必须是当初封锁时的 IP、网段或域名"),
    };
    #[cfg(target_os = "linux")]
    let result = lease::unblock(&target, cmd.lease_expires_unix != 0);
    #[cfg(not(target_os = "linux"))]
    let result = platform::remove(&target);
    match result {
        Ok(0) => Outcome::ok(format!("{target} 当前未被封锁")),
        Ok(n) => Outcome::ok(format!("已解除 {target} 的封锁（{n} 条规则）")),
        Err(e) => Outcome::failed(format!("解除封锁失败：{e}")),
    }
}

/// 开机后恢复封锁：内核规则重启即丢，平台却还当它在生效。agent 启动时调用一次
pub fn restore() {
    #[cfg(target_os = "linux")]
    lease::start();
}

#[cfg(target_os = "linux")]
mod platform {
    use std::io::Write;
    use std::process::{Command as Proc, Stdio};

    use super::Net;

    const TABLE: &str = "openxdr_block";
    /// nftables 内核集合元素 comment 最大长度（字节）
    pub(super) const MAX_NFT_COMMENT: usize = 128;

    /// 集合中的一条规范化元素：网段 + 关联到它的所有 `(规范目标, 原始网段)` 归属
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Entry {
        pub net: Net,
        pub owners: Vec<(String, Net)>,
    }

    /// 仅用于初始化新表（含 input / output / forward 三条链）
    pub fn init_table_script() -> String {
        let mut s = format!("add table inet {TABLE}\n");
        for (set, ty) in [("b4", "ipv4_addr"), ("b6", "ipv6_addr")] {
            s += &format!("add set inet {TABLE} {set} {{ type {ty} ; flags interval ; }}\n");
        }
        for (chain, hook, dir) in [("input", "input", "saddr"), ("output", "output", "daddr")] {
            s += &format!(
                "add chain inet {TABLE} {chain} {{ type filter hook {hook} priority -90 ; policy accept ; }}\n"
            );
            s += &format!("add rule inet {TABLE} {chain} ip {dir} @b4 drop\n");
            s += &format!("add rule inet {TABLE} {chain} ip6 {dir} @b6 drop\n");
        }
        s += &forward_chain_script();
        s
    }

    /// 转发链：同时拦截宿主机网桥转发的容器/VM 进出被封地址流量
    pub fn forward_chain_script() -> String {
        let mut s = format!(
            "add chain inet {TABLE} forward {{ type filter hook forward priority -90 ; policy accept ; }}\n"
        );
        s += &format!("add rule inet {TABLE} forward ip saddr @b4 drop\n");
        s += &format!("add rule inet {TABLE} forward ip daddr @b4 drop\n");
        s += &format!("add rule inet {TABLE} forward ip6 saddr @b6 drop\n");
        s += &format!("add rule inet {TABLE} forward ip6 daddr @b6 drop\n");
        s
    }

    /// 表、集合与规则只在表不存在时建一次：nft 的 add rule 会叠加，不能每次都跑；
    /// 已存在的老表若缺少 forward 链，则平滑补建一次
    fn ensure() -> Result<(), String> {
        if let Ok(existing) = nft(&["list", "table", "inet", TABLE], None) {
            if !existing.contains("chain forward") {
                nft(&["-f", "-"], Some(&forward_chain_script()))?;
            }
            return Ok(());
        }
        nft(&["-f", "-"], Some(&init_table_script())).map(|_| ())
    }

    /// 升级前的表只有 nft 注释记录归属。读取失败时不能把永久封锁误认成空表。
    pub(super) fn import(legacy: Option<&str>) -> Result<Vec<Entry>, String> {
        let tables = nft(&["list", "tables"], None)?;
        let name = format!("table inet {TABLE}");
        if !tables.lines().any(|l| l.trim() == name) {
            let Some(text) = legacy else {
                return Ok(Vec::new());
            };
            nft(&["-f", "-"], Some(text))?;
        }
        ensure()?;
        let mut entries = Vec::new();
        for set in ["b4", "b6"] {
            let json = nft(&["-j", "list", "set", "inet", TABLE, set], None)?;
            let parsed = parse_entries(&json)?;
            entries.extend(parsed);
        }
        Ok(entries)
    }

    /// 两个集合在同一笔 nft 事务内切换，读者看不到空表或过期的中间态。
    pub(super) fn install(elements: &str) -> Result<(), String> {
        ensure()?;
        let script = format!("flush set inet {TABLE} b4\nflush set inet {TABLE} b6\n{elements}");
        nft(&["-f", "-"], Some(&script)).map(|_| ())
    }

    pub(super) fn available() -> bool {
        nft(&["-j", "list", "tables"], None).is_ok()
    }

    /// 把一组 `(target, net)` 归并为互不重叠的最小覆盖集合元素（宽网段优先吸收窄网段与同 IP 多目标）
    pub fn reconcile(mut owners: Vec<(String, Net)>) -> Vec<Entry> {
        owners.sort_by(|a, b| {
            a.1.prefix
                .cmp(&b.1.prefix)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.0.cmp(&b.0))
        });
        owners.dedup();
        let mut entries: Vec<Entry> = Vec::new();
        for (target, net) in owners {
            if let Some(existing) = entries.iter_mut().find(|e| e.net.contains_net(&net)) {
                existing.owners.push((target, net));
            } else {
                entries.push(Entry {
                    net: net.clone(),
                    owners: vec![(target, net)],
                });
            }
        }
        for e in &mut entries {
            e.owners.sort();
            e.owners.dedup();
        }
        entries
    }

    /// 编码集合元素注释：与元素网段一致的直接写目标名，被超网吸收的窄网段写 `目标=原始网段`
    pub fn encode_comment(elem_net: &Net, owners: &[(String, Net)]) -> Result<String, String> {
        let mut items: Vec<String> = owners
            .iter()
            .map(|(t, n)| {
                if n == elem_net {
                    t.clone()
                } else {
                    format!("{t}={}", n.render())
                }
            })
            .collect();
        items.sort();
        items.dedup();
        // 超出内核上限时整项丢掉放不下的归属，只按项截断，decode_comment 照样能逐项解析。
        // 完整归属以落盘副本为准，解封与到期不依赖这里截断后的注释。
        let mut comment = String::new();
        for item in &items {
            let sep = usize::from(!comment.is_empty());
            if comment.len() + sep + item.len() <= MAX_NFT_COMMENT {
                if sep == 1 {
                    comment.push(',');
                }
                comment.push_str(item);
            }
        }
        if comment.is_empty() {
            return Err(format!(
                "网段 {} 的封锁目标名超出 nftables {MAX_NFT_COMMENT} 字节注释上限",
                elem_net.render()
            ));
        }
        Ok(comment)
    }

    /// 解析集合元素注释（兼容单目标旧格式、逗号分隔多目标与 `目标=网段` 重叠格式，同时规范化目标名）
    pub fn decode_comment(elem_net: &Net, comment: &str) -> Vec<(String, Net)> {
        let mut out = Vec::new();
        for part in comment.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let (raw_target, net) = match part.split_once('=') {
                Some((t, n_str)) => {
                    let parsed = n_str
                        .split_once('/')
                        .and_then(|(a, p)| {
                            let addr: std::net::IpAddr = a.parse().ok()?;
                            let prefix: u8 = p.parse().ok()?;
                            let max = if addr.is_ipv4() { 32 } else { 128 };
                            (prefix <= max).then(|| Net::canonical(addr, prefix))
                        })
                        .unwrap_or_else(|| elem_net.clone());
                    (t, parsed)
                }
                None => (part, elem_net.clone()),
            };
            let target = super::normalize_target_str(raw_target)
                .unwrap_or_else(|_| raw_target.to_ascii_lowercase());
            out.push((target, net));
        }
        out
    }

    pub(super) fn render(owners: Vec<(String, Net)>) -> Result<String, String> {
        let mut script = String::new();
        for entry in reconcile(owners) {
            let set = if entry.net.addr.is_ipv4() { "b4" } else { "b6" };
            let comment = encode_comment(&entry.net, &entry.owners)?;
            script.push_str(&format!(
                "add element inet {TABLE} {set} {{ {} comment \"{comment}\" }}\n",
                entry.net.render()
            ));
        }
        Ok(script)
    }

    /// 从 nft -j 的集合列表解析全部元素及其归属目标
    pub fn parse_entries(json: &str) -> Result<Vec<Entry>, String> {
        let v: serde_json::Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
        let set = v["nftables"]
            .as_array()
            .into_iter()
            .flatten()
            .find_map(|item| item.get("set"))
            .ok_or("无法读取 nft 封锁集合")?;
        let mut out = Vec::new();
        if let Some(elements) = set.get("elem") {
            for e in elements.as_array().ok_or("无法识别 nft 封锁集合")? {
                let elem = &e["elem"];
                let val = &elem["val"];
                let net = match (val.as_str(), val["prefix"]["addr"].as_str()) {
                    (Some(a), _) => a.parse().ok().map(|addr: std::net::IpAddr| {
                        let prefix = if addr.is_ipv4() { 32 } else { 128 };
                        Net::canonical(addr, prefix)
                    }),
                    (None, Some(a)) => a.parse().ok().zip(val["prefix"]["len"].as_u64()).and_then(
                        |(addr, len): (std::net::IpAddr, u64)| {
                            let max = if addr.is_ipv4() { 32 } else { 128 };
                            (len <= max as u64).then(|| Net::canonical(addr, len as u8))
                        },
                    ),
                    _ => None,
                };
                let net = net.ok_or("无法识别 nft 封锁地址")?;
                let owners = decode_comment(&net, elem["comment"].as_str().ok_or("封锁缺少归属")?);
                if owners.is_empty()
                    || owners
                        .iter()
                        .any(|(t, _)| super::normalize_target_str(t).is_err())
                {
                    return Err("无法识别 nft 封锁归属".into());
                }
                out.push(Entry { net, owners });
            }
        }
        Ok(out)
    }

    /// 元素带注释记原始目标：保留给单测及格式化展示
    #[cfg(test)]
    pub fn elements(verb: &str, target: &str, nets: &[Net]) -> String {
        nets.iter()
            .map(|n| {
                let set = if n.addr.is_ipv4() { "b4" } else { "b6" };
                format!(
                    "{verb} element inet {TABLE} {set} {{ {} comment \"{target}\" }}\n",
                    n.render()
                )
            })
            .collect()
    }

    /// 从 nft -j 的集合列表里挑出注释包含目标的元素
    #[cfg(test)]
    pub fn matching(json: &str, target: &str) -> Vec<Net> {
        let norm = super::normalize_target_str(target).unwrap_or_else(|_| target.to_string());
        parse_entries(json)
            .unwrap()
            .into_iter()
            .filter(|e| e.owners.iter().any(|(t, _)| t == &norm))
            .map(|e| e.net)
            .collect()
    }

    fn nft(args: &[&str], stdin: Option<&str>) -> Result<String, String> {
        let mut child = Proc::new("nft")
            .args(args)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("无法执行 nft（封锁需要 nftables 与 root 权限）: {e}"))?;
        if let Some(input) = stdin {
            child
                .stdin
                .take()
                .ok_or("无法写入 nft 标准输入")?
                .write_all(input.as_bytes())
                .map_err(|e| e.to_string())?;
        }
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::Net;

    use crate::respond::powershell;

    const GROUP: &str = "OpenXDR Block";

    pub fn add(target: &str, nets: &[Net]) -> Result<(), String> {
        // 防火墙没开时规则写进去也不生效，不能报成功
        let off = powershell("(Get-NetFirewallProfile | Where-Object { -not $_.Enabled }).Count")?;
        if off.trim() != "0" {
            return Err("Windows 防火墙有配置文件未启用，封锁规则不会生效".into());
        }
        let list = nets
            .iter()
            .map(|n| format!("'{}'", n.render()))
            .collect::<Vec<_>>()
            .join(",");
        let name = format!("{GROUP} {target}");
        powershell(&format!(
            "Remove-NetFirewallRule -DisplayName '{name}' -ErrorAction SilentlyContinue; \
             foreach ($d in 'Inbound','Outbound') {{ New-NetFirewallRule -DisplayName '{name}' -Group '{GROUP}' \
             -Direction $d -Action Block -RemoteAddress {list} | Out-Null }}"
        ))
        .map(|_| ())
    }

    /// 组里所有目标规范化后等于 target 的规则都删掉（新旧两种写法的规则名都认），全删完才算解除
    pub fn remove(target: &str) -> Result<usize, String> {
        let listing = powershell(&format!(
            "Get-NetFirewallRule -Group '{GROUP}' -ErrorAction SilentlyContinue | \
             ForEach-Object {{ $_.DisplayName }}"
        ))?;
        let names = super::matching_rule_names(&listing, GROUP, target);
        if names.is_empty() {
            return Ok(0);
        }
        let list = names
            .iter()
            .map(|n| format!("'{n}'"))
            .collect::<Vec<_>>()
            .join(",");
        let n = powershell(&format!(
            "$n = 0; foreach ($name in @({list})) {{ \
             $r = @(Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue); \
             $r | Remove-NetFirewallRule; $n += $r.Count }}; $n"
        ))?;
        Ok(n.trim().parse().unwrap_or(0))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
mod platform {
    use super::Net;
    pub fn add(_: &str, _: &[Net]) -> Result<(), String> {
        Err("本平台不支持网络封锁".into())
    }
    pub fn remove(_: &str) -> Result<usize, String> {
        Err("本平台不支持网络封锁".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ip_cidr_and_rejects_garbage() {
        assert_eq!(
            parse_target(" 1.2.3.4 ").unwrap().1,
            vec![Net {
                addr: "1.2.3.4".parse().unwrap(),
                prefix: 32
            }]
        );
        assert_eq!(parse_target("10.9.0.0/16").unwrap().1[0].prefix, 16);
        assert_eq!(parse_target("2001:db8::/48").unwrap().1[0].prefix, 48);
        for bad in [
            "",
            "1.2.3.4/33",
            "a b",
            "-x.com",
            "x",
            "1.2.3.4/x",
            "evil\";flush ruleset",
        ] {
            assert!(parse_target(bad).is_err(), "{bad} 应拒绝");
        }
    }

    #[test]
    fn refuses_wide_loopback_and_server() {
        let net = |s: &str| parse_target(s).unwrap().1;
        let server = [("10.66.1.199".parse().unwrap(), "server 地址")];
        assert!(check(&net("10.0.0.0/8"), &server).is_err(), "过宽");
        assert!(check(&net("127.0.0.1"), &server).is_err(), "回环");
        assert!(check(&net("0.0.0.0/16"), &server).is_err(), "未指定");
        assert!(
            check(&net("10.66.0.0/16"), &server)
                .unwrap_err()
                .contains("server")
        );
        assert!(check(&net("10.66.1.199"), &server).is_err());
        assert!(check(&net("45.9.148.0/24"), &server).is_ok());
        assert!(check(&net("2001:db8::/32"), &[]).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nft_elements_and_listing() {
        let nets = parse_target("45.9.148.0/24").unwrap().1;
        assert_eq!(
            platform::elements("add", "45.9.148.0/24", &nets),
            "add element inet openxdr_block b4 { 45.9.148.0/24 comment \"45.9.148.0/24\" }\n"
        );
        let json = r#"{"nftables":[{"metainfo":{}},{"set":{"name":"b4","elem":[
            {"elem":{"val":"1.2.3.4","comment":"c2.example.com"}},
            {"elem":{"val":{"prefix":{"addr":"45.9.148.0","len":24}},"comment":"45.9.148.0/24"}},
            {"elem":{"val":"5.6.7.8","comment":"c2.example.com"}}]}}]}"#;
        assert_eq!(platform::matching(json, "c2.example.com").len(), 2);
        assert_eq!(platform::matching(json, "45.9.148.0/24")[0].prefix, 24);
        assert!(platform::matching(json, "other").is_empty());
    }

    #[test]
    fn canonicalizes_ipv6_and_cidr_for_block_and_unblock() {
        let (target, nets) = parse_target("2001:0DB8:0000::0001").unwrap();
        assert_eq!(target, "2001:db8::1");
        assert_eq!(nets[0].render(), "2001:db8::1/128");
        assert_eq!(normalize_target_str("2001:0db8::1").unwrap(), "2001:db8::1");
        assert_eq!(normalize_target_str("2001:db8::1").unwrap(), "2001:db8::1");

        // 非零主机位的 CIDR 会清零主机位，封锁与解封口径一致
        let (cidr_t, cidr_n) = parse_target("2001:0db8::abcd/48").unwrap();
        assert_eq!(cidr_t, "2001:db8::/48");
        assert_eq!(cidr_n[0].render(), "2001:db8::/48");
        assert_eq!(
            normalize_target_str("2001:0DB8::1/48").unwrap(),
            "2001:db8::/48"
        );
        let (v4_t, v4_n) = parse_target("45.9.148.99/24").unwrap();
        assert_eq!(v4_t, "45.9.148.0/24");
        assert_eq!(v4_n[0].render(), "45.9.148.0/24");
    }

    #[test]
    fn unblock_matches_legacy_and_canonical_rule_names() {
        let listing = "OpenXDR Block 10.0.0.5/24\r\n\
            OpenXDR Block 10.0.0.0/24\n\
            OpenXDR Block 10.0.1.0/24\n\
            OpenXDR Block 2001:0db8::1\n\
            OpenXDR Block 10.0.0.9/24'; Remove-NetFirewallRule *\n\
            OpenXDR Block 10.0.0.*\n\
            Other 10.0.0.0/24\n";
        assert_eq!(
            matching_rule_names(listing, "OpenXDR Block", "10.0.0.0/24"),
            ["OpenXDR Block 10.0.0.0/24", "OpenXDR Block 10.0.0.5/24"]
        );
        assert_eq!(
            matching_rule_names(listing, "OpenXDR Block", "2001:db8::1"),
            ["OpenXDR Block 2001:0db8::1"]
        );
        assert!(matching_rule_names(listing, "OpenXDR Block", "10.0.2.0/24").is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn oversized_shared_ip_comment_is_truncated_not_failed() {
        let ip = parse_target("1.2.3.4").unwrap().1[0].clone();
        let cidr = parse_target("1.2.3.0/24").unwrap().1[0].clone();
        let mut owners: Vec<(String, Net)> = (0..10)
            .map(|i| (format!("cdn-{i:02}.example.com"), ip.clone()))
            .collect();
        owners.push(("1.2.3.0/24".into(), cidr.clone()));
        let entries = platform::reconcile(owners);
        assert_eq!(entries.len(), 1);
        let comment = platform::encode_comment(&entries[0].net, &entries[0].owners).unwrap();
        assert!(comment.len() <= 128, "{comment}");
        // 按项截断：解析回来的每一项都是完整的归属
        let decoded = platform::decode_comment(&cidr, &comment);
        assert!(decoded.contains(&("1.2.3.0/24".into(), cidr.clone())));
        assert!(decoded.len() > 1 && decoded.len() < 11);
        assert!(
            decoded
                .iter()
                .skip(1)
                .all(|(t, n)| { t.starts_with("cdn-") && t.ends_with(".example.com") && n == &ip })
        );

        // 再加一个解析到同一 IP 的域名：封锁照样成功
        let script = platform::render(
            entries
                .into_iter()
                .flat_map(|e| e.owners)
                .chain([("cdn-99.example.com".to_string(), ip)])
                .collect(),
        );
        assert!(script.is_ok(), "{script:?}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn init_table_includes_forward_chain_for_containers_and_vms() {
        let s = platform::init_table_script();
        assert!(s.contains(
            "add chain inet openxdr_block forward { type filter hook forward priority -90 ; policy accept ; }"
        ));
        assert!(s.contains("add rule inet openxdr_block forward ip saddr @b4 drop"));
        assert!(s.contains("add rule inet openxdr_block forward ip daddr @b4 drop"));
        assert!(s.contains("add rule inet openxdr_block forward ip6 saddr @b6 drop"));
        assert!(s.contains("add rule inet openxdr_block forward ip6 daddr @b6 drop"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shared_ip_and_overlapping_cidr_comments_do_not_clobber_or_misunblock() {
        let ip_net = parse_target("1.2.3.4").unwrap().1[0].clone();
        let cidr_net = parse_target("1.2.3.0/24").unwrap().1[0].clone();

        let a = ("a.example.com".to_string(), ip_net.clone());
        let b = ("b.example.com".to_string(), ip_net.clone());
        let cidr = ("1.2.3.0/24".to_string(), cidr_net.clone());
        let script = platform::render(vec![a.clone(), b]).unwrap();
        assert!(script.contains("1.2.3.4/32 comment \"a.example.com,b.example.com\""));
        let script = platform::render(vec![a.clone(), cidr]).unwrap();
        assert!(script.contains("1.2.3.0/24 comment \"1.2.3.0/24,a.example.com=1.2.3.4/32\""));

        // 从 nft -j 解析合并后的元素，再解封 1.2.3.0/24：应精准恢复 a.example.com 的 1.2.3.4/32
        let json = r#"{"nftables":[{"set":{"name":"b4","elem":[
            {"elem":{"val":{"prefix":{"addr":"1.2.3.0","len":24}},"comment":"1.2.3.0/24,a.example.com=1.2.3.4/32"}}
        ]}}]}"#;
        let parsed = platform::parse_entries(json).unwrap();
        assert!(parsed[0].owners.contains(&a));

        // 兼容旧的非规范 IPv6 comment 也能被规范目标匹配解封
        let v6_json = r#"{"nftables":[{"set":{"name":"b6","elem":[
            {"elem":{"val":"2001:db8::1","comment":"2001:0db8::1"}}
        ]}}]}"#;
        assert_eq!(platform::matching(v6_json, "2001:db8::1").len(), 1);
        assert!(platform::parse_entries("{}").is_err());
    }
}
