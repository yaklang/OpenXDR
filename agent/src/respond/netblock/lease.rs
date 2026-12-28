//! Linux 封锁副本的首行保存完整归属和租约，后面的 nft 脚本只包含永久规则。
//! 二者一起原子替换，避免断电后把一条没有到期记录的临时规则当作永久封锁恢复。

use super::{Net, normalize_target_str, platform};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const HEADER: &str = "# openxdr elements v1 ";
static STATE: Mutex<Option<State>> = Mutex::new(None);
static READY: AtomicBool = AtomicBool::new(false);

struct Clock {
    wall: i64,
    boot: Option<String>,
    uptime: Option<i64>,
}

impl Clock {
    fn now() -> Self {
        // 直接读取内核时钟，包含休眠时间，不依赖容器里的 lxcfs。
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: ts 是可写的 timespec，只有调用成功才取值。
        let ok = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } == 0;
        Self {
            wall: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64,
            boot: fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .ok()
                .map(|id| id.trim().to_owned())
                .filter(|id| !id.is_empty()),
            uptime: ok.then_some(ts.tv_sec),
        }
    }

    fn can_start_lease(&self) -> bool {
        self.boot.is_some() && self.uptime.is_some()
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Deadline {
    until: i64,
    boot: Option<String>,
    stop: i64,
    budget: i64,
}

impl Deadline {
    fn new(until: i64, now: &Clock) -> Result<Self, String> {
        let budget = until.saturating_sub(now.wall);
        if !(1..=7 * 86400).contains(&budget) {
            return Err("封锁已到期或剩余时间超过 7 天".into());
        }
        let (Some(boot), Some(uptime)) = (&now.boot, now.uptime) else {
            return Err("读不到本次启动标识或开机时长，拒绝新租约".into());
        };
        Ok(Self {
            until,
            boot: Some(boot.clone()),
            stop: uptime + budget,
            budget,
        })
    }

    fn needs_update(&self, now: &Clock) -> bool {
        now.wall >= self.until
            || now.uptime.is_some_and(|uptime| {
                uptime >= self.stop
                    || uptime < self.stop.saturating_sub(self.budget)
                    || (now.boot.is_some() && self.boot != now.boot)
            })
    }

    fn expired(&mut self, now: &Clock) -> bool {
        if now.wall >= self.until {
            return true;
        }
        let Some(uptime) = now.uptime else {
            return false; // 单调时钟暂时不可用，仍按墙钟到期。
        };
        // stop - budget 是上次观察到的开机时长。容器重启可能只重置时钟。
        let reset = uptime < self.stop.saturating_sub(self.budget);
        let reboot = self.boot.is_some() && now.boot.is_some() && self.boot != now.boot;
        if reset || reboot {
            self.budget = self.budget.min(self.until.saturating_sub(now.wall));
            self.stop = uptime.saturating_add(self.budget);
            self.boot.clone_from(&now.boot);
        } else if self.boot.is_none() {
            // 发现时钟回退时没读到启动标识，恢复后只补标识，不能再重算一次。
            self.boot.clone_from(&now.boot);
        }
        uptime >= self.stop
    }
}

#[derive(Default, Clone, Serialize, Deserialize)]
struct Block {
    nets: Vec<Net>,
    deadline: Option<Deadline>,
}

#[derive(Default, Clone, Serialize, Deserialize)]
struct Rules(BTreeMap<String, Block>);

impl Rules {
    fn add(&mut self, target: &str, nets: &[Net], until: i64, now: &Clock) -> Result<(), String> {
        let mut deadline = if until == 0 {
            None
        } else {
            Some(Deadline::new(until, now)?)
        };
        if until != 0
            && let Some(existing) = self.0.get(target)
        {
            let Some(old) = &existing.deadline else {
                return Err(format!("already_blocked: {target} 已有永久封锁"));
            };
            if old.until >= until {
                deadline = Some(old.clone());
            }
        }
        // 以后其他归属可能先解除，单独留下这个目标时也必须能重新生成 nft 元素。
        if target.len() > platform::MAX_NFT_COMMENT {
            return Err("封锁目标名超出 nftables 注释上限".into());
        }
        let block = self.0.entry(target.into()).or_default();
        block.deadline = deadline;
        block.nets.extend_from_slice(nets);
        block.nets.sort();
        block.nets.dedup();
        Ok(())
    }

    fn permanent(&self, target: &str) -> bool {
        self.0.get(target).is_some_and(|b| b.deadline.is_none())
    }

    fn needs_expiry_check(&self, now: &Clock) -> bool {
        self.0
            .values()
            .filter_map(|b| b.deadline.as_ref())
            .any(|d| d.needs_update(now))
    }

    fn expire(&mut self, now: &Clock) -> bool {
        let mut changed = false;
        self.0.retain(|_, block| {
            let Some(d) = &mut block.deadline else {
                return true;
            };
            changed |= d.needs_update(now);
            !d.expired(now)
        });
        changed
    }

    fn observe_elapsed(&mut self, now: &Clock) {
        // 每次采样收紧剩余预算，随下一次副本更新落盘，避免每秒写盘。
        if let Some(uptime) = now.uptime {
            for d in self.0.values_mut().filter_map(|b| b.deadline.as_mut()) {
                d.budget = d.stop.saturating_sub(uptime);
            }
        }
    }

    fn elements(&self, permanent_only: bool) -> Result<String, String> {
        let mut owners = Vec::new();
        for (target, block) in &self.0 {
            if permanent_only && block.deadline.is_some() {
                continue;
            }
            if normalize_target_str(target).as_ref() != Ok(target)
                || block.nets.is_empty()
                || block
                    .nets
                    .iter()
                    .any(|n| n.prefix > if n.addr.is_ipv4() { 32 } else { 128 })
            {
                return Err("网络封锁副本中的目标或地址无效".into());
            }
            owners.extend(block.nets.iter().map(|n| (target.clone(), n.clone())));
        }
        platform::render(owners)
    }

    fn snapshot(&self) -> Result<String, String> {
        let mut text = String::new();
        // 卸载检查按 elements 判断是否仍有封锁，空表不写首行。
        if !self.0.is_empty() {
            text.push_str(HEADER);
            text.push_str(&serde_json::to_string(self).map_err(|e| e.to_string())?);
            text.push('\n');
        }
        text.push_str(&platform::init_table_script());
        text.push_str(&self.elements(true)?);
        Ok(text)
    }

    fn save(&self) -> Result<(), String> {
        let text = self.snapshot()?;
        let path = saved();
        let tmp = path.with_extension("nft.tmp");
        let write = || -> std::io::Result<()> {
            if tmp.try_exists()? {
                fs::remove_file(&tmp)?;
            }
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
            fs::rename(&tmp, &path)?;
            fs::File::open(path.parent().unwrap())?.sync_all()
        };
        write().map_err(|e| format!("封锁副本未能落盘：{e}"))
    }
}

fn saved() -> PathBuf {
    crate::enroll::default_env_file().with_file_name("netblock.nft")
}

struct State {
    rules: Rules,
    dirty: bool,
}

impl State {
    fn load() -> Result<Self, String> {
        let text = match fs::read_to_string(saved()) {
            Ok(text) => Some(text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.to_string()),
        };
        if let Some(json) = text
            .as_deref()
            .and_then(|s| s.lines().next())
            .and_then(|s| s.strip_prefix(HEADER))
        {
            let mut rules: Rules = serde_json::from_str(json).map_err(|e| e.to_string())?;
            let dirty = rules.expire(&Clock::now());
            // 即使内核表还在（只重启了 agent），也必须清理停机期间到期的封锁。
            platform::install(&rules.elements(false)?)?;
            return Ok(Self { rules, dirty });
        }
        let mut rules = Rules::default();
        for entry in platform::import(text.as_deref())? {
            for (target, net) in entry.owners {
                rules.0.entry(target).or_default().nets.push(net);
            }
        }
        Ok(Self {
            rules,
            dirty: false,
        })
    }

    fn flush(&mut self) -> Result<(), String> {
        if self.dirty {
            self.rules.save()?;
            self.dirty = false;
        }
        Ok(())
    }

    fn expire(&mut self, now: &Clock) -> Result<(), String> {
        if self.rules.needs_expiry_check(now) {
            let mut next = self.rules.clone();
            next.expire(now);
            // 先解除，再清记录。nft 失败保留原记录，磁盘失败则保留待写标记。
            if next.0.len() != self.rules.0.len() {
                platform::install(&next.elements(false)?)?;
            }
            self.rules = next;
            self.dirty = true;
        }
        self.rules.observe_elapsed(now);
        Ok(())
    }
}

fn with_state<T>(
    action: impl FnOnce(&mut State, &Clock) -> Result<T, String>,
) -> Result<T, String> {
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_none() {
        *guard = Some(State::load()?);
    }
    let state = guard.as_mut().unwrap();
    let now = Clock::now();
    state.expire(&now)?;
    action(state, &now)
}

pub(super) fn block(target: &str, nets: &[Net], until: i64) -> Result<String, String> {
    with_state(|state, now| {
        let mut next = state.rules.clone();
        next.add(target, nets, until, now)?;
        let elements = next.elements(false)?;
        let promotion = state
            .rules
            .0
            .get(target)
            .is_some_and(|b| b.deadline.is_some());
        if until != 0 || promotion {
            // 新租约、续期、转永久都要先持久化，再切换内核规则。
            if let Err(e) = next.save() {
                // rename 后目录同步也可能失败，后续用已生效的状态修正副本。
                state.dirty = true;
                READY.store(false, Ordering::Relaxed);
                return Err(e);
            }
            let install = || {
                if next.needs_expiry_check(&Clock::now()) {
                    return Err("落盘期间有封锁到期，取消本次封锁".to_string());
                }
                platform::install(&elements)
            };
            if let Err(e) = install() {
                state.dirty = true;
                state.flush()?;
                return Err(e);
            }
            state.rules = next;
            state.dirty = false;
            return Ok(String::new());
        }
        platform::install(&elements)?;
        state.rules = next;
        state.dirty = true;
        Ok(state
            .flush()
            .err()
            .map(|e| format!("；{e}，主机重启后不会保留"))
            .unwrap_or_default())
    })
}

/// leased_only：平台收自己那条定时封锁，期间被人改成不到期的保留
pub(super) fn unblock(target: &str, leased_only: bool) -> Result<usize, String> {
    with_state(|state, _| {
        let mut next = state.rules.clone();
        if leased_only && next.permanent(target) {
            state.flush()?;
            return Ok(0);
        }
        let Some(old) = next.0.remove(target) else {
            state.flush()?;
            return Ok(0);
        };
        platform::install(&next.elements(false)?)?;
        state.rules = next;
        state.dirty = true;
        state.flush()?;
        Ok(old.nets.len())
    })
}

pub(super) fn available() -> bool {
    READY.load(Ordering::Relaxed)
}

fn storage_available() -> bool {
    let path = saved();
    let dir = path.parent().unwrap();
    let Ok(name) = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()) else {
        return false;
    };
    // SAFETY: name 在调用期间有效且以 NUL 结尾。实际封锁时仍须写入并同步成功。
    dir.is_dir() && unsafe { libc::access(name.as_ptr(), libc::W_OK | libc::X_OK) == 0 }
}

fn tick(probe: bool) -> Result<(), String> {
    // 副本所在目录暂时不可读时，仍按内存里已有的期限解除。
    let loaded = STATE.lock().unwrap_or_else(|e| e.into_inner()).is_some();
    if loaded || saved().try_exists().map_err(|e| e.to_string())? {
        with_state(|state, _| state.flush())?;
    }
    if probe {
        READY.store(
            platform::available() && storage_available() && Clock::now().can_start_lease(),
            Ordering::Relaxed,
        );
    }
    Ok(())
}

fn should_log(last: &mut Option<(String, Instant)>, error: &str, now: Instant) -> bool {
    if let Some((previous, at)) = last
        && previous == error
        && now.duration_since(*at) < Duration::from_secs(600)
    {
        return false;
    }
    *last = Some((error.to_owned(), now));
    true
}

pub(super) fn start() {
    let mut last = None;
    let mut run = move |probe| {
        if let Err(e) = tick(probe) {
            READY.store(false, Ordering::Relaxed);
            if should_log(&mut last, &e, Instant::now()) {
                eprintln!("维护网络封锁失败，将重试：{e}");
            }
        }
    };
    run(true);
    std::thread::spawn(move || {
        let mut ticks = 0u64;
        loop {
            std::thread::sleep(Duration::from_secs(1));
            ticks += 1;
            run(ticks.is_multiple_of(30));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::super::parse_target;
    use super::*;

    fn clock(wall: i64, uptime: i64) -> Clock {
        Clock {
            wall,
            uptime: Some(uptime),
            boot: Some("boot-1".into()),
        }
    }

    #[test]
    fn deadline_survives_restart_and_clock_rollback() {
        let now = clock(100, 50);
        assert!(Deadline::new(100, &now).is_err());
        assert!(Deadline::new(i64::MAX, &now).is_err());
        let mut d = Deadline::new(120, &now).unwrap();
        assert!(d.expired(&clock(121, 51)));
        assert!(!d.expired(&clock(15, 69)));
        assert!(d.expired(&clock(15, 70)));
        let reboot = Clock {
            boot: Some("boot-2".into()),
            ..clock(10, 1)
        };
        assert!(!d.expired(&reboot));
        assert!(d.expired(&Clock {
            uptime: Some(21),
            ..reboot
        }));
    }

    #[test]
    fn missing_boot_id_does_not_stop_expiry() {
        let mut rules = Rules::default();
        let (target, nets) = parse_target("192.0.2.1").unwrap();
        rules.add(&target, &nets, 120, &clock(100, 50)).unwrap();
        let missing = Clock {
            boot: None,
            ..clock(101, 51)
        };
        assert!(Deadline::new(121, &missing).is_err());
        assert!(!rules.needs_expiry_check(&missing));
        assert!(!rules.expire(&missing));
        for now in [
            Clock {
                wall: 120,
                boot: None,
                uptime: None,
            },
            Clock {
                boot: None,
                ..clock(80, 70)
            },
        ] {
            let mut restored = rules.clone();
            assert!(restored.needs_expiry_check(&now));
            assert!(restored.expire(&now));
            assert!(restored.0.is_empty());
        }
    }

    #[test]
    fn smaller_boot_clock_rebases_without_extending_remaining_time() {
        let mut rules = Rules::default();
        let (target, nets) = parse_target("192.0.2.1").unwrap();
        rules.add(&target, &nets, 120, &clock(100, 50)).unwrap();
        rules.observe_elapsed(&clock(110, 60));
        // 仍大于开始时的 50 秒，但已比上次读数小，两种时钟同时回退。
        let reset = clock(90, 55);
        assert!(rules.needs_expiry_check(&reset));
        assert!(rules.expire(&reset));
        assert!(!rules.expire(&clock(91, 64)));
        assert!(rules.expire(&clock(92, 65)));
        assert!(rules.0.is_empty());
    }

    #[test]
    fn repeated_errors_are_logged_at_most_every_ten_minutes() {
        let mut last = None;
        let start = Instant::now();
        assert!(should_log(&mut last, "a", start));
        assert!(!should_log(
            &mut last,
            "a",
            start + Duration::from_secs(599)
        ));
        assert!(should_log(&mut last, "a", start + Duration::from_secs(600)));
        assert!(should_log(&mut last, "b", start + Duration::from_secs(601)));
        assert!(!should_log(
            &mut last,
            "b",
            start + Duration::from_secs(602)
        ));
    }

    #[test]
    fn renewal_never_shortens_or_restarts_identical_lease() {
        let mut rules = Rules::default();
        let (target, nets) = parse_target("192.0.2.1").unwrap();
        rules.add(&target, &nets, 120, &clock(100, 50)).unwrap();
        rules.add(&target, &nets, 110, &clock(101, 51)).unwrap();
        rules.add(&target, &nets, 130, &clock(102, 52)).unwrap();
        rules.add(&target, &nets, 130, &clock(80, 60)).unwrap();
        assert!(!rules.expire(&clock(121, 79)));
        assert!(rules.expire(&clock(90, 80)));
        assert!(rules.0.is_empty());
    }

    #[test]
    fn permanent_wins_in_both_orders() {
        let mut rules = Rules::default();
        let (target, nets) = parse_target("192.0.2.1").unwrap();
        let now = clock(100, 50);
        rules.add(&target, &nets, 120, &now).unwrap();
        rules.add(&target, &nets, 0, &now).unwrap();
        let err = rules.add(&target, &nets, 130, &now).unwrap_err();
        assert!(err.starts_with("already_blocked:"));
        assert!(!rules.expire(&clock(150, 100)));
        assert!(rules.permanent(&target) && !rules.permanent("192.0.2.2"));
    }

    #[test]
    fn snapshot_filters_before_restore_and_keeps_every_owner() {
        let mut rules = Rules::default();
        let (cidr, wide) = parse_target("192.0.2.0/24").unwrap();
        let (ip, one) = parse_target("192.0.2.1").unwrap();
        let now = clock(100, 50);
        for i in 0..16 {
            rules
                .add(&format!("shared-{i}.example.com"), &one, 120, &now)
                .unwrap();
        }
        rules.add(&ip, &one, 0, &now).unwrap();
        rules.add(&cidr, &wide, 110, &now).unwrap();
        let snapshot = rules.snapshot().unwrap();
        let (header, script) = snapshot.split_once('\n').unwrap();
        assert!(!script.contains(&cidr) && !script.contains("shared-"));
        assert!(script.contains(&ip));
        let mut restored: Rules =
            serde_json::from_str(header.strip_prefix(HEADER).unwrap()).unwrap();
        assert!(restored.expire(&clock(110, 60)));
        assert_eq!(restored.0.len(), 17);
        assert!(!restored.elements(false).unwrap().contains(&cidr));
        assert!(restored.expire(&clock(120, 70)));
        assert_eq!(restored.0.len(), 1);
        assert!(restored.elements(false).unwrap().contains(&ip));
        restored.0.remove(&ip);
        assert!(!restored.snapshot().unwrap().contains("elements"));
    }
}
