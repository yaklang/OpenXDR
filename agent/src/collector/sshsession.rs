//! SSH 登录会话归属（Linux）：把 sshd 认证成功时的登录事实（用户、来源地址、公钥指纹）
//! 挂到这次登录之后拉起的每个进程上，server 据此认「可信自动化来源」。
//!
//! 关联靠内核的审计会话号（/proc/<pid>/sessionid）：sshd 打开 PAM 会话时 pam_loginuid
//! 写 loginuid，内核随之分配一个本次开机内单调递增、不复用的会话号，之后整个会话的进程
//! （包括 setsid、nohup、sudo 拉起的）都继承它。非 root 改不了；root 重写 loginuid 也只会
//! 拿到一个新号，挤不进已有会话。会话号与登录事实之间的桥是 sshd 特权监控进程的 pid：
//! 认证日志由它写出（journald 记下的 _PID/_UID/_COMM 是内核凭据，客户端伪造不了），
//! 会话打开后它的会话号就是整个会话的会话号。journalctl -f 收到新日志要晚约 250ms，
//! `ssh 主机 命令` 这样的短会话那时已经结束、监控进程读不到了，所以首次见到会话时就先记下它的监控进程，
//! 再按时间先后（启动、写日志、开会话）核对，pid 换过主人的不认。
//!
//! 认不出就不标：没有 pam_loginuid（会话号一直未设置）、容器里的 sshd（宿主机读不到
//! 容器的 journal，非特权容器也没有审计会话号）、日志晚于会话首个进程到达，都只是不打标，
//! 告警照常——失败方向是多告警，不是漏告警。

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;

/// 内核表示「未设置」的会话号
const UNSET: u32 = u32::MAX;
/// 认证成功后等 PAM 会话打开的时限；过了还没对上，多半是这台机器没有 pam_loginuid
const PENDING_TTL: Duration = Duration::from_secs(60);
/// netlink/eBPF 捕获 sshd 子进程往往比 journalctl -f 收到 Accepted 日志早 150~500ms（实测冷启动/落盘合并可达 700ms）；
/// 确认由 sshd 拉起的新会话，从首次见到会话号起最多等这么久。会话里的进程共用这个截止时刻，不各等各的
const JOURNAL_WAIT: Duration = Duration::from_secs(1);
const JOURNAL_WAIT_STEP: Duration = Duration::from_millis(20);
/// 记下的监控进程保留多久（微秒），只为等晚到的日志
const MONITOR_TTL: u64 = 5_000_000;
/// 异步采集同时等日志的进程上限，约够三十来个 `ssh 主机 命令` 一起进来。等待的只是在睡，不占 eBPF 的富化名额；
/// 超出的不等，当场按认不出处理
const MAX_WAITERS: usize = 256;
/// 记住的会话上限。会话号单调递增，超限时丢最早的
const MAX_SESSIONS: usize = 4096;
const MAX_PENDING: usize = 1024;

/// 一次 SSH 登录的事实，全部取自 sshd 自己写的认证日志
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Login {
    pub user: String,
    pub src_ip: String,
    pub src_port: Option<u16>,
    /// publickey / password / keyboard-interactive/pam ……
    pub method: String,
    /// 只有 publickey 认证才有：ED25519、RSA、ED25519-CERT ……
    pub key_type: Option<String>,
    /// SHA256:<base64>，与 ssh-keygen -lf 的输出同一写法
    pub key_fp: Option<String>,
}

impl Login {
    /// 事件体里的 login_session 对象。session 为空时（认证事件本身）不写 uid
    pub fn to_json(&self, session: Option<u32>) -> serde_json::Value {
        let mut v = serde_json::json!({
            "user": self.user,
            "src_ip": self.src_ip,
            "auth_method": self.method,
        });
        if let Some(s) = session {
            v["uid"] = s.to_string().into();
        }
        if let Some(p) = self.src_port {
            v["src_port"] = p.into();
        }
        if let Some(t) = &self.key_type {
            v["key_type"] = t.as_str().into();
        }
        if let Some(fp) = &self.key_fp {
            v["key_fp"] = fp.as_str().into();
        }
        v
    }
}

/// 已对上会话号的登录：进程事件里原样带出去的 login_session 对象，绑定时算好
pub type Bound = Arc<serde_json::Value>;

/// 进程在 /proc 里的两个事实：审计会话号与启动时刻（stat 第 22 列，开机后的时钟滴答数）。
/// 启动时刻用来认出 pid 复用——监控进程退出后 pid 被别的进程占了，不能把那个进程的会话认成这次登录
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Proc {
    pub session: u32,
    pub start: u64,
}

/// 首次见到会话时记下的监控进程，日志到时它可能已经退出
struct Monitor {
    proc: Proc,
    /// 开机以来的微秒数
    at: u64,
}

struct Pending {
    login: Login,
    start: u64,
    at: Instant,
}

#[derive(Clone, Copy)]
struct Wait {
    until: Instant,
    /// 会话是不是 sshd 拉起的，查出来后同会话的进程直接用；None 是还没查出来
    sshd: Option<bool>,
}

#[derive(Default)]
struct State {
    /// 认证成功、会话号还没对上的 sshd 监控进程
    pending: HashMap<u32, Pending>,
    /// 会话号已知、还没等到认证日志的 sshd 监控进程，按 pid 记
    monitors: HashMap<u32, Monitor>,
    sessions: BTreeMap<u32, Bound>,
    /// 见过、还没对上登录的会话号等到什么时候
    waits: BTreeMap<u32, Wait>,
    /// 等待中的进程上次核对监控进程的时刻：同时等的再多，每一步也只读一遍 /proc
    polled: Option<Instant>,
}

impl State {
    fn accepted(&mut self, pid: u32, start: u64, login: Login, now: Instant) {
        self.pending
            .retain(|_, p| now.duration_since(p.at) < PENDING_TTL);
        if self.pending.len() >= MAX_PENDING {
            return;
        }
        self.pending.insert(
            pid,
            Pending {
                login,
                start,
                at: now,
            },
        );
        // 新到的登录，下一个等待的进程必须查，不受节流
        self.polled = None;
    }

    fn bind(&mut self, session: u32, login: &Login) {
        self.sessions
            .insert(session, Arc::new(login.to_json(Some(session))));
        while self.sessions.len() > MAX_SESSIONS {
            self.sessions.pop_first();
        }
    }

    /// 记下会话的监控进程，at 是确认它活着之前的时刻；它的认证日志已经先到的，当场对上
    fn monitor(&mut self, pid: u32, proc: Proc, at: u64) {
        if self.sessions.contains_key(&proc.session) {
            return;
        }
        if self
            .pending
            .get(&pid)
            .is_some_and(|p| p.start == proc.start)
            && let Some(p) = self.pending.remove(&pid)
        {
            self.bind(proc.session, &p.login);
            return;
        }
        self.monitors
            .retain(|_, m| at.saturating_sub(m.at) < MONITOR_TTL);
        if self.monitors.len() < MAX_PENDING || self.monitors.contains_key(&pid) {
            self.monitors.insert(pid, Monitor { proc, at });
        }
    }

    /// pid 在 logged 写下认证日志，是不是记下过的监控进程写的，是就返回它的会话。sshd 总是先启动、再写日志、
    /// 后开会话：日志早于它启动的是上一个用这个 pid 的进程写的，晚于记录的是下一个写的，都不能认
    fn monitored(&mut self, pid: u32, logged: u64) -> Option<u32> {
        let m = self.monitors.get(&pid)?;
        let session = m.proc.session;
        if logged < m.proc.start || logged > m.at || self.sessions.contains_key(&session) {
            return None;
        }
        self.monitors.remove(&pid);
        Some(session)
    }

    /// 会话号 session 对应的登录。没见过的会话号顺手把等待中的监控进程都对一遍
    fn of(
        &mut self,
        session: u32,
        read: &dyn Fn(u32) -> Option<Proc>,
        now: Instant,
    ) -> Option<Bound> {
        if session == UNSET {
            return None;
        }
        if let Some(b) = self.sessions.get(&session) {
            return Some(b.clone());
        }
        let mut done = Vec::new();
        let mut found = Vec::new();
        for (&pid, p) in &self.pending {
            let fresh = now.duration_since(p.at) < PENDING_TTL;
            match read(pid) {
                // 同一个进程（启动时刻没变）且 PAM 会话已打开：登录与会话号对上了
                Some(proc) if proc.start == p.start && proc.session != UNSET => {
                    found.push((proc.session, p.login.clone()));
                    done.push(pid);
                }
                // 还在等 PAM 会话打开
                Some(proc) if proc.start == p.start && fresh => {}
                // 进程没了、pid 被复用、等太久：放弃这次登录
                _ => done.push(pid),
            }
        }
        for pid in done {
            self.pending.remove(&pid);
        }
        for (session, login) in found {
            self.bind(session, &login);
        }
        self.sessions.get(&session).cloned()
    }

    /// 会话号的等待状态，头一次见到时从 seen 起算截止时刻
    fn wait(&mut self, session: u32, seen: Instant) -> Wait {
        let wait = *self.waits.entry(session).or_insert(Wait {
            until: seen + JOURNAL_WAIT,
            sshd: None,
        });
        while self.waits.len() > MAX_SESSIONS {
            self.waits.pop_first();
        }
        wait
    }

    /// 记下祖先检查的结果。脱离了父进程的同会话进程会查成「不是」，不能盖掉已经确认的「是」
    fn set_sshd(&mut self, session: u32, sshd: bool) {
        if let Some(w) = self.waits.get_mut(&session) {
            w.sshd = Some(sshd || w.sshd == Some(true));
        }
    }
}

enum Lookup {
    /// 已得到确定结论（命中某次登录，或确认不属于认得的登录）
    Done(Option<Bound>),
    /// sshd 拉起的会话，日志还没到：等到这个时刻为止
    Wait(Instant),
}

pub(super) struct Tracker {
    state: Mutex<State>,
    waiters: Semaphore,
    read: fn(u32) -> Option<Proc>,
}

impl Tracker {
    pub(super) fn new(read: fn(u32) -> Option<Proc>) -> Self {
        Self {
            state: Default::default(),
            waiters: Semaphore::new(MAX_WAITERS),
            read,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn accepted(&self, pid: u32, login: Login, logged: u64) {
        // 日志写完才启动的，是复用了这个 pid 的别的进程
        let proc = (self.read)(pid).filter(|p| p.start <= logged);
        let mut st = self.lock();
        if let Some(session) = st.monitored(pid, logged) {
            st.bind(session, &login);
        } else if let Some(proc) = proc {
            st.accepted(pid, proc.start, login, Instant::now());
        }
    }

    /// 登记进程时调用：会话还没查过来历的，趁进程都在，查祖先里有没有 sshd，并记下其中会话号相同的监控进程
    /// （监听进程的会话号不同，不会记进来）。sshd_ancestors 返回 None 表示祖先链断了，留给后面的进程再查
    fn observe(
        &self,
        session: u32,
        seen: Instant,
        sshd_ancestors: impl FnOnce() -> Option<Vec<u32>>,
    ) {
        if session == UNSET {
            return;
        }
        {
            let st = self.lock();
            if st.sessions.contains_key(&session)
                || st.waits.get(&session).is_some_and(|w| w.sshd.is_some())
            {
                return;
            }
        }
        let at = boot_us();
        let Some(sshd) = sshd_ancestors() else { return };
        let procs: Vec<_> = sshd
            .iter()
            .filter_map(|&pid| Some((pid, (self.read)(pid)?)))
            .filter(|(_, p)| p.session == session)
            .collect();
        let mut st = self.lock();
        st.wait(session, seen);
        st.set_sshd(session, !sshd.is_empty());
        for (pid, proc) in procs {
            st.monitor(pid, proc, at);
        }
    }

    /// 不等待地查一次。has_sshd 只在这个会话还没查出结果时调用，返回 None 表示祖先链断了、说不准：
    /// 本进程不等，也不替同会话的其他进程下结论
    fn lookup(
        &self,
        session: u32,
        seen: Instant,
        has_sshd: impl FnOnce() -> Option<bool>,
    ) -> Lookup {
        if session == UNSET {
            return Lookup::Done(None);
        }
        let wait = {
            let mut st = self.lock();
            let now = Instant::now();
            if let Some(b) = st.of(session, &self.read, now) {
                return Lookup::Done(Some(b));
            }
            let wait = st.wait(session, seen);
            if now >= wait.until {
                return Lookup::Done(None);
            }
            wait
        };
        // 释放状态锁后再遍历 /proc 祖先链，避免持锁阻塞其他线程
        let sshd = wait.sshd.or_else(|| {
            let found = has_sshd()?;
            self.lock().set_sshd(session, found);
            Some(found)
        });
        match sshd {
            Some(true) => Lookup::Wait(wait.until),
            _ => Lookup::Done(None),
        }
    }

    /// 等待中的一步。刚有别的进程查过就只看结果；到了截止时刻是最后一次机会，总要自己查一遍
    fn poll(&self, session: u32, until: Instant) -> Option<Bound> {
        let mut st = self.lock();
        let now = Instant::now();
        if now < until
            && st
                .polled
                .is_some_and(|at| now.duration_since(at) < JOURNAL_WAIT_STEP)
        {
            return st.sessions.get(&session).cloned();
        }
        st.polled = Some(now);
        st.of(session, &self.read, now)
    }

    pub(super) fn wait(
        &self,
        session: u32,
        seen: Instant,
        has_sshd: impl FnOnce() -> Option<bool>,
    ) -> Option<Bound> {
        let until = match self.lookup(session, seen, has_sshd) {
            Lookup::Done(b) => return b,
            Lookup::Wait(until) => until,
        };
        while let Some(step) = next_step(until) {
            std::thread::sleep(step);
            if let Some(b) = self.poll(session, until) {
                return Some(b);
            }
        }
        None
    }

    async fn wait_async(
        &self,
        session: u32,
        seen: Instant,
        has_sshd: impl FnOnce() -> Option<bool>,
    ) -> Option<Bound> {
        let until = match self.lookup(session, seen, has_sshd) {
            Lookup::Done(b) => return b,
            Lookup::Wait(until) => until,
        };
        // 名额随 _permit 归还，任务中途被撤也一样
        let _permit = self.waiters.try_acquire().ok()?;
        while let Some(step) = next_step(until) {
            tokio::time::sleep(step).await;
            if let Some(b) = self.poll(session, until) {
                return Some(b);
            }
        }
        None
    }
}

/// 离截止还有多久，每次最多睡一步；到点返回 None
fn next_step(until: Instant) -> Option<Duration> {
    let left = until.saturating_duration_since(Instant::now());
    (!left.is_zero()).then(|| left.min(JOURNAL_WAIT_STEP))
}

fn tracker() -> &'static Tracker {
    static TRACKER: OnceLock<Tracker> = OnceLock::new();
    TRACKER.get_or_init(|| Tracker::new(read_proc))
}

/// 认证采集调用：sshd 监控进程 pid 写下了一条认证成功日志。
/// 调用方须已核对日志确实出自 root 身份的 sshd（journald 的 _UID/_COMM）。logged 是写日志的时刻，开机以来的微秒数
pub fn accepted(pid: u32, login: Login, logged: u64) {
    tracker().accepted(pid, login, logged);
}

fn clock_us(id: libc::clockid_t) -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: t 是合法的可写 timespec
    unsafe { libc::clock_gettime(id, &mut t) };
    t.tv_sec as u64 * 1_000_000 + t.tv_nsec as u64 / 1000
}

/// 开机以来的微秒数，含休眠，与 /proc/<pid>/stat 的启动时刻同一个钟
pub fn boot_us() -> u64 {
    clock_us(libc::CLOCK_BOOTTIME)
}

/// journald 的单调时钟时刻换算成 boot_us 的钟
pub fn boot_us_of(monotonic: u64) -> u64 {
    monotonic + boot_us().saturating_sub(clock_us(libc::CLOCK_MONOTONIC))
}

/// 进程的会话号与读到它的时刻
#[derive(Clone, Copy)]
pub struct Seen {
    /// None 表示读的时候进程已退场
    session: Option<u32>,
    at: Instant,
}

#[cfg(all(test, feature = "ebpf"))]
impl Seen {
    pub fn fake(session: u32) -> Self {
        Self {
            session: Some(session),
            at: Instant::now(),
        }
    }
}

/// 登记进程时先读下会话号，只读一个 /proc 小文件：短命进程等到算完哈希再读，多半已经退场。
/// 会话头一次出现时顺带记下它的 sshd 监控进程，之后同会话的进程不再查
pub fn seen(pid: u32) -> Seen {
    let seen = Seen {
        session: read_session(pid),
        at: Instant::now(),
    };
    if let Some(session) = seen.session {
        tracker().observe(session, seen.at, || sshd_ancestors(pid, None));
    }
    seen
}

/// 进程采集调用（同步版，供独立 OS 线程如 netlink / fswatch 在不持 ProcessRegistry 锁时调用）：
/// 外层 None 表示读不到这个进程（已退场），调用方可以退回父进程的归属；
/// Some(None) 表示读到了、但不属于任何认得的登录
pub fn of(pid: u32, ppid: Option<u32>) -> Option<Option<Bound>> {
    let seen = seen(pid);
    Some(tracker().wait(seen.session?, seen.at, || has_sshd_ancestor(pid, ppid)))
}

/// 进程采集调用（异步版，供 Tokio 异步采集任务如 eBPF / poll 在不持 ProcessRegistry 锁时调用）：
/// 等待 journald 日志时使用 tokio::time::sleep，绝不阻塞 Tokio worker 线程。
/// 会话号取自 seen，进程这时已退场也照样等得到归属
pub async fn of_async(seen: Seen, pid: u32, ppid: Option<u32>) -> Option<Option<Bound>> {
    let found = tracker()
        .wait_async(seen.session?, seen.at, || has_sshd_ancestor(pid, ppid))
        .await;
    Some(found)
}

fn read_session(pid: u32) -> Option<u32> {
    std::fs::read_to_string(format!("/proc/{pid}/sessionid"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// 只认 root 进程：监控进程一直是 root，普通用户把自己的进程改名成 sshd 也混不进来
fn read_proc(pid: u32) -> Option<Proc> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    if !is_root(&status) {
        return None;
    }
    // SAFETY: sysconf 无指针参数
    let hz = u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) }).ok()?;
    Some(Proc {
        session: read_session(pid)?,
        start: start_time(&stat)? * 1_000_000 / hz.max(1),
    })
}

/// 真实与有效用户都是 root：普通用户运行 setuid 程序时真实用户仍是自己
fn is_root(status: &str) -> bool {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .is_some_and(|l| l.split_whitespace().take(2).eq(["0", "0"]))
}

/// /proc/<pid>/stat 的进程名（括号内）与父进程号（右括号后第 2 列）
fn comm_and_ppid(stat: &str) -> Option<(&str, u32)> {
    let (_, rest) = stat.split_once('(')?;
    let (comm, after) = rest.rsplit_once(')')?;
    let ppid = after.split_whitespace().nth(1)?.parse().ok()?;
    Some((comm, ppid))
}

/// 祖先里有没有 sshd。None 表示祖先链断了，说不准
fn has_sshd_ancestor(pid: u32, fallback_ppid: Option<u32>) -> Option<bool> {
    sshd_ancestors(pid, fallback_ppid).map(|found| !found.is_empty())
}

/// 往上最多 6 级找 sshd 或 sshd-session，返回紧挨着的一串：普通用户的会话是用户子进程、监控进程、监听进程。
/// 进程已退场时从 fallback_ppid 接着追；找到之前链就断了返回 None
fn sshd_ancestors(pid: u32, fallback_ppid: Option<u32>) -> Option<Vec<u32>> {
    let mut found = Vec::new();
    let mut cur = pid;
    let mut fallback = fallback_ppid;
    for _ in 0..6 {
        if cur <= 1 {
            break;
        }
        let stat = std::fs::read_to_string(format!("/proc/{cur}/stat")).ok();
        match stat.as_deref().and_then(comm_and_ppid) {
            Some(("sshd" | "sshd-session", next)) => {
                found.push(cur);
                cur = next;
            }
            _ if !found.is_empty() => break,
            Some((_, next)) => cur = next,
            None => cur = fallback.take()?,
        }
    }
    Some(found)
}

/// /proc/<pid>/stat 的第 22 列。第 2 列是带括号的进程名，可能含空格与括号，从最后一个 ')' 之后数
fn start_time(stat: &str) -> Option<u64> {
    stat.rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(19)?
        .parse()
        .ok()
}

/// 解析 sshd 的认证成功日志：`Accepted <method> for <user> from <ip> port <n> ssh2[: <type> <fp>…]`。
/// 用户名由对端控制，从右边切 " from "；指纹只认 publickey 认证（hostbased 的是客户端主机密钥，不是操作者的）
pub fn parse_accepted(msg: &str) -> Option<Login> {
    let rest = msg.strip_prefix("Accepted ")?;
    let (method, rest) = rest.split_once(" for ")?;
    let (user, rest) = rest.rsplit_once(" from ")?;
    let (ip, rest) = rest.split_once(" port ")?;
    let mut words = rest.split_whitespace();
    let src_port = words.next().and_then(|p| p.parse().ok());
    let (mut key_type, mut key_fp) = (None, None);
    if method == "publickey" && words.next() == Some("ssh2:") {
        let t = words.next();
        let fp = words.next().filter(|fp| valid_fp(fp));
        if let (Some(t), Some(fp)) = (t, fp) {
            key_type = Some(t.to_string());
            key_fp = Some(fp.to_string());
        }
    }
    if method.is_empty() || method.contains(' ') || ip.is_empty() || ip.contains(' ') {
        return None;
    }
    Some(Login {
        user: user.to_string(),
        src_ip: ip.to_string(),
        src_port,
        method: method.to_string(),
        key_type,
        key_fp,
    })
}

/// SHA256 指纹：前缀加 43 个无填充 base64 字符
fn valid_fp(fp: &str) -> bool {
    fp.strip_prefix("SHA256:").is_some_and(|b| {
        b.len() == 43
            && b.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const FP: &str = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";

    fn login() -> Login {
        parse_accepted(&format!(
            "Accepted publickey for root from 10.66.1.35 port 51234 ssh2: ED25519 {FP}"
        ))
        .unwrap()
    }

    #[test]
    fn parses_publickey_fingerprint() {
        let l = login();
        assert_eq!(l.user, "root");
        assert_eq!(l.src_ip, "10.66.1.35");
        assert_eq!(l.src_port, Some(51234));
        assert_eq!(l.method, "publickey");
        assert_eq!(l.key_type.as_deref(), Some("ED25519"));
        assert_eq!(l.key_fp.as_deref(), Some(FP));

        // 证书登录：指纹之后还跟着 ID / serial / CA，只取第一个
        let l = parse_accepted(&format!(
            "Accepted publickey for ops from 10.0.0.9 port 2222 ssh2: ED25519-CERT {FP} ID ops (serial 7) CA ED25519 SHA256:other"
        ))
        .unwrap();
        assert_eq!(l.key_type.as_deref(), Some("ED25519-CERT"));
        assert_eq!(l.key_fp.as_deref(), Some(FP));
    }

    #[test]
    fn non_publickey_has_no_fingerprint() {
        let l = parse_accepted("Accepted password for alice from 1.2.3.4 port 22 ssh2").unwrap();
        assert_eq!(l.method, "password");
        assert!(l.key_fp.is_none() && l.key_type.is_none());
        // hostbased 带的是客户端主机密钥，不是操作者的密钥
        let l = parse_accepted(&format!(
            "Accepted hostbased for bob from 1.2.3.4 port 22 ssh2: ED25519 {FP}"
        ))
        .unwrap();
        assert!(l.key_fp.is_none());
        // 指纹格式不对（截断、MD5）不认
        let l = parse_accepted(
            "Accepted publickey for root from 1.2.3.4 port 22 ssh2: RSA MD5:aa:bb:cc",
        )
        .unwrap();
        assert!(l.key_fp.is_none());
        assert!(parse_accepted("Failed password for root from 1.2.3.4 port 22 ssh2").is_none());
    }

    /// 用户名是对端给的：塞进去的假来源与假指纹都不能生效
    #[test]
    fn user_cannot_spoof_source_or_key() {
        let l = parse_accepted(&format!(
            "Accepted publickey for x from 6.6.6.6 port 1 ssh2: ED25519 {FP} from 1.2.3.4 port 5 ssh2: RSA SHA256:{}",
            "A".repeat(43)
        ))
        .unwrap();
        assert_eq!(l.src_ip, "1.2.3.4");
        assert_eq!(l.key_type.as_deref(), Some("RSA"));
        assert_ne!(l.key_fp.as_deref(), Some(FP));
    }

    #[test]
    fn stat_start_time_survives_odd_names() {
        let stat =
            "4242 (a) b (c) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000 10";
        assert_eq!(start_time(stat), Some(987654));
        assert_eq!(comm_and_ppid(stat), Some(("a) b (c", 1)));
        assert_eq!(
            comm_and_ppid("999 (sshd-session) S 888 999 999 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 123"),
            Some(("sshd-session", 888))
        );
        assert_eq!(start_time("garbage"), None);
        assert_eq!(comm_and_ppid("garbage"), None);
    }

    /// 假的 /proc：监控进程 N 打开的就是会话 N
    fn opened(pid: u32) -> Option<Proc> {
        Some(Proc {
            session: pid,
            start: 1,
        })
    }

    fn never() -> Option<bool> {
        panic!("已有结论的会话不应再查祖先链")
    }

    /// 等在 t 上的一个进程；checks 累计查了几次祖先链
    fn waiting(
        t: &Arc<Tracker>,
        session: u32,
        checks: &Arc<AtomicUsize>,
    ) -> tokio::task::JoinHandle<Option<Bound>> {
        let (t, checks, seen) = (t.clone(), checks.clone(), Instant::now());
        tokio::spawn(async move {
            t.wait_async(session, seen, || {
                checks.fetch_add(1, Ordering::SeqCst);
                Some(true)
            })
            .await
        })
    }

    #[test]
    fn waits_are_bounded_and_keep_the_first_deadline() {
        let mut st = State::default();
        let t0 = Instant::now();
        assert!(st.wait(42, t0).until == t0 + JOURNAL_WAIT);
        let later = st.wait(42, t0 + JOURNAL_WAIT);
        assert!(later.until == t0 + JOURNAL_WAIT, "后来的进程不能续期");
        st.set_sshd(42, true);
        st.set_sshd(42, false);
        assert_eq!(st.wait(42, t0).sshd, Some(true), "确认过的不能被盖掉");
        for s in 0..(MAX_SESSIONS as u32 + 5) {
            st.wait(s, t0);
        }
        assert_eq!(st.waits.len(), MAX_SESSIONS);
        assert!(!st.waits.contains_key(&0));
    }

    /// 日志在等待中途到达：同会话先后来的进程都拿到归属，祖先链只查一次；别的会话不受影响
    #[tokio::test]
    async fn processes_of_a_session_wait_together() {
        let t = Arc::new(Tracker::new(opened));
        let checks = Arc::new(AtomicUsize::new(0));
        let start = Instant::now();
        let mut procs: Vec<_> = (0..12).map(|_| waiting(&t, 7, &checks)).collect();
        tokio::time::sleep(Duration::from_millis(100)).await;
        procs.push(waiting(&t, 7, &checks));

        // 不是 sshd 拉起的会话、已对上的会话都不用等
        let other = Instant::now();
        assert!(t.wait_async(8, other, || Some(false)).await.is_none());
        assert!(t.wait_async(8, other, never).await.is_none());
        t.accepted(9, login(), boot_us());
        assert!(t.wait_async(9, other, never).await.is_some());
        assert!(other.elapsed() < Duration::from_millis(100));

        t.accepted(7, login(), boot_us());
        for p in procs {
            assert_eq!(p.await.unwrap().expect("应等到归属")["uid"], "7");
        }
        assert!(start.elapsed() < JOURNAL_WAIT);
        assert_eq!(checks.load(Ordering::SeqCst), 1);
        assert_eq!(t.waiters.available_permits(), MAX_WAITERS);
    }

    /// 日志始终不来：后来的进程不续期，截止后来的当场返回；同步路径挨个排队也不超过同一个上限
    #[tokio::test]
    async fn waiting_stops_at_the_session_deadline() {
        let slack = Duration::from_millis(400);
        let t = Arc::new(Tracker::new(opened));
        let checks = Arc::new(AtomicUsize::new(0));
        let start = Instant::now();
        let first = waiting(&t, 7, &checks);
        tokio::time::sleep(JOURNAL_WAIT / 2).await;
        let second = waiting(&t, 7, &checks);
        assert!(first.await.unwrap().is_none() && second.await.unwrap().is_none());
        assert!((JOURNAL_WAIT..JOURNAL_WAIT + slack).contains(&start.elapsed()));
        let late = Instant::now();
        assert!(t.wait_async(7, late, never).await.is_none());
        assert!(late.elapsed() < Duration::from_millis(100));

        let start = Instant::now();
        for _ in 0..5 {
            assert!(t.wait(6, Instant::now(), || Some(true)).is_none());
        }
        assert!(start.elapsed() < JOURNAL_WAIT + slack);
    }

    /// 节流不能漏掉刚到的日志：新登录登记后下一步必查；会话号在节流期间才打开的，截止那一步也要查到
    #[test]
    fn throttling_never_hides_a_new_login() {
        static OPENED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
        let t = Tracker::new(|pid| {
            let session = if OPENED.load(Ordering::SeqCst) {
                pid
            } else {
                UNSET
            };
            Some(Proc { session, start: 1 })
        });
        let far = Instant::now() + Duration::from_secs(60);
        // 把上次核对的时刻放到将来，节流一直有效，不受机器快慢影响
        let throttle = || t.lock().polled = Some(far);
        throttle();
        t.accepted(7, login(), boot_us());
        assert!(t.poll(7, far).is_some(), "新登录后的一步不受节流");

        OPENED.store(false, Ordering::SeqCst);
        t.accepted(8, login(), boot_us());
        assert!(t.poll(8, far).is_none(), "PAM 会话还没打开");
        OPENED.store(true, Ordering::SeqCst);
        throttle();
        assert!(t.poll(8, far).is_none(), "节流期间只看已有结果");
        assert!(t.poll(8, Instant::now()).is_some(), "最后一步不受节流");
    }

    /// 名额满了当场返回；等待的任务被撤，名额照样归还
    #[tokio::test]
    async fn waiters_are_capped_and_released_on_cancel() {
        let t = Arc::new(Tracker::new(opened));
        let checks = Arc::new(AtomicUsize::new(0));
        let procs: Vec<_> = (0..MAX_WAITERS).map(|_| waiting(&t, 7, &checks)).collect();
        while t.waiters.available_permits() > 0 {
            assert!(procs.iter().all(|p| !p.is_finished()), "没等占满就超时了");
            tokio::task::yield_now().await;
        }
        let over = Instant::now();
        assert!(t.wait_async(7, over, never).await.is_none());
        assert!(t.wait_async(6, over, || Some(true)).await.is_none());
        assert!(over.elapsed() < Duration::from_millis(100));
        for p in procs {
            p.abort();
            assert!(p.await.unwrap_err().is_cancelled());
        }
        assert_eq!(t.waiters.available_permits(), MAX_WAITERS);
        // 名额回来了，同一会话接着等得到
        let again = waiting(&t, 7, &checks);
        tokio::time::sleep(JOURNAL_WAIT_STEP).await;
        t.accepted(7, login(), boot_us());
        assert!(again.await.unwrap().is_some());
    }

    /// 进程登记后就退场：祖先从父进程追起，仍等得到归属。链断了说不准时不替同会话的进程下结论
    #[tokio::test]
    async fn exited_process_still_gets_its_login() {
        let gone = 0x7fff_fff0;
        let mut sshd = std::process::Command::new("sh")
            .args(["-c", "printf sshd > /proc/$$/comm; read x"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let comm = format!("/proc/{}/comm", sshd.id());
        while std::fs::read_to_string(&comm).unwrap().trim() != "sshd" {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let t = Tracker::new(opened);
        let seen = Instant::now();
        assert!(
            t.wait_async(7, seen, || has_sshd_ancestor(gone, None))
                .await
                .is_none()
        );
        let (found, ()) = tokio::join!(
            t.wait_async(7, seen, || has_sshd_ancestor(gone, Some(sshd.id()))),
            async {
                tokio::time::sleep(Duration::from_millis(60)).await;
                t.accepted(7, login(), boot_us());
            }
        );
        let _ = sshd.kill();
        let _ = sshd.wait();
        assert_eq!(found.expect("应等到归属")["uid"], "7");
        assert_eq!(has_sshd_ancestor(gone, Some(gone - 1)), None);
        assert_eq!(has_sshd_ancestor(1, None), Some(false));
    }

    /// 会话号在 PAM 会话打开后才设置：认证日志先到，进程事件到达时再对上
    #[test]
    fn binds_session_after_pam_opens() {
        let mut st = State::default();
        let t0 = Instant::now();
        st.accepted(100, 555, login(), t0);
        // PAM 还没打开：监控进程的会话号未设置
        let unset = |_| {
            Some(Proc {
                session: UNSET,
                start: 555,
            })
        };
        assert!(st.of(7, &unset, t0).is_none());
        assert_eq!(st.pending.len(), 1, "还在等，不能丢");
        let opened = |pid| {
            (pid == 100).then_some(Proc {
                session: 7,
                start: 555,
            })
        };
        let b = st.of(7, &opened, t0).expect("应对上会话 7");
        assert_eq!(b["uid"], "7");
        assert_eq!(b["key_fp"], FP);
        assert!(st.pending.is_empty());
        // 之后不再读 /proc
        let never = |_| -> Option<Proc> { panic!("已绑定的会话不应再读 /proc") };
        assert!(st.of(7, &never, t0).is_some());
        // 别的会话（没登记的登录）认不出
        assert!(st.of(8, &|_| None, t0).is_none());
        // 未设置的会话号永远不认
        assert!(st.of(UNSET, &never, t0).is_none());
    }

    /// `ssh 主机 命令`：日志到时监控进程已经退出，靠首次见到会话时的记录对上；等待中的进程不用等到截止
    #[tokio::test]
    async fn short_session_is_bound_after_its_monitor_exits() {
        static ALIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
        // 100 是监控进程，200 是监听进程
        let t = Arc::new(Tracker::new(|pid| {
            ALIVE.load(Ordering::SeqCst).then_some(Proc {
                session: if pid == 100 { 7 } else { UNSET },
                start: 1,
            })
        }));
        let start = Instant::now();
        let logged = boot_us();
        t.observe(7, start, || Some(vec![100, 200]));
        t.observe(7, start, || panic!("查过来历的会话不应再查"));
        assert_eq!(t.lock().monitors.len(), 1, "监听进程不能记进来");
        ALIVE.store(false, Ordering::SeqCst);
        let (found, ()) = tokio::join!(t.wait_async(7, start, never), async {
            tokio::time::sleep(Duration::from_millis(60)).await;
            t.accepted(200, login(), logged);
            t.accepted(100, login(), logged);
        });
        assert_eq!(found.expect("应对上会话 7")["uid"], "7");
        assert!(start.elapsed() < JOURNAL_WAIT);
        assert_eq!(t.lock().sessions.len(), 1);
    }

    /// 日志先到、会话后出现：记下监控进程时当场对上，不依赖它之后还在不在
    #[test]
    fn login_before_session_is_bound_on_first_sight() {
        let t = Tracker::new(opened);
        t.accepted(7, login(), boot_us());
        t.observe(7, Instant::now(), || Some(vec![7]));
        let st = t.lock();
        assert!(st.sessions.contains_key(&7) && st.pending.is_empty() && st.monitors.is_empty());
    }

    /// 祖先链断了不下结论，同会话后来的进程接着查；不是 sshd 拉起的会话什么都不记
    #[test]
    fn observing_is_retried_until_conclusive() {
        let t = Tracker::new(opened);
        t.observe(7, Instant::now(), || None);
        t.observe(7, Instant::now(), || Some(vec![7]));
        t.observe(8, Instant::now(), || Some(vec![]));
        t.observe(UNSET, Instant::now(), || panic!("未设置的会话号不查"));
        let st = t.lock();
        assert_eq!(st.monitors.len(), 1);
        assert_eq!(st.waits[&8].sshd, Some(false));
    }

    /// 日志必须写在监控进程启动之后、会话出现之前；pid 前后换过主人的都不认
    #[test]
    fn monitor_only_matches_its_own_login() {
        let m = |session| Proc {
            session,
            start: 1_000,
        };
        let mut st = State::default();
        st.monitor(100, m(7), 2_000);
        assert_eq!(st.monitored(100, 999), None, "上一个用这个 pid 的进程写的");
        assert_eq!(
            st.monitored(100, 2_001),
            None,
            "下一个用这个 pid 的进程写的"
        );
        assert_eq!(st.monitored(101, 1_500), None);
        assert_eq!(st.monitored(100, 1_500), Some(7));
        assert_eq!(st.monitored(100, 1_500), None, "只认一次");
        st.monitor(100, m(7), 2_000);
        st.bind(7, &login());
        assert_eq!(st.monitored(100, 1_500), None, "已对上的会话不改");
        st.monitors.clear();
        st.monitor(100, m(7), 2_000);
        assert!(st.monitors.is_empty(), "已对上的会话不再记");

        for pid in 0..(MAX_PENDING as u32 + 5) {
            st.monitor(pid, m(pid + 10), 2_000);
        }
        assert_eq!(st.monitors.len(), MAX_PENDING);
        st.monitor(3, m(9_999), 3_000);
        assert_eq!(
            st.monitored(3, 2_500),
            Some(9_999),
            "满了也要更新同一个 pid"
        );
        st.monitor(1, m(9_998), 2_000 + MONITOR_TTL);
        assert_eq!(st.monitors.len(), 1, "过期的清掉");
    }

    /// 旧会话没等到登录就断开，它的 pid 又被另一次短登录用过：新登录不能标到旧会话上
    #[test]
    fn reused_monitor_pid_does_not_leak_a_login() {
        static ALIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
        let t = Tracker::new(|_| {
            ALIVE.load(Ordering::SeqCst).then_some(Proc {
                session: 7,
                start: 1,
            })
        });
        t.observe(7, Instant::now(), || Some(vec![100]));
        ALIVE.store(false, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(2));
        t.accepted(100, login(), boot_us());
        assert!(t.lock().sessions.is_empty());
    }

    /// 日志到时 pid 已换了主人：新主人启动得比日志晚，不能把登录记到它头上
    #[test]
    fn login_is_not_given_to_a_later_process() {
        let t = Tracker::new(|_| {
            Some(Proc {
                session: 9,
                start: 5_000,
            })
        });
        t.accepted(100, login(), 4_999);
        assert!(t.lock().pending.is_empty());
        t.accepted(100, login(), 5_000);
        assert_eq!(t.lock().pending.len(), 1);
    }

    #[test]
    fn only_root_processes_can_be_monitors() {
        assert!(is_root("Name:\tsshd\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n"));
        assert!(!is_root("Name:\tsshd\nUid:\t1000\t1000\t1000\t1000\n"));
        assert!(
            !is_root("Name:\tsshd\nUid:\t1000\t0\t0\t0\n"),
            "setuid 程序"
        );
        assert!(!is_root("Name:\tsshd\n"));
    }

    /// 启动时刻与 boot_us 是同一个钟
    #[test]
    fn process_start_uses_the_boot_clock() {
        let before = boot_us();
        let mut child = std::process::Command::new("sleep")
            .arg("5")
            .spawn()
            .unwrap();
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", child.id())).unwrap();
        let _ = child.kill();
        let _ = child.wait();
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
        let start = start_time(&stat).unwrap() * 1_000_000 / hz;
        assert!(start + 1_000_000 / hz >= before && start <= boot_us());
        assert!(boot_us_of(clock_us(libc::CLOCK_MONOTONIC)).abs_diff(boot_us()) < 1_000_000);
    }

    /// 监控进程退出、pid 被复用：新进程的会话号不能被认成这次登录
    #[test]
    fn pid_reuse_is_not_trusted() {
        let mut st = State::default();
        let t0 = Instant::now();
        st.accepted(100, 555, login(), t0);
        let reused = |_| {
            Some(Proc {
                session: 9,
                start: 999,
            })
        };
        assert!(st.of(9, &reused, t0).is_none());
        assert!(st.pending.is_empty(), "pid 复用后应放弃这次登录");
    }

    #[test]
    fn pending_expires() {
        let mut st = State::default();
        let t0 = Instant::now();
        st.accepted(100, 555, login(), t0);
        let unset = |_| {
            Some(Proc {
                session: UNSET,
                start: 555,
            })
        };
        assert!(st.of(3, &unset, t0 + PENDING_TTL).is_none());
        assert!(st.pending.is_empty(), "等太久的登录应放弃");
    }

    #[test]
    fn sessions_are_bounded() {
        let mut st = State::default();
        let t0 = Instant::now();
        for s in 0..(MAX_SESSIONS as u32 + 10) {
            st.accepted(1, 1, login(), t0);
            let read = move |_| {
                Some(Proc {
                    session: s,
                    start: 1,
                })
            };
            st.of(s, &read, t0);
        }
        assert_eq!(st.sessions.len(), MAX_SESSIONS);
        assert!(!st.sessions.contains_key(&0), "最早的会话先丢");
    }

    #[test]
    fn json_shape() {
        let v = login().to_json(Some(12));
        assert_eq!(v["uid"], "12");
        assert_eq!(v["key_fp"], FP);
        assert_eq!(v["src_ip"], "10.66.1.35");
        assert_eq!(v["src_port"], 51234);
        assert_eq!(v["auth_method"], "publickey");
        assert!(login().to_json(None).get("uid").is_none());
    }
}
