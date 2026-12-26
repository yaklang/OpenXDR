//! 文件哈希。进程事件带上 exe 的 SHA-256，文件活动事件带上文件 SHA-256 与 TLSH 模糊哈希，
//! 服务端才能与哈希情报碰撞、按相似度聚类恶意样本。
//!
//! 同一文件（路径、设备号、inode、mtime、ctime、大小）只算一次：系统里活跃的可执行文件与
//! 被写入的敏感文件是有限集合，缓存命中是常态。SHA-256 与 TLSH 在同一次读取中计算。

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::sync::{LazyLock, Mutex};
use std::time::SystemTime;

use sha2::{Digest, Sha256};
use tlsh::{GeneratorType, TlshGenerator};

use super::EventSink;
use crate::pb::AgentEvent;

/// 超过此大小不算哈希，避免罕见的巨型二进制卡住采集线程
pub(crate) const MAX_FILE_SIZE: u64 = 128 * 1024 * 1024;
/// 文件活动事件的哈希上限。被监控目录里普通用户也能反复改写文件，每次改动都要整个重读，比按需扫描收得更紧
const MAX_EVENT_FILE_SIZE: u64 = 32 * 1024 * 1024;
/// 等着算哈希的文件事件上限；满了就不带哈希直接上报，不让哈希拖慢文件监控
const HASH_QUEUE: usize = 64;
/// 缓存条目上限，防御路径爆炸；满了整体清空，代价只是重算一轮
const MAX_ENTRIES: usize = 4096;

/// 文件哈希结果。TLSH 对小于 50 字节或分布过于单一的文件可能失败，此时为 None。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileHashes {
    pub sha256: String,
    pub tlsh: Option<String>,
}

/// 缓存键：(路径, (设备号, inode, ctime 秒, ctime 纳秒), mtime, 大小)，任一变化都视为新文件。
/// 设备号与 inode 区分容器里和宿主机上同路径的两个文件；ctime 用户态改不回去，
/// 同大小替换后再 touch -r 把 mtime 拨回去也骗不过
type CacheKey = (String, (u64, u64, i64, i64), SystemTime, u64);

static CACHE: LazyLock<Mutex<HashMap<CacheKey, FileHashes>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// 从已打开的文件算 SHA-256 与 TLSH，既不读也不写缓存：按需扫描用，不挤占采集缓存，
/// 也总能反映当前磁盘内容。文件不可读、非普通文件或过大时返回 None。
pub fn file_hashes_uncached(file: File) -> Option<FileHashes> {
    compute_file_hashes(file, MAX_FILE_SIZE)
}

/// 只读打开，不等待：路径可能刚被换成命名管道，阻塞式打开会一直等写端
fn open_nonblock(path: &str) -> Option<File> {
    let mut options = File::options();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    options.open(path).ok()
}

struct HashJob {
    sink: EventSink,
    event: AgentEvent,
    path: String,
    activity: u8,
}

/// 给文件事件补哈希再上报的单独线程，全进程一个，监控重建后接着用
static HASHER: LazyLock<SyncSender<HashJob>> = LazyLock::new(|| {
    let (tx, rx) = sync_channel::<HashJob>(HASH_QUEUE);
    std::thread::spawn(move || {
        for mut job in rx {
            if job.sink.is_closed() {
                continue;
            }
            attach_file_hashes(&mut job.event, &job.path, job.activity);
            job.sink.send(job.event);
        }
    });
    tx
});

/// 上报一条文件活动事件，哈希在单独线程里补：文件监控线程只管收事件，不读文件内容。
/// 不需要哈希的事件也走同一队列，保持先后次序；队列满时不等，直接不带哈希上报，这时会排到队列里的事件前面，
/// 先后以事件时间为准。返回 false 表示上报侧已关闭。
#[cfg_attr(not(any(target_os = "linux", target_os = "windows")), allow(dead_code))]
pub(crate) fn send_file_event(
    sink: &EventSink,
    event: AgentEvent,
    path: &str,
    activity: u8,
) -> bool {
    let job = HashJob {
        sink: sink.clone(),
        event,
        path: path.to_string(),
        activity,
    };
    match HASHER.try_send(job) {
        Ok(()) => !sink.is_closed(),
        Err(TrySendError::Full(job) | TrySendError::Disconnected(job)) => sink.send(job.event),
    }
}

/// 把文件哈希填进事件的 `file` 对象。只在 Create(1)/Update(3) 时计算（Delete 时文件可能已不存在）；
/// 算不出的字段不插入，不填 null。
fn attach_file_hashes(event: &mut AgentEvent, path: &str, activity: u8) {
    if activity != 1 && activity != 3 {
        return;
    }
    // 不跟随符号链接：普通用户能把监控目录里的链接指到别处，算出来的不是这个路径上的文件
    if !fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
        return;
    }
    let Some(hashes) = hashes_of(path.to_string(), path, MAX_EVENT_FILE_SIZE) else {
        return;
    };
    let Ok(mut raw) = serde_json::from_str::<serde_json::Value>(&event.raw_json) else {
        return;
    };
    raw["file"]["sha256"] = hashes.sha256.into();
    if let Some(tlsh) = hashes.tlsh {
        raw["file"]["tlsh"] = tlsh.into();
    }
    event.raw_json = raw.to_string();
}

/// 计算可执行文件的 SHA-256（十六进制小写）。文件不可读或过大时返回 None。
pub fn exe_sha256(path: &str) -> Option<String> {
    sha256_of(path.to_string(), path)
}

/// 异步计算可执行文件的 SHA-256：命中内存缓存直接返回，未命中时把文件读取卸载到 blocking 线程池，
/// 避免在 Tokio worker 线程或持锁期间同步读取大文件。
pub async fn exe_sha256_async(path: &str) -> Option<String> {
    sha256_of_async(path.to_string(), path).await
}

/// 进程启动时的可执行文件哈希。path 是 /proc/<pid>/exe 的读数（容器里的进程是容器内路径），
/// 按它打开宿主机同路径会算成别的文件：/proc/<pid>/exe 还指着它就直接打开这个链接，拿到的就是进程跑的那个文件；
/// 进程已退场或换了程序再按路径打开。相对路径按 agent 自己的工作目录解析必错，不算
#[cfg(target_os = "linux")]
pub fn proc_exe_sha256(pid: u32, path: &str, allow_host_fallback: bool) -> Option<String> {
    sha256_of(
        path.to_string(),
        &open_path(pid, path, allow_host_fallback)?,
    )
}

#[cfg(target_os = "linux")]
pub async fn proc_exe_sha256_async(
    pid: u32,
    path: &str,
    allow_host_fallback: bool,
) -> Option<String> {
    sha256_of_async(
        path.to_string(),
        &open_path(pid, path, allow_host_fallback)?,
    )
    .await
}

#[cfg(target_os = "linux")]
fn open_path(pid: u32, path: &str, allow_host_fallback: bool) -> Option<String> {
    let link = format!("/proc/{pid}/exe");
    if fs::read_link(&link).is_ok_and(|target| target.as_os_str() == path) {
        return Some(link);
    }
    (allow_host_fallback && path.starts_with('/')).then(|| path.to_string())
}

/// 按 open 打开文件算哈希，缓存键里记 path
fn hashes_of(path: String, open: &str, limit: u64) -> Option<FileHashes> {
    let key = cache_key(path, &fs::metadata(open).ok()?, limit)?;
    if let Some(hit) = CACHE.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
        return Some(hit.clone());
    }
    compute_and_cache(key.0, open, limit)
}

fn sha256_of(path: String, open: &str) -> Option<String> {
    hashes_of(path, open, MAX_FILE_SIZE).map(|h| h.sha256)
}

async fn sha256_of_async(path: String, open: &str) -> Option<String> {
    let key = cache_key(path, &fs::metadata(open).ok()?, MAX_FILE_SIZE)?;
    if let Some(hit) = CACHE.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
        return Some(hit.sha256.clone());
    }
    let open = open.to_string();
    tokio::task::spawn_blocking(move || {
        compute_and_cache(key.0, &open, MAX_FILE_SIZE).map(|h| h.sha256)
    })
    .await
    .ok()
    .flatten()
}

fn cache_key(path: String, meta: &fs::Metadata, limit: u64) -> Option<CacheKey> {
    if !meta.is_file() || meta.len() > limit {
        return None;
    }
    Some((path, identity(meta), meta.modified().ok()?, meta.len()))
}

#[cfg(unix)]
pub(crate) fn identity(meta: &fs::Metadata) -> (u64, u64, i64, i64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec())
}

/// Windows 的 std 拿不到文件号与变更时间，仍只按路径、mtime、大小认
#[cfg(not(unix))]
pub(crate) fn identity(_: &fs::Metadata) -> (u64, u64, i64, i64) {
    (0, 0, 0, 0)
}

/// 缓存键取自打开后的文件：查缓存到打开之间路径可能已换成别的文件，哈希不能记到前一个头上
fn compute_and_cache(path: String, open: &str, limit: u64) -> Option<FileHashes> {
    let file = open_nonblock(open)?;
    let key = cache_key(path, &file.metadata().ok()?, limit)?;
    let hashes = compute_file_hashes(file, limit)?;
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if cache.len() >= MAX_ENTRIES {
        cache.clear();
    }
    cache.insert(key, hashes.clone());
    Some(hashes)
}

/// 一次顺序读取同时喂给 SHA-256 与 TLSH 生成器，超过 limit 立即放弃。
fn compute_file_hashes(file: File, limit: u64) -> Option<FileHashes> {
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > limit {
        return None;
    }
    let mut sha = Sha256::new();
    let mut tlsh = TlshGenerator::new();
    let mut reader = file.take(limit + 1);
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > limit {
            return None;
        }
        sha.update(&buf[..n]);
        tlsh.update(&buf[..n]);
    }
    let sha256 = format!("{:x}", sha.finalize());
    let tlsh = tlsh
        .finalize()
        .ok()
        .and_then(|hash| normalize_tlsh(&hash.to_string()));
    Some(FileHashes { sha256, tlsh })
}

/// 统一成 70 位小写十六进制、不带 `T1` 前缀；长度或字符不符按无效处理。
fn normalize_tlsh(raw: &str) -> Option<String> {
    let body = raw
        .strip_prefix("T1")
        .or_else(|| raw.strip_prefix("t1"))
        .unwrap_or(raw);
    (body.len() == 70 && body.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| body.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn cached(path: &str) -> Option<FileHashes> {
        hashes_of(path.to_string(), path, MAX_FILE_SIZE)
    }

    fn event(path: &str) -> AgentEvent {
        AgentEvent {
            raw_json: serde_json::json!({ "file": { "path": path } }).to_string(),
            ..Default::default()
        }
    }

    /// 补过哈希的事件里的 file 对象
    fn attached(path: &str, activity: u8) -> serde_json::Value {
        let mut ev = event(path);
        attach_file_hashes(&mut ev, path, activity);
        serde_json::from_str::<serde_json::Value>(&ev.raw_json).unwrap()["file"].clone()
    }

    #[test]
    fn hashes_known_content() {
        let dir = std::env::temp_dir();
        let path = dir.join("openxdr_hash_test.bin");
        File::create(&path).unwrap().write_all(b"abc").unwrap();
        let got = exe_sha256(path.to_str().unwrap()).unwrap();
        assert_eq!(
            got,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // 第二次走缓存，结果一致
        assert_eq!(exe_sha256(path.to_str().unwrap()).unwrap(), got);
        let _ = fs::remove_file(&path);
    }

    /// 同大小替换、再把 mtime 拨回原值：inode 与 ctime 变了，不能命中旧缓存
    #[test]
    fn same_size_replacement_with_restored_mtime_is_rehashed() {
        let dir = std::env::temp_dir().join(format!("openxdr_hash_swap_{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("bin");
        File::create(&path).unwrap().write_all(b"abc").unwrap();
        let p = path.to_str().unwrap();
        let before = exe_sha256(p).unwrap();
        let mtime = fs::metadata(&path).unwrap().modified().unwrap();

        let swap = dir.join("swap");
        let mut f = File::create(&swap).unwrap();
        f.write_all(b"abd").unwrap();
        f.set_modified(mtime).unwrap();
        drop(f);
        fs::rename(&swap, &path).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), mtime);

        let after = exe_sha256(p).unwrap();
        assert_ne!(after, before, "替换后的文件必须重算");
        let _ = fs::remove_dir_all(&dir);
    }

    /// /proc/<pid>/exe 还指着这个路径才打开链接（容器里的进程打开的是它自己的文件），
    /// 对不上按路径打开，相对路径不算
    #[cfg(target_os = "linux")]
    #[test]
    fn proc_exe_opens_the_link_only_when_it_still_points_at_path() {
        let pid = std::process::id();
        let me = fs::read_link("/proc/self/exe").unwrap();
        let me = me.to_str().unwrap();
        assert_eq!(open_path(pid, me, true), Some(format!("/proc/{pid}/exe")));
        assert_eq!(open_path(pid, me, false), Some(format!("/proc/{pid}/exe")));
        assert_eq!(
            open_path(pid, "/usr/bin/env", true).as_deref(),
            Some("/usr/bin/env")
        );
        // 容器进程不回落到宿主机同名路径
        assert_eq!(open_path(pid, "/usr/bin/env", false), None);
        assert_eq!(open_path(pid, "./payload", true), None);
        assert_eq!(proc_exe_sha256(pid, me, true), exe_sha256(me));
        assert!(proc_exe_sha256(u32::MAX, "./payload", true).is_none());
        assert!(proc_exe_sha256(u32::MAX, "/usr/bin/env", false).is_none());
    }

    #[test]
    fn file_hashes_known_content_sha256_and_tlsh() {
        let dir = std::env::temp_dir().join(format!("openxdr_hash_fh_{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("sample.bin");
        // 足够长、字节分布有变化的样本，TLSH 才能产出稳定哈希
        let content: Vec<u8> = (0..4096u32)
            .map(|i| (i.wrapping_mul(31) % 251) as u8)
            .collect();
        File::create(&path).unwrap().write_all(&content).unwrap();
        let p = path.to_str().unwrap();

        let got = cached(p).unwrap();
        assert_eq!(got.sha256.len(), 64);
        assert_eq!(
            got.sha256,
            format!("{:x}", Sha256::digest(&content)),
            "SHA-256 应与直接计算结果一致"
        );
        let tlsh = got.tlsh.as_deref().expect("大样本应能算出 TLSH");
        assert_eq!(tlsh.len(), 70, "TLSH 应为 70 位十六进制");
        assert!(!tlsh.starts_with("T1"), "TLSH 不得带 T1 前缀：{tlsh}");
        assert!(
            tlsh.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        // 缓存命中与无缓存重算结果一致且稳定
        assert_eq!(cached(p).unwrap(), got);
        assert_eq!(file_hashes_uncached(File::open(p).unwrap()).unwrap(), got);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn short_file_has_sha256_but_no_tlsh() {
        let dir = std::env::temp_dir().join(format!("openxdr_hash_short_{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("short");
        File::create(&path).unwrap().write_all(b"abc").unwrap();
        let got = cached(path.to_str().unwrap()).unwrap();
        assert_eq!(
            got.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(got.tlsh.is_none(), "小于 50 字节 TLSH 失败，只保留 sha256");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn same_size_replacement_rehashes_tlsh_too() {
        let dir =
            std::env::temp_dir().join(format!("openxdr_hash_swap_t_{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("bin");
        let a: Vec<u8> = (0..2048u32).map(|i| (i % 251) as u8).collect();
        let b: Vec<u8> = (0..2048u32).map(|i| ((i * 7 + 3) % 251) as u8).collect();
        File::create(&path).unwrap().write_all(&a).unwrap();
        let p = path.to_str().unwrap();
        let before = cached(p).unwrap();
        let mtime = fs::metadata(&path).unwrap().modified().unwrap();

        let swap = dir.join("swap");
        let mut f = File::create(&swap).unwrap();
        f.write_all(&b).unwrap();
        f.set_modified(mtime).unwrap();
        drop(f);
        fs::rename(&swap, &path).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), mtime);

        let after = cached(p).unwrap();
        assert_ne!(after.sha256, before.sha256, "替换后必须重算 SHA-256");
        assert_ne!(after.tlsh, before.tlsh, "替换后必须重算 TLSH");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversized_file_is_skipped() {
        let dir = std::env::temp_dir().join(format!("openxdr_hash_big_{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("big");
        File::create(&path).unwrap().write_all(&[0u8; 128]).unwrap();
        // 小上限验证超限跳过，不实际写 128MiB
        assert!(compute_file_hashes(File::open(&path).unwrap(), 64).is_none());
        assert!(compute_file_hashes(File::open(&path).unwrap(), 128).is_some());
        // 目录不是普通文件
        assert!(file_hashes_uncached(File::open(&dir).unwrap()).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalize_tlsh_strips_prefix_and_validates() {
        let body = "4A90024954691E114404124180D942C1450F8423775ADE1510211420456593621A8173";
        assert_eq!(
            normalize_tlsh(&format!("T1{body}")).as_deref(),
            Some(body.to_ascii_lowercase().as_str())
        );
        assert_eq!(
            normalize_tlsh(&body.to_ascii_lowercase()).as_deref(),
            Some(body.to_ascii_lowercase().as_str())
        );
        assert!(normalize_tlsh("T1short").is_none());
        assert!(normalize_tlsh(&format!("T1{}", "z".repeat(70))).is_none());
    }

    #[test]
    fn attach_file_hashes_only_on_create_and_update() {
        let dir = std::env::temp_dir().join(format!("openxdr_hash_att_{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("f");
        let content: Vec<u8> = (0..2048u32).map(|i| (i % 251) as u8).collect();
        fs::write(&path, &content).unwrap();
        let p = path.to_str().unwrap();

        let create = attached(p, 1);
        assert_eq!(create["path"], p);
        assert_eq!(create["sha256"].as_str().map(str::len), Some(64));
        assert_eq!(create["tlsh"].as_str().map(str::len), Some(70));
        assert!(attached(p, 3).get("sha256").is_some());
        let delete = attached(p, 4);
        assert!(delete.get("sha256").is_none() && delete.get("tlsh").is_none());

        // 短文件：只有 sha256，不插 tlsh
        let short = dir.join("s");
        fs::write(&short, b"abc").unwrap();
        let v = attached(short.to_str().unwrap(), 1);
        assert!(v.get("sha256").is_some());
        assert!(v.get("tlsh").is_none());

        // 不存在与超过事件上限的文件：字段都不插，也不填 null
        let big = dir.join("big");
        File::create(&big)
            .unwrap()
            .set_len(MAX_EVENT_FILE_SIZE + 1)
            .unwrap();
        for p in ["/nonexistent/openxdr-file", big.to_str().unwrap()] {
            let v = attached(p, 1);
            assert!(v.get("sha256").is_none() && v.get("tlsh").is_none());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_file_is_none() {
        assert!(exe_sha256("/nonexistent/openxdr").is_none());
    }

    #[tokio::test]
    async fn async_hash_matches_sync_and_uses_cache() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("openxdr_hash_async_{}.bin", uuid::Uuid::new_v4()));
        File::create(&path).unwrap().write_all(b"abc").unwrap();
        let got = exe_sha256_async(path.to_str().unwrap()).await.unwrap();
        assert_eq!(
            got,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // 第二次命中内存缓存直接返回
        assert_eq!(exe_sha256_async(path.to_str().unwrap()).await.unwrap(), got);
        let _ = fs::remove_file(&path);
    }

    /// 监控目录里的符号链接不跟随：算出来的不是这个路径上的文件
    #[cfg(target_os = "linux")]
    #[test]
    fn file_event_does_not_follow_symlink() {
        let dir = std::env::temp_dir().join(format!("openxdr_hash_link_{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let (file, link) = (dir.join("f"), dir.join("l"));
        fs::write(&file, "abc").unwrap();
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let hashed = |p: &std::path::Path| {
            let mut event = AgentEvent {
                raw_json: r#"{"file":{}}"#.into(),
                ..Default::default()
            };
            attach_file_hashes(&mut event, p.to_str().unwrap(), 1);
            event.raw_json.contains("sha256")
        };
        assert!(hashed(&file));
        assert!(!hashed(&link));
        let _ = fs::remove_dir_all(&dir);
    }

    /// 路径刚被换成命名管道时打开不能等写端，否则哈希线程就此卡死
    #[cfg(target_os = "linux")]
    #[test]
    fn named_pipe_does_not_block() {
        let dir = std::env::temp_dir().join(format!("openxdr_hash_fifo_{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("p");
        let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        // SAFETY: c 是以 NUL 结尾的有效路径，mkfifo 只在调用期间读它。
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let p = path.to_str().unwrap().to_string();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let direct = compute_and_cache(p.clone(), &p, MAX_FILE_SIZE).is_none();
            tx.send(direct && open_nonblock(&p).and_then(file_hashes_uncached).is_none())
        });
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(5)),
            Ok(true),
            "命名管道应立即按非普通文件放弃"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
