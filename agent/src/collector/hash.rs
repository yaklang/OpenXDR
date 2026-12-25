//! 文件哈希。进程事件带上 exe 的 SHA-256，文件活动事件带上文件 SHA-256 与 TLSH 模糊哈希，
//! 服务端才能与哈希情报碰撞、按相似度聚类恶意样本。
//!
//! 同一文件（路径、设备号、inode、mtime、ctime、大小）只算一次：系统里活跃的可执行文件与
//! 被写入的敏感文件是有限集合，缓存命中是常态。SHA-256 与 TLSH 在同一次读取中计算。

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::sync::{LazyLock, Mutex};
use std::time::SystemTime;

use sha2::{Digest, Sha256};
use tlsh::{GeneratorType, TlshGenerator};

/// 超过此大小不算哈希，避免罕见的巨型二进制卡住采集线程
pub(crate) const MAX_FILE_SIZE: u64 = 128 * 1024 * 1024;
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

/// 计算文件 SHA-256 与 TLSH（带缓存）。文件不可读、非普通文件或过大时返回 None。
#[cfg_attr(not(any(target_os = "linux", target_os = "windows")), allow(dead_code))]
pub fn file_hashes(path: &str) -> Option<FileHashes> {
    hashes_of(path.to_string(), path)
}

/// 计算文件 SHA-256 与 TLSH，但既不读也不写缓存：按需扫描用，不挤占采集缓存，
/// 也总能反映当前磁盘内容。文件不可读、非普通文件或过大时返回 None。
pub fn file_hashes_uncached(path: &str) -> Option<FileHashes> {
    compute_file_hashes(File::open(path).ok()?, MAX_FILE_SIZE)
}

/// 把文件哈希填进 raw 的 `file` 对象。只在 Create(1)/Update(3) 时计算（Delete 时文件可能已不存在）；
/// 算不出的字段不插入，不填 null。
#[cfg_attr(not(any(target_os = "linux", target_os = "windows")), allow(dead_code))]
pub(crate) fn attach_file_hashes(file: &mut serde_json::Value, path: &str, activity: u8) {
    if activity != 1 && activity != 3 {
        return;
    }
    let Some(hashes) = file_hashes(path) else {
        return;
    };
    let Some(obj) = file.as_object_mut() else {
        return;
    };
    obj.insert("sha256".to_string(), hashes.sha256.into());
    if let Some(tlsh) = hashes.tlsh {
        obj.insert("tlsh".to_string(), tlsh.into());
    }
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
fn hashes_of(path: String, open: &str) -> Option<FileHashes> {
    let key = cache_key(path, open)?;
    if let Some(hit) = CACHE.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
        return Some(hit.clone());
    }
    compute_and_cache(key, open)
}

fn sha256_of(path: String, open: &str) -> Option<String> {
    hashes_of(path, open).map(|h| h.sha256)
}

async fn sha256_of_async(path: String, open: &str) -> Option<String> {
    let key = cache_key(path, open)?;
    if let Some(hit) = CACHE.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
        return Some(hit.sha256.clone());
    }
    let open = open.to_string();
    tokio::task::spawn_blocking(move || compute_and_cache(key, &open).map(|h| h.sha256))
        .await
        .ok()
        .flatten()
}

fn cache_key(path: String, open: &str) -> Option<CacheKey> {
    let meta = fs::metadata(open).ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE_SIZE {
        return None;
    }
    Some((path, identity(&meta), meta.modified().ok()?, meta.len()))
}

#[cfg(unix)]
fn identity(meta: &fs::Metadata) -> (u64, u64, i64, i64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec())
}

/// Windows 的 std 拿不到文件号与变更时间，仍只按路径、mtime、大小认
#[cfg(not(unix))]
fn identity(_: &fs::Metadata) -> (u64, u64, i64, i64) {
    (0, 0, 0, 0)
}

fn compute_and_cache(key: CacheKey, open: &str) -> Option<FileHashes> {
    let hashes = compute_file_hashes(File::open(open).ok()?, MAX_FILE_SIZE)?;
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

        let got = file_hashes(p).unwrap();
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
        assert_eq!(file_hashes(p).unwrap(), got);
        assert_eq!(file_hashes_uncached(p).unwrap(), got);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn short_file_has_sha256_but_no_tlsh() {
        let dir = std::env::temp_dir().join(format!("openxdr_hash_short_{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("short");
        File::create(&path).unwrap().write_all(b"abc").unwrap();
        let got = file_hashes(path.to_str().unwrap()).unwrap();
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
        let before = file_hashes(p).unwrap();
        let mtime = fs::metadata(&path).unwrap().modified().unwrap();

        let swap = dir.join("swap");
        let mut f = File::create(&swap).unwrap();
        f.write_all(&b).unwrap();
        f.set_modified(mtime).unwrap();
        drop(f);
        fs::rename(&swap, &path).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), mtime);

        let after = file_hashes(p).unwrap();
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
        assert!(file_hashes_uncached(dir.to_str().unwrap()).is_none());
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

        let mut create = serde_json::json!({ "path": p });
        attach_file_hashes(&mut create, p, 1);
        assert_eq!(create["sha256"].as_str().map(str::len), Some(64));
        assert_eq!(create["tlsh"].as_str().map(str::len), Some(70));

        let mut update = serde_json::json!({ "path": p });
        attach_file_hashes(&mut update, p, 3);
        assert!(update.get("sha256").is_some());

        let mut delete = serde_json::json!({ "path": p });
        attach_file_hashes(&mut delete, p, 4);
        assert!(delete.get("sha256").is_none() && delete.get("tlsh").is_none());

        // 短文件：只有 sha256，不插 tlsh
        let short = dir.join("s");
        fs::write(&short, b"abc").unwrap();
        let sp = short.to_str().unwrap();
        let mut v = serde_json::json!({ "path": sp });
        attach_file_hashes(&mut v, sp, 1);
        assert!(v.get("sha256").is_some());
        assert!(v.get("tlsh").is_none());

        // 不存在的文件：字段都不插，也不填 null
        let mut gone = serde_json::json!({ "path": "/nonexistent/openxdr-file" });
        attach_file_hashes(&mut gone, "/nonexistent/openxdr-file", 1);
        assert!(gone.get("sha256").is_none() && gone.get("tlsh").is_none());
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
}
