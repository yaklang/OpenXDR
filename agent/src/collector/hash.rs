//! 可执行文件哈希。进程事件带上 exe 的 SHA-256，服务端才能与哈希情报碰撞。
//!
//! 同一文件（路径、设备号、inode、mtime、ctime、大小）只算一次：系统里活跃的可执行文件是有限集合，
//! 进程风暴（编译、脚本批跑）反复启动的是同一批二进制，缓存命中是常态。

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::sync::{LazyLock, Mutex};
use std::time::SystemTime;

use sha2::{Digest, Sha256};

/// 超过此大小不算哈希，避免罕见的巨型二进制卡住采集线程
const MAX_FILE_SIZE: u64 = 128 * 1024 * 1024;
/// 缓存条目上限，防御路径爆炸；满了整体清空，代价只是重算一轮
const MAX_ENTRIES: usize = 4096;

/// 缓存键：(路径, (设备号, inode, ctime 秒, ctime 纳秒), mtime, 大小)，任一变化都视为新文件。
/// 设备号与 inode 区分容器里和宿主机上同路径的两个文件；ctime 用户态改不回去，
/// 同大小替换后再 touch -r 把 mtime 拨回去也骗不过
type CacheKey = (String, (u64, u64, i64, i64), SystemTime, u64);

static CACHE: LazyLock<Mutex<HashMap<CacheKey, String>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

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
fn sha256_of(path: String, open: &str) -> Option<String> {
    let key = cache_key(path, open)?;
    if let Some(hit) = CACHE.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
        return Some(hit.clone());
    }
    compute_and_cache(key, open)
}

async fn sha256_of_async(path: String, open: &str) -> Option<String> {
    let key = cache_key(path, open)?;
    if let Some(hit) = CACHE.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
        return Some(hit.clone());
    }
    let open = open.to_string();
    tokio::task::spawn_blocking(move || compute_and_cache(key, &open))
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

fn compute_and_cache(key: CacheKey, open: &str) -> Option<String> {
    let file = File::open(open).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE_SIZE {
        return None;
    }
    let mut hasher = Sha256::new();
    let mut reader = file.take(MAX_FILE_SIZE + 1);
    if io::copy(&mut reader, &mut hasher).ok()? > MAX_FILE_SIZE {
        return None;
    }
    let digest = format!("{:x}", hasher.finalize());

    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if cache.len() >= MAX_ENTRIES {
        cache.clear();
    }
    cache.insert(key, digest.clone());
    Some(digest)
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
