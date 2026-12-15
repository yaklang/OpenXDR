//! 主机资源指标（选配，`collectResources`，默认关闭）：CPU、负载、内存、交换区、开机时长、
//! 本地磁盘容量。每 60 秒采样一次，样本随健康上报的 `resources` 字段带出，不写事件。
//!
//! 只报真实看到的：拿不到的字段省略，不填 0；容器里看不到宿主机视角就照实报容器视角。

use serde::Serialize;
use std::collections::HashSet;
use sysinfo::{DiskRefreshKind, Disks, System};

/// 与 server 校验一致：超出任一上限整份 resources 会被丢弃
const MAX_DISKS: usize = 64;
const MAX_MOUNT: usize = 512;
const MAX_FS: usize = 32;

/// 采样间隔
#[cfg(any(target_os = "linux", target_os = "windows"))]
const INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Resources {
    pub sampled_unix_ms: u64,
    /// 整机 CPU 使用率（0–100），相邻两次采样的差值；首个样本没有
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_percent: Option<f64>,
    /// 负载只有 Linux 有，Windows 省略
    #[serde(skip_serializing_if = "Option::is_none")]
    pub load1: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub load5: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub load15: Option<f64>,
    pub mem_total_bytes: u64,
    pub mem_available_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
    pub uptime_secs: u64,
    pub disks: Vec<Disk>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Disk {
    pub mount: String,
    pub fs: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
}

/// sysinfo 列出的一个挂载点；device 是去重键（Windows 上就是盘符）
struct Mount {
    device: String,
    mount: String,
    fs: String,
    total: u64,
    available: u64,
}

/// 采样器持有 sysinfo 的 System：CPU 使用率要靠前后两次刷新算差值
pub struct Sampler {
    sys: System,
    primed: bool,
}

impl Sampler {
    pub fn new() -> Self {
        Self {
            sys: System::new(),
            primed: false,
        }
    }

    /// 采一次样。会对每个挂载点 statvfs，可能阻塞，调用方放到阻塞线程上跑
    pub fn sample(&mut self) -> Resources {
        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();
        let cpu = self.sys.global_cpu_usage() as f64;
        let cpu_percent = (self.primed && cpu.is_finite()).then(|| cpu.clamp(0.0, 100.0));
        self.primed = true;
        let (load1, load5, load15) = load();
        // 容器里 sysinfo 按 cgroup 取值，可用量可能大于总量；server 会拒收这种样本，所以夹到总量以内
        let (mem_total, swap_total) = (self.sys.total_memory(), self.sys.total_swap());
        Resources {
            sampled_unix_ms: crate::status_proto::now_ms(),
            cpu_percent,
            load1,
            load5,
            load15,
            mem_total_bytes: mem_total,
            mem_available_bytes: self.sys.available_memory().min(mem_total),
            swap_total_bytes: swap_total,
            swap_used_bytes: self.sys.used_swap().min(swap_total),
            uptime_secs: System::uptime(),
            disks: select_disks(mounts()),
        }
    }
}

#[cfg(target_os = "windows")]
fn load() -> (Option<f64>, Option<f64>, Option<f64>) {
    (None, None, None)
}

#[cfg(not(target_os = "windows"))]
fn load() -> (Option<f64>, Option<f64>, Option<f64>) {
    let l = System::load_average();
    (Some(l.one), Some(l.five), Some(l.fifteen))
}

fn mounts() -> Vec<Mount> {
    // 只要容量，不读 IO 统计和介质类型；sysinfo 自己已跳过 NFS/CIFS（statvfs 可能卡死）
    let disks = Disks::new_with_refreshed_list_specifics(DiskRefreshKind::nothing().with_storage());
    disks
        .list()
        .iter()
        .map(|d| {
            let mount = d.mount_point().to_string_lossy().into_owned();
            // Windows 上 name 是卷标，可能为空或重名，按盘符去重
            let device = if cfg!(target_os = "windows") {
                mount.clone()
            } else {
                d.name().to_string_lossy().into_owned()
            };
            Mount {
                device,
                mount,
                fs: d.file_system().to_string_lossy().into_owned(),
                total: d.total_space(),
                available: d.available_space(),
            }
        })
        .collect()
}

/// 只留本地真实文件系统：内存盘、伪文件系统、容器叠加层、只读镜像、FUSE 与网络盘都不算
fn is_local_fs(fs: &str) -> bool {
    let fs = fs.to_ascii_lowercase();
    const EXCLUDED: &[&str] = &[
        "",
        "rootfs",
        "tmpfs",
        "devtmpfs",
        "ramfs",
        "overlay",
        "aufs",
        "squashfs",
        "iso9660",
        "udf",
        "proc",
        "sysfs",
        "nsfs",
        "devpts",
        "mqueue",
        "hugetlbfs",
        "debugfs",
        "tracefs",
        "securityfs",
        "pstore",
        "bpf",
        "configfs",
        "fusectl",
        "binfmt_misc",
        "autofs",
        "rpc_pipefs",
        "efivarfs",
        "selinuxfs",
        "fuse",
        "nfs",
        "nfs4",
        "cifs",
        "9p",
        "drvfs",
        "virtiofs",
        "ceph",
        "glusterfs",
        "afs",
    ];
    const PREFIXES: &[&str] = &["cgroup", "fuse.", "smb", "nfs"];
    !EXCLUDED.contains(&fs.as_str()) && !PREFIXES.iter().any(|p| fs.starts_with(p))
}

/// 过滤、按设备去重（同一设备留最短的挂载点）、按挂载点排序，最多 64 项，字符串按上限清理
fn select_disks(mut mounts: Vec<Mount>) -> Vec<Disk> {
    mounts.retain(|m| is_local_fs(&m.fs) && m.total > 0 && m.available <= m.total);
    mounts.sort_by(|a, b| (a.mount.len(), &a.mount).cmp(&(b.mount.len(), &b.mount)));
    let mut seen = HashSet::new();
    mounts.retain(|m| seen.insert(m.device.clone()));
    mounts.sort_by(|a, b| a.mount.cmp(&b.mount));
    mounts
        .into_iter()
        .take(MAX_DISKS)
        .map(|m| Disk {
            mount: clean(&m.mount, MAX_MOUNT),
            fs: clean(&m.fs, MAX_FS),
            total_bytes: m.total,
            available_bytes: m.available,
        })
        .collect()
}

/// 控制字符换成 `?`（挂载点里的 \012 会被 sysinfo 还原成换行），再按字符边界截到上限
fn clean(s: &str, max: usize) -> String {
    let s: String = s
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    s[..s.floor_char_boundary(max)].to_string()
}

/// 按间隔采样直到这一轮采集结束；样本交给健康上报，旧一轮的不会覆盖新一轮
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub fn spawn(sink: super::EventSink) {
    tokio::spawn(async move {
        let mut sampler = Sampler::new();
        while !sink.is_closed() {
            let sampled = tokio::task::spawn_blocking(move || {
                let r = sampler.sample();
                (sampler, r)
            })
            .await;
            let Ok((s, resources)) = sampled else {
                eprintln!("主机资源采样线程异常退出，停止采样");
                return;
            };
            sampler = s;
            sink.resources(resources);
            tokio::time::sleep(INTERVAL).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mount(device: &str, mount: &str, fs: &str, total: u64, available: u64) -> Mount {
        Mount {
            device: device.into(),
            mount: mount.into(),
            fs: fs.into(),
            total,
            available,
        }
    }

    #[test]
    fn only_local_filesystems() {
        for fs in [
            "ext4", "xfs", "btrfs", "zfs", "NTFS", "ReFS", "exFAT", "fuseblk",
        ] {
            assert!(is_local_fs(fs), "{fs} 是本地文件系统");
        }
        for fs in [
            "tmpfs",
            "devtmpfs",
            "overlay",
            "squashfs",
            "proc",
            "sysfs",
            "cgroup",
            "cgroup2",
            "nsfs",
            "fuse.sshfs",
            "fuse",
            "nfs",
            "nfs4",
            "cifs",
            "smb3",
            "smbfs",
            "9p",
            "",
        ] {
            assert!(!is_local_fs(fs), "{fs} 不算本地磁盘");
        }
    }

    #[test]
    fn filters_and_dedups_by_device() {
        let disks = select_disks(vec![
            mount("/dev/sda1", "/var/lib/docker", "ext4", 100, 40),
            mount("/dev/sda1", "/", "ext4", 100, 40),
            mount("/dev/sdb1", "/data", "xfs", 200, 150),
            mount("tmpfs", "/dev/shm", "tmpfs", 50, 50),
            mount(
                "overlay",
                "/var/lib/docker/overlay2/x/merged",
                "overlay",
                100,
                40,
            ),
            mount("/dev/sdc1", "/empty", "ext4", 0, 0),
            mount("/dev/sdd1", "/broken", "ext4", 10, 20),
        ]);
        assert_eq!(
            disks,
            vec![
                Disk {
                    mount: "/".into(),
                    fs: "ext4".into(),
                    total_bytes: 100,
                    available_bytes: 40
                },
                Disk {
                    mount: "/data".into(),
                    fs: "xfs".into(),
                    total_bytes: 200,
                    available_bytes: 150
                },
            ],
            "同一设备留最短挂载点，伪文件系统、零容量与可用超总量的不报"
        );
    }

    #[test]
    fn caps_count_and_string_lengths() {
        let many: Vec<Mount> = (0..100)
            .map(|i| mount(&format!("/dev/d{i}"), &format!("/m{i:03}"), "ext4", 10, 5))
            .collect();
        let disks = select_disks(many);
        assert_eq!(disks.len(), MAX_DISKS);
        assert_eq!(disks[0].mount, "/m000");

        let long = format!("/{}\n", "盘".repeat(300));
        let disks = select_disks(vec![mount("/dev/x", &long, &"e".repeat(40), 10, 5)]);
        assert_eq!(disks[0].mount.len(), 511, "三字节字符退到边界");
        assert!(!disks[0].mount.chars().any(char::is_control));
        assert_eq!(disks[0].fs.len(), MAX_FS);
        assert_eq!(clean("a\nb\tc", 512), "a?b?c");
    }

    #[test]
    fn missing_fields_are_omitted() {
        let r = Resources {
            sampled_unix_ms: 1,
            cpu_percent: None,
            load1: None,
            load5: None,
            load15: None,
            mem_total_bytes: 8,
            mem_available_bytes: 4,
            swap_total_bytes: 0,
            swap_used_bytes: 0,
            uptime_secs: 60,
            disks: vec![],
        };
        let v = serde_json::to_value(&r).unwrap();
        for key in ["cpuPercent", "load1", "load5", "load15"] {
            assert!(v.get(key).is_none(), "{key} 拿不到就省略，不填 0");
        }
        assert_eq!(v["memAvailableBytes"], 4);
        assert_eq!(v["swapTotalBytes"], 0, "整数字段照常出现");
        assert!(v["disks"].as_array().unwrap().is_empty());
    }

    /// 首个样本没有 CPU 使用率，第二个起有；负载只在非 Windows 上有
    #[test]
    fn first_sample_has_no_cpu_percent() {
        let mut sampler = Sampler::new();
        let first = sampler.sample();
        assert!(first.cpu_percent.is_none());
        let second = sampler.sample();
        let cpu = second.cpu_percent.expect("第二个样本有 CPU 使用率");
        assert!((0.0..=100.0).contains(&cpu));
        assert_eq!(second.load1.is_some(), !cfg!(target_os = "windows"));
        assert!(second.mem_total_bytes > 0);
    }
}
