//! 独立状态快照；不从“有连接”推断采集完整，也不把未知路径标为正常。
use crate::pb;
use pb::agent_service_client::AgentServiceClient;
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// 降级原因上限（字节），与 server checkSnapshot 一致
#[cfg(target_os = "linux")]
const MAX_REASON: usize = 256;
/// 双向文本控制符（U+200E/F、U+202A–202E、U+2066–2069）能把通知里的文字顺序弄乱
#[cfg(target_os = "linux")]
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// 资源样本超过这么久没更新就不再随上报带出（采样卡住时不把旧数当新数报）
const RESOURCES_MAX_AGE: Duration = Duration::from_secs(5 * 60);

#[derive(Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Capability {
    pub path: String,
    pub state: String,
    /// 降级原因：活性检测发现通道开着却持续收不到事件，或采集路径自报（如软件清单跳过了坏行）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// 本轮静默里已自动重建几次仍未恢复，只跟着 reason 出现
    #[serde(skip_serializing_if = "is_zero")]
    pub rebuilds: u32,
    /// 本轮采集以来静默后靠自动重建恢复的次数
    #[serde(skip_serializing_if = "is_zero")]
    pub recoveries: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// 活性检测对一个通道的结论（见 collector::liveness），每次巡检整体覆盖
#[derive(Clone, Copy, Default)]
pub struct Liveness {
    /// Some 表示通道静默（带原因），None 表示有事件
    pub reason: Option<&'static str>,
    /// 本轮静默里已自动重建的次数
    pub rebuilds: u32,
    /// 自动重建后恢复的累计次数
    pub recoveries: u32,
}

#[derive(Default)]
struct Capabilities {
    generation: u64,
    values: BTreeMap<String, Capability>,
    /// 活性检测的结论。静默叠加在采集路径自报的状态上：路径自报 active / degraded 时
    /// 一律按 degraded 上报并带原因与重建次数，恢复后撤掉，回到自报状态
    liveness: BTreeMap<String, Liveness>,
    /// 本轮采集最近一次主机资源样本与采样时刻；选配关闭时始终为空
    resources: Option<(Instant, crate::collector::Resources)>,
}

#[derive(Clone, Default, Serialize)]
pub struct ReceiptHealth {
    pub pending: usize,
    pub incomplete: usize,
}

/// 停止前最后一次上报带上的停止原因（见 stop.rs）；平时不带
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Stopping {
    pub at_unix_ms: i64,
    pub signal: &'static str,
    /// 发信号方 pid，0 为未知
    pub sender_pid: u32,
    pub sender_comm: String,
    /// 发信号方是 systemd 时的 `systemctl is-system-running` 输出，否则为空
    pub system_state: String,
    pub shutdown: bool,
}

pub struct Health {
    boot_id: String,
    sequence: AtomicU64,
    pub dropped: Arc<AtomicU64>,
    bytes: AtomicU64,
    batches: AtomicU64,
    limit: AtomicU64,
    pub write_blocked: AtomicBool,
    /// 最近一次健康状态上报成功的时间（Unix 毫秒），本机状态端点据此说联没联上管理平台
    last_contact_ms: AtomicU64,
    capabilities: Mutex<Capabilities>,
    receipts: Mutex<ReceiptHealth>,
    stopping: Mutex<Option<Stopping>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Snapshot {
    boot_id: String,
    sequence: u64,
    reported_unix_ms: u64,
    queue_bytes: u64,
    queue_batches: u64,
    queue_limit_bytes: u64,
    dropped_events: u64,
    write_blocked: bool,
    capabilities: BTreeMap<String, Capability>,
    receipts: ReceiptHealth,
    #[serde(skip_serializing_if = "Option::is_none")]
    stopping: Option<Stopping>,
    /// 选配关闭或样本过期时不出现：老 server 拒收未知字段
    #[serde(skip_serializing_if = "Option::is_none")]
    resources: Option<crate::collector::Resources>,
}

impl Health {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            boot_id: uuid::Uuid::new_v4().to_string(),
            sequence: AtomicU64::new(0),
            dropped: Arc::new(AtomicU64::new(0)),
            bytes: AtomicU64::new(0),
            batches: AtomicU64::new(0),
            limit: AtomicU64::new(0),
            write_blocked: AtomicBool::new(false),
            last_contact_ms: AtomicU64::new(0),
            capabilities: Mutex::new(Capabilities::default()),
            receipts: Mutex::new(ReceiptHealth::default()),
            stopping: Mutex::new(None),
        })
    }
    pub fn last_contact_ms(&self) -> u64 {
        self.last_contact_ms.load(Ordering::Relaxed)
    }

    /// 给主机使用者的采集概况：还没有任何通道报状态是启动中；有通道降级（自报或活性检测）就是降级。
    /// unavailable 是本平台或本配置下本来就没有的能力，不算降级
    pub fn collection(&self) -> crate::status_proto::Collection {
        use crate::status_proto::Collection;
        let caps = self.capabilities();
        if caps.is_empty() {
            Collection::Starting
        } else if caps.values().any(|c| c.state == "degraded") {
            Collection::Degraded
        } else {
            Collection::Ok
        }
    }

    /// 进程正在停止：之后的每次上报都带上停止原因
    pub fn stopping(&self, stopping: Stopping) {
        *self.stopping.lock().unwrap_or_else(|e| e.into_inner()) = Some(stopping);
    }

    pub fn queued_batches(&self) -> u64 {
        self.batches.load(Ordering::Relaxed)
    }
    pub fn receipts(&self, stats: ReceiptHealth) {
        *self.receipts.lock().unwrap_or_else(|e| e.into_inner()) = stats;
    }
    pub fn queue(&self, bytes: u64, batches: usize, limit: u64) {
        self.bytes.store(bytes, Ordering::Relaxed);
        self.batches.store(batches as u64, Ordering::Relaxed);
        self.limit.store(limit, Ordering::Relaxed);
    }
    pub fn begin(&self, enabled: &[(&str, bool)]) -> u64 {
        let mut caps = self.capabilities.lock().unwrap_or_else(|e| e.into_inner());
        caps.generation += 1;
        caps.values = enabled
            .iter()
            .map(|(name, on)| {
                (
                    name.to_string(),
                    Capability {
                        path: String::new(),
                        state: if *on { "unknown" } else { "disabled" }.into(),
                        ..Default::default()
                    },
                )
            })
            .collect();
        caps.liveness.clear();
        caps.resources = None;
        caps.generation
    }
    pub fn capability(&self, generation: u64, name: &str, path: &str, state: &str) {
        self.set(
            generation,
            name,
            Capability {
                path: path.into(),
                state: state.into(),
                ..Default::default()
            },
        );
    }
    /// 带原因的降级。原因只能配 degraded；会进控制台与通知，控制字符和双向文本控制符换成 `?`，
    /// 再按字符边界截到 server 上限（超了整份快照会被拒），任何调用方都不会让服务端拒收健康上报
    #[cfg(target_os = "linux")]
    pub fn degraded(&self, generation: u64, name: &str, path: &str, reason: &str) {
        let reason: String = reason
            .chars()
            .map(|c| {
                if c.is_control() || is_bidi_control(c) {
                    '?'
                } else {
                    c
                }
            })
            .collect();
        let reason = &reason[..reason.floor_char_boundary(MAX_REASON)];
        self.set(
            generation,
            name,
            Capability {
                path: path.into(),
                state: "degraded".into(),
                reason: Some(reason.into()),
                ..Default::default()
            },
        );
    }
    fn set(&self, generation: u64, name: &str, capability: Capability) {
        let mut caps = self.capabilities.lock().unwrap_or_else(|e| e.into_inner());
        if caps.generation == generation {
            caps.values.insert(name.into(), capability);
        }
    }
    /// 活性检测的结论，旧一轮采集的不作数
    pub fn liveness(&self, generation: u64, name: &str, liveness: Liveness) {
        let mut caps = self.capabilities.lock().unwrap_or_else(|e| e.into_inner());
        if caps.generation == generation {
            caps.liveness.insert(name.into(), liveness);
        }
    }
    /// 主机资源样本，旧一轮采集的不作数
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    pub fn resources(&self, generation: u64, resources: crate::collector::Resources) {
        self.set_resources(generation, Instant::now(), resources);
    }
    fn set_resources(&self, generation: u64, at: Instant, resources: crate::collector::Resources) {
        let mut caps = self.capabilities.lock().unwrap_or_else(|e| e.into_inner());
        if caps.generation == generation {
            caps.resources = Some((at, resources));
        }
    }
    fn fresh_resources(&self) -> Option<crate::collector::Resources> {
        let caps = self.capabilities.lock().unwrap_or_else(|e| e.into_inner());
        let (at, resources) = caps.resources.as_ref()?;
        (at.elapsed() <= RESOURCES_MAX_AGE).then(|| resources.clone())
    }
    fn capabilities(&self) -> BTreeMap<String, Capability> {
        let caps = self.capabilities.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = caps.values.clone();
        for (name, l) in &caps.liveness {
            let Some(c) = out.get_mut(name) else {
                continue;
            };
            c.recoveries = l.recoveries;
            if let Some(reason) = l.reason
                && (c.state == "active" || c.state == "degraded")
            {
                c.state = "degraded".into();
                c.reason = Some(reason.into());
                c.rebuilds = l.rebuilds;
            }
        }
        out
    }
    fn json(&self) -> String {
        // 响应能力仅随快照上报，不参与采集通道的活性或降级判定。
        let mut capabilities = self.capabilities();
        let active = crate::respond::netblock::lease_available();
        capabilities.insert(
            "netblock".into(),
            Capability {
                path: if active { "nft-lease" } else { "" }.into(),
                state: if active { "active" } else { "unavailable" }.into(),
                ..Default::default()
            },
        );
        let snapshot = Snapshot {
            receipts: self
                .receipts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            boot_id: self.boot_id.clone(),
            sequence: self.sequence.fetch_add(1, Ordering::Relaxed) + 1,
            reported_unix_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            queue_bytes: self.bytes.load(Ordering::Relaxed),
            queue_batches: self.batches.load(Ordering::Relaxed),
            queue_limit_bytes: self.limit.load(Ordering::Relaxed),
            dropped_events: self.dropped.load(Ordering::Relaxed),
            write_blocked: self.write_blocked.load(Ordering::Relaxed),
            capabilities,
            stopping: self
                .stopping
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            resources: self.fresh_resources(),
        };
        serde_json::to_string(&snapshot).expect("状态快照不含非 JSON 类型")
    }
}

pub async fn report(
    mut client: AgentServiceClient<tonic::transport::Channel>,
    agent_id: String,
    health: Arc<Health>,
) {
    loop {
        if let Err(err) = send(&mut client, &agent_id, &health, Duration::from_secs(5)).await {
            if err.code() == tonic::Code::Unimplemented {
                eprintln!("服务端尚不支持采集状态上报");
                return;
            }
            eprintln!("采集状态上报失败：{}", err.code());
        }
        tokio::time::sleep(Duration::from_secs(15)).await;
    }
}

/// 上报一次当前状态；每次都取新的 sequence 与时间，服务端按此判新旧
pub async fn send(
    client: &mut AgentServiceClient<tonic::transport::Channel>,
    agent_id: &str,
    health: &Health,
    timeout: Duration,
) -> Result<(), tonic::Status> {
    let mut request = tonic::Request::new(pb::HealthRequest {
        agent_id: agent_id.to_string(),
        health_json: health.json(),
    });
    request.set_timeout(timeout);
    // set_timeout 只是告诉服务端的 grpc-timeout，本端不强制；停止时要硬上限，外层再计时
    tokio::time::timeout(timeout, client.report_health(request))
        .await
        .map_err(|_| tonic::Status::deadline_exceeded("采集状态上报超时"))??;
    health
        .last_contact_ms
        .store(crate::status_proto::now_ms(), Ordering::Relaxed);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn old_collector_cannot_overwrite_new_configuration() {
        let health = Health::new();
        let first = health.begin(&[("process", true)]);
        health.capability(first, "process", "poll", "degraded");
        let next = health.begin(&[("process", true), ("network", false)]);
        health.capability(first, "process", "etw", "active");
        let value: serde_json::Value = serde_json::from_str(&health.json()).unwrap();
        assert_eq!(value["capabilities"]["netblock"]["state"], "unavailable");
        assert_eq!(value["capabilities"]["process"]["state"], "unknown");
        assert_eq!(value["capabilities"]["network"]["state"], "disabled");
        health.capability(next, "process", "netlink", "active");
        health.dropped.fetch_add(2, Ordering::Relaxed);
        let value: serde_json::Value = serde_json::from_str(&health.json()).unwrap();
        assert_eq!(value["droppedEvents"], 2);
        assert_eq!(value["sequence"], 2);
    }

    #[test]
    fn stopping_is_reported_only_after_stop_with_newer_sequence() {
        let health = Health::new();
        let before: serde_json::Value = serde_json::from_str(&health.json()).unwrap();
        assert!(before.get("stopping").is_none(), "平时不带停止字段");
        health.stopping(Stopping {
            at_unix_ms: 1_700_000_000_123,
            signal: "SIGTERM",
            sender_pid: 1,
            sender_comm: "systemd".into(),
            system_state: "running".into(),
            shutdown: false,
        });
        let after: serde_json::Value = serde_json::from_str(&health.json()).unwrap();
        assert!(after["sequence"].as_u64() > before["sequence"].as_u64());
        assert!(after["reportedUnixMs"].as_u64() >= before["reportedUnixMs"].as_u64());
        assert_eq!(
            after["stopping"],
            serde_json::json!({
                "atUnixMs": 1_700_000_000_123_i64,
                "signal": "SIGTERM",
                "senderPid": 1,
                "senderComm": "systemd",
                "systemState": "running",
                "shutdown": false,
            })
        );
    }

    /// 带原因的降级照常上报，原因超过 server 上限时按字符边界截断；换回普通状态即撤掉原因
    #[cfg(target_os = "linux")]
    #[test]
    fn degraded_carries_bounded_reason() {
        let health = Health::new();
        let generation = health.begin(&[("software", true)]);
        health.degraded(generation, "software", "rpm", &"包".repeat(100));
        let value: serde_json::Value = serde_json::from_str(&health.json()).unwrap();
        let software = &value["capabilities"]["software"];
        assert_eq!(software["state"], "degraded");
        assert_eq!(software["path"], "rpm");
        let reason = software["reason"].as_str().unwrap();
        assert!(reason.len() <= 256 && reason.chars().all(|c| c == '包'));
        assert_eq!(reason.len(), 255, "三字节字符退到边界");
        health.degraded(generation, "software", "rpm", "a\tb\u{202E}c\u{1b}");
        let value: serde_json::Value = serde_json::from_str(&health.json()).unwrap();
        assert_eq!(
            value["capabilities"]["software"]["reason"], "a?b?c?",
            "控制字符与双向控制符被替换"
        );
        health.degraded(generation - 1, "software", "rpm", "旧一轮");
        health.capability(generation, "software", "rpm", "active");
        let value: serde_json::Value = serde_json::from_str(&health.json()).unwrap();
        assert!(value["capabilities"]["software"].get("reason").is_none());
    }

    fn sample() -> crate::collector::Resources {
        crate::collector::Resources {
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
            disks: Vec::new(),
        }
    }

    /// 平时不带 resources；有样本才带，样本过期、旧一轮的样本、新一轮开始后都不带
    #[test]
    fn resources_only_when_fresh_and_current() {
        let health = Health::new();
        let generation = health.begin(&[("process", true)]);
        let value: serde_json::Value = serde_json::from_str(&health.json()).unwrap();
        assert!(value.get("resources").is_none(), "选配关闭时不出现");

        health.set_resources(generation - 1, Instant::now(), sample());
        let value: serde_json::Value = serde_json::from_str(&health.json()).unwrap();
        assert!(value.get("resources").is_none(), "旧一轮的样本不作数");

        health.set_resources(generation, Instant::now(), sample());
        let value: serde_json::Value = serde_json::from_str(&health.json()).unwrap();
        assert_eq!(value["resources"]["memTotalBytes"], 8);

        let old = Instant::now()
            .checked_sub(RESOURCES_MAX_AGE + Duration::from_secs(1))
            .unwrap();
        health.set_resources(generation, old, sample());
        let value: serde_json::Value = serde_json::from_str(&health.json()).unwrap();
        assert!(value.get("resources").is_none(), "超过 5 分钟没更新就不带");

        health.set_resources(generation, Instant::now(), sample());
        health.begin(&[("process", true)]);
        let value: serde_json::Value = serde_json::from_str(&health.json()).unwrap();
        assert!(value.get("resources").is_none(), "重连后新一轮从头采");
    }

    fn silent(rebuilds: u32, recoveries: u32) -> Liveness {
        Liveness {
            reason: Some("收不到"),
            rebuilds,
            recoveries,
        }
    }

    /// 静默叠加在自报状态上：active 变 degraded 并带原因与重建次数，撤掉后回到 active、
    /// 只留恢复次数；不可用的路径不受影响，旧一轮采集的结论不作数
    #[test]
    fn silence_overlays_reported_state() {
        let health = Health::new();
        let generation = health.begin(&[("process", true), ("files", true)]);
        health.capability(generation, "process", "etw", "active");
        health.capability(generation, "files", "rdcw", "unavailable");
        health.liveness(generation, "process", silent(2, 0));
        health.liveness(generation, "files", silent(1, 0));
        health.liveness(generation - 1, "network", silent(0, 0));
        let value: serde_json::Value = serde_json::from_str(&health.json()).unwrap();
        let process = &value["capabilities"]["process"];
        assert_eq!(process["state"], "degraded");
        assert_eq!(process["path"], "etw");
        assert_eq!(process["reason"], "收不到");
        assert_eq!(process["rebuilds"], 2);
        assert!(process.get("recoveries").is_none(), "零次不上报");
        let files = &value["capabilities"]["files"];
        assert_eq!(files["state"], "unavailable");
        assert!(files.get("reason").is_none());
        assert!(files.get("rebuilds").is_none(), "重建次数只跟着原因");
        assert!(value["capabilities"].get("network").is_none());

        let recovered = Liveness {
            recoveries: 1,
            ..Default::default()
        };
        health.liveness(generation, "process", recovered);
        let value: serde_json::Value = serde_json::from_str(&health.json()).unwrap();
        let process = &value["capabilities"]["process"];
        assert_eq!(process["state"], "active");
        assert!(process.get("reason").is_none());
        assert!(process.get("rebuilds").is_none());
        assert_eq!(process["recoveries"], 1, "已自动恢复，第 1 次");

        health.liveness(generation, "process", silent(1, 1));
        let next = health.begin(&[("process", true)]);
        health.capability(next, "process", "etw", "active");
        let value: serde_json::Value = serde_json::from_str(&health.json()).unwrap();
        assert_eq!(
            value["capabilities"]["process"]["state"], "active",
            "新一轮采集从头判断"
        );
    }
}
