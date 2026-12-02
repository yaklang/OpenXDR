//! 停止信号与停止原因：收到 SIGTERM/SIGINT（Windows 为 CTRL_C/CTRL_BREAK）时记下是谁发的，
//! 发信号方是 systemd（pid 1）时再看系统是否在关机，供最后一次健康上报区分「被停止」与「关机」。
use std::time::Duration;

use crate::health::Stopping;

/// 收到的停止信号：信号名与发信号方 pid（0 为未知，如终端 Ctrl-C 由内核发出、Windows 拿不到）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Received {
    pub signal: &'static str,
    pub sender_pid: u32,
}

#[cfg(unix)]
static SENDER: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// 等待停止信号。Linux 先挂一个只记 siginfo.si_pid 的动作，再让 tokio 挂唤醒；
/// signal-hook-registry 按注册顺序在同一次信号处理里依次执行，任务被唤醒时发信号方已记下
pub async fn signal() -> Received {
    #[cfg(unix)]
    {
        use std::sync::atomic::Ordering;
        use tokio::signal::unix::{SignalKind, signal};
        for sig in [libc::SIGTERM, libc::SIGINT] {
            // SAFETY: 动作里只做一次原子写，是异步信号安全的；si_pid 对 kill/sigqueue 发来的信号有效，
            // 内核自己发的信号该字段为 0，正好表示未知
            let registered = unsafe {
                signal_hook_registry::register_sigaction(sig, |info: &libc::siginfo_t| {
                    SENDER.store(info.si_pid(), Ordering::SeqCst)
                })
            };
            if let Err(err) = registered {
                crate::exit(&format!("无法记录停止信号来源：{err}"));
            }
        }
        let mut terminate = signal(SignalKind::terminate())
            .unwrap_or_else(|err| crate::exit(&format!("无法监听停止信号：{err}")));
        let mut interrupt = signal(SignalKind::interrupt())
            .unwrap_or_else(|err| crate::exit(&format!("无法监听中断信号：{err}")));
        let signal = tokio::select! {
            _ = terminate.recv() => "SIGTERM",
            _ = interrupt.recv() => "SIGINT",
        };
        Received {
            signal,
            sender_pid: u32::try_from(SENDER.load(Ordering::SeqCst)).unwrap_or(0),
        }
    }
    #[cfg(windows)]
    {
        let mut interrupt = tokio::signal::windows::ctrl_c()
            .unwrap_or_else(|err| crate::exit(&format!("无法监听中断信号：{err}")));
        let mut terminate = tokio::signal::windows::ctrl_break()
            .unwrap_or_else(|err| crate::exit(&format!("无法监听停止信号：{err}")));
        let signal = tokio::select! {
            _ = terminate.recv() => "CTRL_BREAK",
            _ = interrupt.recv() => "CTRL_C",
        };
        Received {
            signal,
            sender_pid: 0,
        }
    }
}

/// 补全停止原因：发信号方进程名；发信号方是 systemd 时再问系统状态（每条 systemctl 至多 500ms）
pub async fn describe(received: Received) -> Stopping {
    let sender_comm = match received.sender_pid {
        0 => String::new(),
        pid => std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .map(|comm| clean(&comm, 256))
            .unwrap_or_default(),
    };
    let (system_state, shutdown) = if received.sender_pid == 1 {
        let (state, target) = tokio::join!(
            systemctl(&["is-system-running"]),
            systemctl(&["is-active", "shutdown.target"])
        );
        let shutdown = is_shutdown(&state, &target);
        (clean(&state, 64), shutdown)
    } else {
        (String::new(), false)
    };
    Stopping {
        at_unix_ms: crate::status_proto::now_ms() as i64,
        signal: received.signal,
        sender_pid: received.sender_pid,
        sender_comm,
        system_state,
        shutdown,
    }
}

/// 只有系统确实在关机才算关机：`is-system-running` 为 stopping，或 shutdown.target 已激活/激活中。
/// degraded 等非 running 状态很常见，不能当关机
/// 进程名可被 prctl(PR_SET_NAME) 改成带控制字符的，服务端会拒收整份上报、停止告知就此丢失：
/// 控制字符换成 `?`，按字符边界截到 max 字节内
fn clean(raw: &str, max: usize) -> String {
    let mut out = String::new();
    for c in raw
        .trim()
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
    {
        if out.len() + c.len_utf8() > max {
            break;
        }
        out.push(c);
    }
    out
}

fn is_shutdown(system_state: &str, shutdown_target: &str) -> bool {
    system_state.trim() == "stopping" || matches!(shutdown_target.trim(), "active" | "activating")
}

/// systemctl 的标准输出（去掉首尾空白）；非 running 时退出码非零但照样有输出。超时或起不来为空
async fn systemctl(args: &[&str]) -> String {
    let output = tokio::process::Command::new("systemctl")
        .args(args)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    match tokio::time::timeout(Duration::from_millis(500), output).await {
        Ok(Ok(output)) => String::from_utf8_lossy(&output.stdout).trim().to_string(),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_stopping_or_shutdown_target_counts_as_shutdown() {
        assert!(is_shutdown("stopping\n", "inactive\n"));
        assert!(is_shutdown("", "active"));
        assert!(is_shutdown("degraded", "activating\n"));
        for state in [
            "running",
            "degraded",
            "starting",
            "initializing",
            "maintenance",
            "offline",
            "unknown",
            "",
        ] {
            assert!(!is_shutdown(state, "inactive"), "{state} 不算关机");
            assert!(!is_shutdown(state, ""), "{state} 不算关机");
        }
    }

    #[tokio::test]
    async fn unknown_sender_has_no_comm_or_system_state() {
        let stopping = describe(Received {
            signal: "SIGINT",
            sender_pid: 0,
        })
        .await;
        assert_eq!(stopping.signal, "SIGINT");
        assert_eq!(stopping.sender_comm, "");
        assert_eq!(stopping.system_state, "");
        assert!(!stopping.shutdown);
        assert!(stopping.at_unix_ms > 0);
    }

    #[test]
    fn clean_replaces_control_chars_and_bounds_length() {
        assert_eq!(clean("ba\tsh\x01\n", 256), "ba?sh?");
        assert_eq!(clean(&"进".repeat(100), 256).len(), 255);
        assert_eq!(clean(" systemd\n", 256), "systemd");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn sender_comm_comes_from_proc() {
        let me = std::fs::read_to_string("/proc/self/comm").unwrap();
        let stopping = describe(Received {
            signal: "SIGTERM",
            sender_pid: std::process::id(),
        })
        .await;
        assert_eq!(stopping.sender_comm, me.trim());
        assert_eq!(stopping.system_state, "", "非 systemd 发来的不查系统状态");
    }
}
