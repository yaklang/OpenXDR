//! 卸载 agent：平台下发的签名指令，或本机卸载脚本先调 `openxdr-agent uninstall-check`。
//!
//! 本机还有生效中的处置就拒绝：卸载等于悄悄撤掉它们，Linux 的隔离表开机后也没人恢复。
//! 卸载本身交给系统几秒后执行同一份卸载脚本（server/internal/enroll 下发给主机的那份），
//! agent 先回执，再被脚本停掉；回执成功后平台自动下线这台主机。

use std::path::Path;

use super::Outcome;
use crate::pb::Command;

#[cfg(target_os = "linux")]
const SCRIPT: &str = include_str!("../../../server/internal/enroll/uninstall.sh");
#[cfg(target_os = "windows")]
const SCRIPT: &str = include_str!("../../../server/internal/enroll/uninstall.ps1");

/// 本机仍在生效的处置（人读的名字）；空表示可以卸载
pub fn leftovers() -> Vec<&'static str> {
    let env = crate::enroll::default_env_file();
    let mut out = Vec::new();
    // Linux 的隔离表重启即丢，由 agent 开机按落盘副本恢复：副本还在就算隔离着
    if super::host_isolated()
        || (cfg!(target_os = "linux") && env.with_file_name("isolation.nft").exists())
    {
        out.push("主机隔离");
    }
    if network_blocked(&env) {
        out.push("网络封锁");
    }
    if exec_blocked(&env) {
        out.push("执行拦截");
    }
    if quarantined(&crate::delivery::state_root().join("isolated-files")) {
        out.push("隔离文件");
    }
    out
}

/// 本机卸载脚本的检查：有残留就列出来并返回非零
pub fn check() -> i32 {
    let left = leftovers();
    if left.is_empty() {
        return 0;
    }
    eprintln!("本机还有生效中的处置：{}", left.join("、"));
    1
}

pub fn uninstall(_cmd: &Command) -> Outcome {
    let left = leftovers();
    if !left.is_empty() {
        return Outcome::failed(format!(
            "本机还有生效中的处置：{}；先解除再卸载",
            left.join("、")
        ));
    }
    match schedule() {
        Ok(()) => Outcome::ok("已安排卸载：几秒后停止并删除 agent"),
        Err(e) => Outcome::failed(format!("安排卸载失败：{e}")),
    }
}

/// 封锁表的落盘副本：有元素才是还封着（全部解除后表还在，只是空的）
#[cfg(not(target_os = "windows"))]
fn network_blocked(env: &Path) -> bool {
    std::fs::read_to_string(env.with_file_name("netblock.nft"))
        .is_ok_and(|t| t.contains("elements"))
}

#[cfg(target_os = "windows")]
fn network_blocked(_env: &Path) -> bool {
    super::powershell(
        "@(Get-NetFirewallRule -Group 'OpenXDR Block' -ErrorAction SilentlyContinue).Count",
    )
    .is_ok_and(|n| n.trim() != "0")
}

/// 执行拦截的规则：Linux 存在 exec-block.json（规则数组），Windows 在 WDAC 策略 exec-block.xml 的 Deny 里
fn exec_blocked(env: &Path) -> bool {
    let json = std::fs::read(env.with_file_name("exec-block.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Vec<serde_json::Value>>(&b).ok());
    let xml = std::fs::read_to_string(env.with_file_name("exec-block.xml"));
    json.is_some_and(|rules| !rules.is_empty()) || xml.is_ok_and(|x| x.contains("<Deny "))
}

/// 隔离区里还有没恢复的文件（每份隔离记录一个 .json）
fn quarantined(store: &Path) -> bool {
    std::fs::read_dir(store).is_ok_and(|entries| {
        entries
            .flatten()
            .any(|e| e.path().extension().is_some_and(|x| x == "json"))
    })
}

/// 交给 systemd 的临时单元：不随 agent 服务停止而被杀，5 秒后执行，给回执留出发送时间
#[cfg(target_os = "linux")]
fn schedule() -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let path = "/run/openxdr-agent-uninstall.sh";
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o700)
        .open(path)
        .map_err(|e| format!("写卸载脚本失败：{e}"))?;
    f.write_all(SCRIPT.as_bytes())
        .map_err(|e| format!("写卸载脚本失败：{e}"))?;
    // 定时器默认精度一分钟，不改的话「5 秒后」可能拖到将近一分钟
    let out = std::process::Command::new("systemd-run")
        .args([
            "--unit=openxdr-agent-uninstall",
            "--collect",
            "--on-active=5",
            "--timer-property=AccuracySec=1s",
            "/bin/sh",
            path,
        ])
        .output()
        .map_err(|e| format!("无法执行 systemd-run：{e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

/// 交给一次性计划任务（SYSTEM）：agent 自己的计划任务停掉时它不受影响，10 秒后执行。
/// 脚本带 UTF-8 BOM 落盘：Windows PowerShell 5 读没有 BOM 的文件按本地代码页解码，中文会把语法搅乱。
/// 落在 agent 目录（安装时已收紧到只留 SYSTEM 与管理员）：%SystemRoot%\Temp 普通用户能建文件，
/// 预先占住同名文件就能在执行前改写，等于以 SYSTEM 跑他的脚本
#[cfg(target_os = "windows")]
fn schedule() -> Result<(), String> {
    let path = crate::enroll::default_env_file().with_file_name("openxdr-agent-uninstall.ps1");
    let path = path.to_string_lossy().into_owned();
    if path.contains('\'') {
        return Err("agent 目录路径含单引号，无法安全地拼进计划任务".into());
    }
    std::fs::write(&path, format!("\u{feff}{SCRIPT}"))
        .map_err(|e| format!("写卸载脚本失败：{e}"))?;
    // 默认设置下用电池时任务不启动：agent 已回执、平台已下线，主机上却什么都没发生
    super::powershell(&format!(
        "$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -File \"{path}\"'; \
         $t = New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds(10); \
         $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable; \
         Register-ScheduledTask -TaskName 'OpenXDR Agent Uninstall' -Action $a -Trigger $t -Settings $s -User 'SYSTEM' -RunLevel Highest -Force | Out-Null"
    ))
    .map(|_| ())
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn schedule() -> Result<(), String> {
    Err("这个系统不支持远程卸载".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("openxdr-uninstall-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn empty_state_has_nothing_left() {
        let d = temp();
        let env = d.join("agent.env");
        assert!(!exec_blocked(&env));
        assert!(!quarantined(&d.join("isolated-files")));
        #[cfg(not(target_os = "windows"))]
        assert!(!network_blocked(&env));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn exec_block_rules_count_only_when_present() {
        let d = temp();
        let env = d.join("agent.env");
        std::fs::write(d.join("exec-block.json"), "[]").unwrap();
        assert!(!exec_blocked(&env), "全部解除后的空数组不算");
        std::fs::write(d.join("exec-block.json"), r#"[{"path":"/tmp/x"}]"#).unwrap();
        assert!(exec_blocked(&env));
        std::fs::remove_file(d.join("exec-block.json")).unwrap();
        std::fs::write(
            d.join("exec-block.xml"),
            "<SiPolicy><FileRules /></SiPolicy>",
        )
        .unwrap();
        assert!(!exec_blocked(&env), "只剩基础策略不算");
        std::fs::write(
            d.join("exec-block.xml"),
            r#"<FileRules><Deny ID="ID_DENY_1" /></FileRules>"#,
        )
        .unwrap();
        assert!(exec_blocked(&env));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn quarantine_counts_records_not_stray_files() {
        let d = temp();
        let store = d.join("isolated-files");
        std::fs::create_dir_all(&store).unwrap();
        std::fs::write(store.join("x.bin.tmp"), "").unwrap();
        assert!(!quarantined(&store));
        std::fs::write(store.join("id.json"), "{}").unwrap();
        assert!(quarantined(&store));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn netblock_counts_only_with_elements() {
        let d = temp();
        let env = d.join("agent.env");
        std::fs::write(
            d.join("netblock.nft"),
            "table inet openxdr_block {\n  set blocked4 {\n    type ipv4_addr\n  }\n}\n",
        )
        .unwrap();
        assert!(!network_blocked(&env), "全部解除后的空表不算");
        std::fs::write(
            d.join("netblock.nft"),
            "table inet openxdr_block {\n  set blocked4 {\n    elements = { 192.0.2.1 }\n  }\n}\n",
        )
        .unwrap();
        assert!(network_blocked(&env));
        std::fs::remove_dir_all(d).unwrap();
    }

    /// 内嵌的卸载脚本语法正确，且只删 agent 自己的东西
    #[cfg(target_os = "linux")]
    #[test]
    fn embedded_script_parses_and_keeps_sensor_files() {
        let out = std::process::Command::new("sh")
            .args(["-n", "-c", SCRIPT])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(SCRIPT.contains("sensor.env"));
        assert!(!SCRIPT.contains("sensor.crt"), "不应碰探针的证书");
    }
}
