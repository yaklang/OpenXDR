//! 按需扫描文件：计算 SHA-256 与 TLSH 模糊哈希，并在本机装了 ClamAV / YARA 时执行扫描。
//!
//! 扫描结果以 JSON 写入 stdout，detail 给出一行摘要。扫描器不可用或出错只降级记录，
//! 不让整条指令失败——哈希能算出来就仍有价值；但有扫描器没跑成就不下「干净」的结论。
//! target 是文件绝对路径（server 已校验），agent 侧仍按 quarantine 的口径拒绝相对路径、`..`、伪文件系统与符号链接。
//! 文件只打开一次，哈希与两个扫描器用的都是这个句柄：路径中途被换掉也不会各看各的文件。

use std::fs::{self, File};
use std::io::{Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::SystemTime;

use serde::Serialize;
use tokio::process::{Child, Command as Proc};
use tokio::time::Instant;

use super::{Outcome, Output, exec};
use crate::collector::hash::{self, FileHashes};
use crate::pb::{Command, command_result::Status};

const DEFAULT_CLAMDSCAN: &str = "clamdscan";
const DEFAULT_YARA: &str = "yara";
const DEFAULT_YARA_RULES: &str = "/var/lib/openxdr/yara/rules";
/// clamd 对超过 MaxFileSize 的文件不扫描、直接回 OK，clamdscan 分不出来。发行版自带配置常见的是 25 MiB，
/// 超过它的 OK 不算干净
const CLAMAV_TRUSTED_SIZE: u64 = 25 * 1024 * 1024;
/// 扫描器从标准输入拿文件：clamdscan 把描述符交给 clamd（clamd 自己常没有权限按路径读），yara 重新打开同一个 inode
#[cfg(target_os = "linux")]
const STDIN_PATH: &str = "/proc/self/fd/0";

/// 本机扫描器配置（环境变量可覆盖，默认指向常见安装路径）
#[derive(Debug, Clone)]
struct ScanConfig {
    clamdscan: String,
    yara: String,
    yara_rules: PathBuf,
}

impl ScanConfig {
    fn from_env() -> Self {
        let env_or = |key: &str, default: &str| {
            std::env::var(key)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| default.to_string())
        };
        Self {
            clamdscan: env_or("OPENXDR_CLAMDSCAN", DEFAULT_CLAMDSCAN),
            yara: env_or("OPENXDR_YARA", DEFAULT_YARA),
            yara_rules: PathBuf::from(env_or("OPENXDR_YARA_RULES", DEFAULT_YARA_RULES)),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct EngineResult {
    engine: &'static str,
    verdict: &'static str,
    signature: String,
}

#[derive(Debug, Serialize)]
struct ScanReport {
    path: String,
    size: u64,
    sha256: String,
    tlsh: String,
    #[serde(rename = "hashSkipped")]
    hash_skipped: bool,
    verdict: &'static str,
    engines: Vec<EngineResult>,
    detail: String,
}

enum ToolResult {
    /// 扫描器执行完成，带退出码与输出
    Done {
        exit_code: i32,
        stdout: String,
        stderr: String,
    },
    /// 可执行文件不存在（视为本机未安装）
    Missing,
    /// 启动失败、超时或等待失败
    Failed(String),
}

pub async fn run(cmd: &Command) -> Outcome {
    let cfg = ScanConfig::from_env();
    run_with(cmd, &cfg).await
}

async fn run_with(cmd: &Command, cfg: &ScanConfig) -> Outcome {
    let target = cmd.target.trim();
    if target.is_empty() {
        return Outcome::failed("未指定扫描目标");
    }
    let path = Path::new(target);
    // 读不了就明确失败，不拿空哈希冒充结果
    let (file, before) = match validate_target(path).and_then(|()| open_target(path)) {
        Ok(opened) => opened,
        Err(e) => return Outcome::failed(e),
    };
    let size = before.1;
    // 哈希与两个扫描器共用一个期限
    let deadline = Instant::now() + exec::timeout_of(cmd.timeout_ms);
    let mut engines = Vec::new();
    let mut notes = Vec::new();

    let hash_skipped = size > hash::MAX_FILE_SIZE;
    let hashes = if hash_skipped {
        None
    } else {
        hash_file(&file, deadline).await
    };

    let subject = Subject {
        path: target,
        file: &file,
        deadline,
    };
    match run_clamav(&cfg.clamdscan, &subject).await {
        Ok(Some(engine)) if engine.verdict == "clean" && size > CLAMAV_TRUSTED_SIZE => {
            notes.push("clamav: 文件超过 25 MiB，可能超出 clamd 的扫描上限，未命中不算干净".into())
        }
        Ok(Some(engine)) => engines.push(engine),
        Ok(None) => {}
        Err(note) => notes.push(note),
    }
    let rules = yara_rule_files(&cfg.yara_rules);
    if !rules.is_empty() {
        match run_yara(&cfg.yara, &rules, &subject).await {
            Ok(Some(engine)) => engines.push(engine),
            Ok(None) => {}
            Err(note) => notes.push(note),
        }
    }
    if !unchanged(&file, before, path) {
        notes.push("扫描期间文件被修改或替换，结论可能不适用于现在的文件".into());
    }

    let verdict = aggregate_verdict(&engines, !notes.is_empty());
    let detail = build_detail(hashes.as_ref(), hash_skipped, verdict, &engines, &notes);
    let report = ScanReport {
        path: target.to_string(),
        size,
        sha256: hashes
            .as_ref()
            .map(|h| h.sha256.clone())
            .unwrap_or_default(),
        tlsh: hashes
            .as_ref()
            .and_then(|h| h.tlsh.clone())
            .unwrap_or_default(),
        hash_skipped,
        verdict,
        engines,
        detail: detail.clone(),
    };
    let stdout = serde_json::to_string(&report).unwrap_or_default();
    Outcome {
        status: Status::Succeeded,
        detail,
        output: Output {
            exit_code: 0,
            stdout,
            stderr: String::new(),
            truncated: false,
        },
    }
}

/// 文件内容有没有变的依据：设备号、inode、ctime 与大小、mtime
type FileVersion = ((u64, u64, i64, i64), u64, Option<SystemTime>);

fn file_version(meta: &fs::Metadata) -> FileVersion {
    (hash::identity(meta), meta.len(), meta.modified().ok())
}

/// 扫描结束时内容没动过，路径上也还是打开时的那个文件（改名替换可能与打开落在同一个时钟刻度，只看时间认不出）
fn unchanged(file: &File, before: FileVersion, path: &Path) -> bool {
    let inode = |v: &FileVersion| (v.0.0, v.0.1);
    file.metadata()
        .is_ok_and(|after| file_version(&after) == before)
        && fs::symlink_metadata(path).is_ok_and(|now| inode(&file_version(&now)) == inode(&before))
}

/// 打开目标：不跟随符号链接、不等命名管道的写端，再按句柄核对一遍，校验之后路径被换掉也拦得住
fn open_target(path: &Path) -> Result<(File, FileVersion), String> {
    let mut options = File::options();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|e| format!("读取目标文件失败：{e}"))?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let real = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .map_err(|e| format!("读取目标文件失败：{e}"))?;
        reject_pseudo(&real)?;
    }
    let meta = file
        .metadata()
        .map_err(|e| format!("读取目标文件失败：{e}"))?;
    if !meta.is_file() {
        return Err(format!("目标不是普通文件：{}", path.display()));
    }
    let version = file_version(&meta);
    Ok((file, version))
}

/// 在阻塞线程里算哈希，超过期限按算不出处理
async fn hash_file(file: &File, deadline: Instant) -> Option<FileHashes> {
    let file = file.try_clone().ok()?;
    let task = tokio::task::spawn_blocking(move || hash::file_hashes_uncached(file));
    tokio::time::timeout_at(deadline, task)
        .await
        .ok()?
        .ok()
        .flatten()
}

#[cfg(unix)]
fn reject_pseudo(path: &Path) -> Result<(), String> {
    match ["/proc", "/sys", "/dev", "/run"]
        .iter()
        .find(|root| path.starts_with(root))
    {
        Some(root) => Err(format!("{root} 下的文件不能扫描")),
        None => Ok(()),
    }
}

/// 校验路径：绝对路径、无 `..`、非伪文件系统、存在且是普通文件（拒绝符号链接）
fn validate_target(path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err(format!("扫描目标必须是绝对路径：{}", path.display()));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("扫描目标路径不允许包含 .. 路径段".into());
    }
    #[cfg(unix)]
    {
        reject_pseudo(path)?;
        if let Ok(resolved) = fs::canonicalize(path) {
            reject_pseudo(&resolved)?;
        }
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("目标文件不存在或无法访问：{}（{e}）", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "目标不是普通文件（符号链接、目录、设备不处理）：{}",
            path.display()
        ));
    }
    Ok(())
}

/// 一次扫描的对象：已打开的文件与总期限
struct Subject<'a> {
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    path: &'a str,
    file: &'a File,
    deadline: Instant,
}

/// 规则参数：配置的规则文件，或规则目录里的 .yar / .yara 文件。
/// yara 只接受规则文件、不接受目录；各文件给独立命名空间，不同文件里的同名规则才不会冲突
fn yara_rule_files(rules: &Path) -> Vec<String> {
    let mut files = if rules.is_file() {
        vec![rules.to_path_buf()]
    } else {
        fs::read_dir(rules)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().is_some_and(|x| x == "yar" || x == "yara"))
            .collect()
    };
    files.sort();
    files
        .iter()
        .enumerate()
        .map(|(i, p)| format!("r{i}:{}", p.display()))
        .collect()
}

/// 运行 ClamAV。返回 Ok(Some(engine)) 表示实际运行并得出结论；Ok(None) 表示未安装；
/// Err(note) 表示运行失败（降级记录，不影响整条指令）
async fn run_clamav(program: &str, subject: &Subject<'_>) -> Result<Option<EngineResult>, String> {
    #[cfg(target_os = "linux")]
    let args = ["--no-summary", "--fdpass", "-"];
    #[cfg(not(target_os = "linux"))]
    let args = ["--no-summary", subject.path];
    let out = match run_tool(program, &args, subject).await {
        ToolResult::Done {
            exit_code,
            stdout,
            stderr,
        } => (exit_code, stdout, stderr),
        ToolResult::Missing => return Ok(None),
        ToolResult::Failed(e) => return Err(format!("clamav: {e}")),
    };
    let (code, stdout, stderr) = out;
    match code {
        0 => Ok(Some(EngineResult {
            engine: "clamav",
            verdict: "clean",
            signature: String::new(),
        })),
        1 => Ok(Some(EngineResult {
            engine: "clamav",
            verdict: "malicious",
            signature: parse_clamav_signature(&stdout).unwrap_or_default(),
        })),
        other => Err(format!("clamav: 退出码 {other}{}", stderr_note(&stderr))),
    }
}

/// 运行 YARA，返回语义同 run_clamav。退出码只表示扫描有没有跑成（0 跑完，非 0 是规则或文件出错），
/// 命中与否看 stdout：每条命中一行，没有输出才是干净
async fn run_yara(
    program: &str,
    rules: &[String],
    subject: &Subject<'_>,
) -> Result<Option<EngineResult>, String> {
    #[cfg(target_os = "linux")]
    let target = STDIN_PATH;
    #[cfg(not(target_os = "linux"))]
    let target = subject.path;
    let mut args = vec!["-w"];
    args.extend(rules.iter().map(String::as_str));
    args.push(target);
    let out = match run_tool(program, &args, subject).await {
        ToolResult::Done {
            exit_code,
            stdout,
            stderr,
        } => (exit_code, stdout, stderr),
        ToolResult::Missing => return Ok(None),
        ToolResult::Failed(e) => return Err(format!("yara: {e}")),
    };
    let (code, stdout, stderr) = out;
    if code != 0 {
        return Err(format!("yara: 退出码 {code}{}", stderr_note(&stderr)));
    }
    let signature = parse_yara_rules(&stdout);
    Ok(Some(EngineResult {
        engine: "yara",
        verdict: if signature.is_empty() {
            "clean"
        } else {
            "malicious"
        },
        signature,
    }))
}

/// 解析 ClamAV stdout：找 `... FOUND` 行，取最后一个冒号后的文本、去掉尾部 ` FOUND`
fn parse_clamav_signature(stdout: &str) -> Option<String> {
    stdout
        .lines()
        .filter_map(|line| {
            let body = line.trim_end().strip_suffix(" FOUND")?;
            let sig = body.rsplit(':').next()?.trim();
            (!sig.is_empty()).then(|| sig.to_string())
        })
        .next_back()
}

/// 解析 YARA stdout：每行 `<rule> <file>`，取规则名；多条命中用逗号连接
fn parse_yara_rules(stdout: &str) -> String {
    let mut rules: Vec<String> = Vec::new();
    for line in stdout.lines() {
        let Some(rule) = line.split_whitespace().next() else {
            continue;
        };
        if !rules.iter().any(|r| r == rule) {
            rules.push(rule.to_string());
        }
    }
    rules.join(",")
}

fn stderr_note(stderr: &str) -> String {
    let msg = stderr.trim();
    if msg.is_empty() {
        return String::new();
    }
    let short: String = msg.chars().take(120).collect();
    format!("（{short}）")
}

/// 命中以任一扫描器为准；没有命中时，只要有扫描器没跑成（incomplete）就不能说干净
fn aggregate_verdict(engines: &[EngineResult], incomplete: bool) -> &'static str {
    if engines.iter().any(|e| e.verdict == "malicious") {
        return "malicious";
    }
    if engines.iter().any(|e| e.verdict == "suspicious") {
        return "suspicious";
    }
    if !incomplete && !engines.is_empty() && engines.iter().all(|e| e.verdict == "clean") {
        return "clean";
    }
    "unknown"
}

fn build_detail(
    hashes: Option<&FileHashes>,
    hash_skipped: bool,
    verdict: &str,
    engines: &[EngineResult],
    notes: &[String],
) -> String {
    let hash_part = match hashes {
        Some(h) => format!("sha256={}", h.sha256),
        None if hash_skipped => "sha256=skipped".to_string(),
        None => "sha256=unavailable".to_string(),
    };
    let mut summary = Vec::new();
    for e in engines {
        if !e.signature.is_empty() {
            summary.push(format!("{}: {}", e.engine, e.signature));
        } else {
            summary.push(format!("{}: {}", e.engine, e.verdict));
        }
    }
    if engines.is_empty() && notes.is_empty() {
        summary.push("未配置本机扫描器，仅计算哈希".to_string());
    }
    summary.extend(notes.iter().cloned());
    format!("{hash_part} verdict={verdict}（{}）", summary.join("；"))
}

/// 执行一个扫描器命令，标准输入是被扫描的文件；到期限仍未结束就终止并回收子进程
async fn run_tool(program: &str, args: &[&str], subject: &Subject<'_>) -> ToolResult {
    // 复制出来的句柄共用读位置，前面算哈希已经读到末尾
    let mut stdin = subject.file;
    let stdin = match stdin
        .seek(SeekFrom::Start(0))
        .and_then(|_| subject.file.try_clone())
    {
        Ok(f) => f,
        Err(e) => return ToolResult::Failed(format!("读取目标文件失败：{e}")),
    };
    let mut proc = Proc::new(program);
    proc.args(args)
        .stdin(Stdio::from(stdin))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    proc.process_group(0);
    let mut child = match proc.spawn() {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return ToolResult::Missing,
        Err(e) => return ToolResult::Failed(format!("启动失败：{e}")),
    };
    let pgid = child.id();
    let (out, err) = (child.stdout.take(), child.stderr.take());
    let collected = tokio::time::timeout_at(subject.deadline, async {
        tokio::join!(exec::read_capped(out), exec::read_capped(err), child.wait())
    })
    .await;
    let Ok(((stdout, _), (stderr, _), waited)) = collected else {
        kill_scanner(&mut child, pgid).await;
        return ToolResult::Failed("到扫描期限仍未结束，已终止".into());
    };
    match waited {
        Ok(status) => ToolResult::Done {
            exit_code: status.code().unwrap_or(-1),
            stdout,
            stderr,
        },
        Err(e) => ToolResult::Failed(format!("等待进程失败：{e}")),
    }
}

async fn kill_scanner(child: &mut Child, pgid: Option<u32>) {
    exec::kill_tree(child, pgid).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pb::Command;
    #[cfg(unix)]
    use sha2::Digest;
    #[cfg(unix)]
    use std::io::Write;
    #[cfg(unix)]
    use std::time::Duration;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("openxdr_scan_{tag}_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn sample_file(dir: &Path) -> (PathBuf, Vec<u8>) {
        let path = dir.join("sample.bin");
        let content: Vec<u8> = (0..4096u32)
            .map(|i| (i.wrapping_mul(31) % 251) as u8)
            .collect();
        fs::write(&path, &content).unwrap();
        (path, content)
    }

    fn scan_cmd(target: &str) -> Command {
        Command {
            id: "scan-1".to_string(),
            kind: crate::pb::CommandKind::ScanFile as i32,
            target: target.to_string(),
            ..Default::default()
        }
    }

    fn no_scanners() -> ScanConfig {
        ScanConfig {
            clamdscan: "/nonexistent/openxdr-clamdscan".to_string(),
            yara: "/nonexistent/openxdr-yara".to_string(),
            yara_rules: PathBuf::from("/nonexistent/openxdr-yara-rules"),
        }
    }

    #[cfg(unix)]
    fn report(outcome: &Outcome) -> serde_json::Value {
        serde_json::from_str(&outcome.output.stdout).unwrap()
    }

    #[test]
    fn parses_clamav_signature_after_last_colon() {
        let out = "/tmp/eicar.com: Eicar-Test-Signature FOUND\n";
        assert_eq!(
            parse_clamav_signature(out).as_deref(),
            Some("Eicar-Test-Signature")
        );
        let win = "C:\\Windows\\x.exe: Win.Test.EICAR_HDB-1 FOUND\n";
        assert_eq!(
            parse_clamav_signature(win).as_deref(),
            Some("Win.Test.EICAR_HDB-1")
        );
        assert_eq!(parse_clamav_signature("clean\n"), None);
    }

    #[test]
    fn parses_yara_rule_names() {
        let out = "Eicar_Test /tmp/eicar.com\nSecond_Rule /tmp/eicar.com\n";
        assert_eq!(parse_yara_rules(out), "Eicar_Test,Second_Rule");
        assert_eq!(parse_yara_rules(""), "");
    }

    #[cfg(unix)]
    fn fake_scanner(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        let mut f = fs::File::create(&path).unwrap();
        f.write_all(format!("#!/bin/sh\n{body}\n").as_bytes())
            .unwrap();
        drop(f);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fake_scanners_report_malicious_and_parse_signature() {
        let dir = temp_dir("fake");
        let (file, content) = sample_file(&dir);
        let clam = fake_scanner(
            &dir,
            "clamdscan",
            r#"for a in "$@"; do p="$a"; done
echo "$p: Eicar-Test-Signature FOUND"
exit 1"#,
        );
        let yara = fake_scanner(
            &dir,
            "yara",
            r#"for a in "$@"; do p="$a"; done
echo "Eicar_Test $p"
exit 0"#,
        );
        let rules = dir.join("rules");
        fs::create_dir_all(&rules).unwrap();
        fs::write(
            rules.join("test.yar"),
            "rule Eicar_Test { condition: true }",
        )
        .unwrap();
        let cfg = ScanConfig {
            clamdscan: clam.to_string_lossy().into_owned(),
            yara: yara.to_string_lossy().into_owned(),
            yara_rules: rules,
        };
        let outcome = run_with(&scan_cmd(file.to_str().unwrap()), &cfg).await;
        assert_eq!(outcome.status, Status::Succeeded);
        let v = report(&outcome);
        assert_eq!(v["verdict"], "malicious");
        assert_eq!(v["hashSkipped"], false);
        assert_eq!(v["size"], content.len());
        assert_eq!(v["sha256"].as_str().map(str::len), Some(64));
        assert_eq!(v["tlsh"].as_str().map(str::len), Some(70));
        assert_eq!(v["engines"][0]["engine"], "clamav");
        assert_eq!(v["engines"][0]["verdict"], "malicious");
        assert_eq!(v["engines"][0]["signature"], "Eicar-Test-Signature");
        assert_eq!(v["engines"][1]["engine"], "yara");
        assert_eq!(v["engines"][1]["verdict"], "malicious");
        assert_eq!(v["engines"][1]["signature"], "Eicar_Test");
        assert!(outcome.detail.contains("verdict=malicious"));
        assert!(outcome.detail.contains("Eicar-Test-Signature"));
        assert_eq!(v["detail"], outcome.detail);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn clean_scanners_yield_clean() {
        let dir = temp_dir("clean");
        let (file, _) = sample_file(&dir);
        let clam = fake_scanner(&dir, "clamdscan", "exit 0");
        let yara = fake_scanner(&dir, "yara", "exit 0");
        let rules = dir.join("rules.yar");
        fs::write(&rules, "rule X { condition: false }").unwrap();
        let cfg = ScanConfig {
            clamdscan: clam.to_string_lossy().into_owned(),
            yara: yara.to_string_lossy().into_owned(),
            yara_rules: rules,
        };
        let outcome = run_with(&scan_cmd(file.to_str().unwrap()), &cfg).await;
        assert_eq!(outcome.status, Status::Succeeded);
        let v = report(&outcome);
        assert_eq!(v["verdict"], "clean");
        assert_eq!(v["engines"].as_array().unwrap().len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    /// 用真实 yara 核对退出码与规则文件传法；本机没装就跳过，CI 装了
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn real_yara_verdicts() {
        if std::process::Command::new("yara")
            .arg("--version")
            .output()
            .is_err()
        {
            eprintln!("未安装 yara，跳过");
            return;
        }
        let dir = temp_dir("real-yara");
        let rules = dir.join("rules");
        fs::create_dir_all(&rules).unwrap();
        let rule = r#"rule Evil { strings: $a = "EVILMARK" condition: $a }"#;
        fs::write(rules.join("a.yar"), rule).unwrap();
        fs::write(rules.join("b.yara"), rule).unwrap();
        let (evil, clean) = (dir.join("evil"), dir.join("clean"));
        fs::write(&evil, b"xxEVILMARKxx").unwrap();
        fs::write(&clean, b"hello").unwrap();
        let scan = async |rules: &Path, file: &Path| {
            let files = yara_rule_files(rules);
            let opened = File::open(file).unwrap();
            let subject = Subject {
                path: file.to_str().unwrap(),
                file: &opened,
                deadline: Instant::now() + Duration::from_secs(20),
            };
            run_yara("yara", &files, &subject).await
        };
        for source in [rules.clone(), rules.join("a.yar")] {
            let hit = scan(&source, &evil).await.unwrap().unwrap();
            assert_eq!((hit.verdict, hit.signature.as_str()), ("malicious", "Evil"));
            let miss = scan(&source, &clean).await.unwrap().unwrap();
            assert_eq!((miss.verdict, miss.signature.as_str()), ("clean", ""));
        }
        // 规则编译失败要报错，不能当成干净
        fs::write(rules.join("c.yar"), "rule Bad { condition: $nope }").unwrap();
        assert!(scan(&rules, &clean).await.is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn no_scanners_returns_hashes_and_unknown_verdict() {
        let dir = temp_dir("none");
        let (file, content) = sample_file(&dir);
        let outcome = run_with(&scan_cmd(file.to_str().unwrap()), &no_scanners()).await;
        assert_eq!(outcome.status, Status::Succeeded);
        let v = report(&outcome);
        assert_eq!(v["verdict"], "unknown");
        assert_eq!(v["engines"].as_array().unwrap().len(), 0);
        assert_eq!(v["sha256"], format!("{:x}", sha2::Sha256::digest(&content)));
        assert_eq!(v["tlsh"].as_str().map(str::len), Some(70));
        assert!(outcome.detail.contains("未配置本机扫描器，仅计算哈希"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failing_scanner_degrades_but_command_succeeds() {
        let dir = temp_dir("fail");
        let (file, _) = sample_file(&dir);
        let bad = fake_scanner(&dir, "bad", "echo boom >&2; exit 2");
        let cfg = ScanConfig {
            clamdscan: bad.to_string_lossy().into_owned(),
            yara: "/nonexistent/openxdr-yara".to_string(),
            yara_rules: PathBuf::from("/nonexistent/rules"),
        };
        let outcome = run_with(&scan_cmd(file.to_str().unwrap()), &cfg).await;
        assert_eq!(outcome.status, Status::Succeeded);
        let v = report(&outcome);
        assert_eq!(v["verdict"], "unknown");
        assert_eq!(v["engines"].as_array().unwrap().len(), 0);
        assert!(outcome.detail.contains("clamav"));
        assert!(outcome.detail.contains("退出码 2"));
        let _ = fs::remove_dir_all(&dir);
    }

    /// 一个扫描器没跑成，另一个没命中：不能说干净；有命中仍以命中为准
    #[cfg(unix)]
    #[tokio::test]
    async fn failed_scanner_never_yields_clean() {
        let dir = temp_dir("partial");
        let (file, _) = sample_file(&dir);
        let rules = dir.join("rules.yar");
        fs::write(&rules, "rule X { condition: false }").unwrap();
        let verdict = async |clam: &str, yara: &str| {
            let cfg = ScanConfig {
                clamdscan: fake_scanner(&dir, "clam", clam)
                    .to_string_lossy()
                    .into_owned(),
                yara: fake_scanner(&dir, "yara", yara)
                    .to_string_lossy()
                    .into_owned(),
                yara_rules: rules.clone(),
            };
            let outcome = run_with(&scan_cmd(file.to_str().unwrap()), &cfg).await;
            report(&outcome)["verdict"].as_str().unwrap().to_string()
        };
        assert_eq!(verdict("exit 2", "exit 0").await, "unknown");
        assert_eq!(verdict("exit 0", "exit 1").await, "unknown");
        assert_eq!(verdict("exit 2", "echo Evil x").await, "malicious");
        // 扫描期间改了文件：干净的结论对不上现在的内容
        let touch = format!("echo more >> '{}'", file.display());
        assert_eq!(verdict(&touch, "exit 0").await, "unknown");
        let _ = fs::remove_dir_all(&dir);
    }

    /// 扫描器读到的是打开时的那个文件，路径中途换掉也不影响
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn scanners_read_the_opened_file() {
        let dir = temp_dir("swap");
        let file = dir.join("target");
        fs::write(&file, "EVIL").unwrap();
        // 第一个扫描器运行时把路径换成别的内容，第二个仍应读到原文件
        let clam = fake_scanner(
            &dir,
            "clam",
            &format!(
                "echo good > '{0}.new'; mv '{0}.new' '{0}'; grep -q EVIL && echo 'fd[9]: A FOUND' && exit 1; exit 0",
                file.display()
            ),
        );
        let yara = fake_scanner(
            &dir,
            "yara",
            r#"for a in "$@"; do p="$a"; done
grep -q EVIL "$p" && echo "B $p"; exit 0"#,
        );
        let rules = dir.join("rules.yar");
        fs::write(&rules, "rule X { condition: false }").unwrap();
        let cfg = ScanConfig {
            clamdscan: clam.to_string_lossy().into_owned(),
            yara: yara.to_string_lossy().into_owned(),
            yara_rules: rules,
        };
        let v = report(&run_with(&scan_cmd(file.to_str().unwrap()), &cfg).await);
        assert_eq!(v["engines"][0]["signature"], "A");
        assert_eq!(v["engines"][1]["signature"], "B");
        assert_eq!(v["size"], 4);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn replaced_path_counts_as_changed() {
        let dir = temp_dir("replaced");
        let (file, _) = sample_file(&dir);
        let (opened, before) = open_target(&file).unwrap();
        assert!(unchanged(&opened, before, &file));
        let new = dir.join("new");
        fs::write(&new, "x").unwrap();
        fs::rename(&new, &file).unwrap();
        assert!(!unchanged(&opened, before, &file));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn open_target_refuses_pipes_and_links() {
        let dir = temp_dir("open");
        let (file, _) = sample_file(&dir);
        assert!(open_target(&file).is_ok());
        let link = dir.join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(open_target(&link).is_err());
        let fifo = dir.join("fifo");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(open_target(&fifo).is_err());
        assert!(open_target(Path::new("/proc/self/environ")).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_kills_scanner_and_degrades() {
        let dir = temp_dir("timeout");
        let (file, _) = sample_file(&dir);
        let slow = fake_scanner(&dir, "slow", "sleep 30");
        let cfg = ScanConfig {
            clamdscan: slow.to_string_lossy().into_owned(),
            yara: "/nonexistent/openxdr-yara".to_string(),
            yara_rules: PathBuf::from("/nonexistent/rules"),
        };
        let mut cmd = scan_cmd(file.to_str().unwrap());
        cmd.timeout_ms = 200;
        let started = std::time::Instant::now();
        let outcome = run_with(&cmd, &cfg).await;
        assert_eq!(outcome.status, Status::Succeeded);
        assert!(started.elapsed() < Duration::from_secs(5));
        let v = report(&outcome);
        assert_eq!(v["verdict"], "unknown");
        assert!(outcome.detail.contains("已终止"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn missing_or_invalid_target_fails() {
        let dir = temp_dir("target");
        let (file, _) = sample_file(&dir);

        let empty = run_with(&scan_cmd("   "), &no_scanners()).await;
        assert_eq!(empty.status, Status::Failed);
        assert!(empty.detail.contains("未指定扫描目标"));

        let relative = run_with(&scan_cmd("relative.bin"), &no_scanners()).await;
        assert_eq!(relative.status, Status::Failed);
        assert!(relative.detail.contains("绝对路径"));

        let missing = run_with(
            &scan_cmd(dir.join("nope").to_str().unwrap()),
            &no_scanners(),
        )
        .await;
        assert_eq!(missing.status, Status::Failed);
        assert!(missing.detail.contains("不存在"));

        let directory = run_with(&scan_cmd(dir.to_str().unwrap()), &no_scanners()).await;
        assert_eq!(directory.status, Status::Failed);
        assert!(directory.detail.contains("不是普通文件"));

        let traversal = run_with(
            &scan_cmd(
                file.parent()
                    .unwrap()
                    .join("..")
                    .join("x")
                    .to_str()
                    .unwrap(),
            ),
            &no_scanners(),
        )
        .await;
        assert_eq!(traversal.status, Status::Failed);
        assert!(traversal.detail.contains(".."));

        #[cfg(unix)]
        {
            let link = dir.join("link");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            let sym = run_with(&scan_cmd(link.to_str().unwrap()), &no_scanners()).await;
            assert_eq!(sym.status, Status::Failed);
            assert!(sym.detail.contains("不是普通文件"));

            let proc = run_with(&scan_cmd("/proc/self/status"), &no_scanners()).await;
            assert_eq!(proc.status, Status::Failed);
            assert!(proc.detail.contains("/proc"));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn execute_routes_scan_file() {
        let dir = temp_dir("route");
        let (file, _) = sample_file(&dir);
        // 走 mod.rs 的 dispatch；本机可能装了扫描器，只断言成功与 JSON 结构
        let r = super::super::execute("agent-1", &scan_cmd(file.to_str().unwrap())).await;
        assert_eq!(r.status, Status::Succeeded as i32);
        let v: serde_json::Value = serde_json::from_str(&r.stdout).unwrap();
        assert_eq!(v["path"], file.to_str().unwrap());
        assert_eq!(v["sha256"].as_str().map(str::len), Some(64));
        assert!(v.get("verdict").is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    /// 大文件超过上限时跳过哈希但仍返回 JSON；用小上限逻辑单独验证由 hash 模块覆盖，
    /// 这里确认 hash_skipped 字段形态
    #[test]
    fn report_serializes_hash_skipped() {
        let r = ScanReport {
            path: "/x".into(),
            size: hash::MAX_FILE_SIZE + 1,
            sha256: String::new(),
            tlsh: String::new(),
            hash_skipped: true,
            verdict: "unknown",
            engines: Vec::new(),
            detail: "d".into(),
        };
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert_eq!(v["hashSkipped"], true);
        assert_eq!(v["sha256"], "");
        assert_eq!(v["tlsh"], "");
    }
}
