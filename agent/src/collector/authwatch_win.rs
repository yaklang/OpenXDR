//! 认证与安全日志采集（Windows）：Event Log 订阅两条通道。
//!
//! Security 通道：4624/4625（登录成功/失败）、4720/4726（创建/删除用户）、
//! 4732（成员加入本地组）、1102（Security 日志被清空）、4648（显式凭据登录）、
//! 4719（审计策略变更），统一归一化成 OCSF 3002（Authentication）。
//! PowerShell Operational 通道：4104（Script Block Logging），脚本块内容
//! 归一化成 OCSF 1007（Process Activity），cmd_line 放脚本体，让进程类
//! Sigma 规则的 CommandLine 匹配直接作用于脚本内容。
//!
//! Security-Auditing 的 ETW provider 是受保护通道，用户态订阅不到，
//! Event Log API 拉取是唯一正路。只订阅未来事件——存量历史不是事件。
//! 需要管理员或 Event Log Readers 权限，权限不够只降级警告，不影响其他采集。

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_NO_MORE_ITEMS, GetLastError, HANDLE, WAIT_FAILED, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::EventLog::{
    EvtClose, EvtNext, EvtRender, EvtRenderEventXml, EvtSubscribe, EvtSubscribeToFutureEvents,
};
use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};

use super::{EventSink, windows_evidence};
use crate::pb::AgentEvent;

/// OCSF Authentication
const CLASS_AUTH: u32 = 3002;
/// OCSF Process Activity（4104 脚本块视同一次脚本执行）
const CLASS_PROCESS: u32 = 1007;

/// OCSF 3002 标准活动：登录（4624/4625）
const ACTIVITY_LOGON: u32 = 1;
// 以下活动取值 OCSF 3002 未定义，是平台自定义（从 10 起，与标准值互不混淆），
// Sigma 规则按 activity_id 直接匹配：
/// 创建用户（4720）
const ACTIVITY_USER_CREATED: u32 = 10;
/// 删除用户（4726）
const ACTIVITY_USER_DELETED: u32 = 11;
/// 成员加入本地组（4732），是否管理员组由规则按 group_name 判定
const ACTIVITY_GROUP_MEMBER_ADDED: u32 = 12;
/// Security 日志被清空（1102）——高危信号：擦除审计痕迹是攻击者的标准动作，
/// 正常运维几乎不会触发，独立取值让规则可以直接给 critical 级别
const ACTIVITY_LOG_CLEARED: u32 = 13;
/// 显式凭据登录（4648，runas / net use 带口令）
const ACTIVITY_EXPLICIT_CREDENTIAL: u32 = 14;
/// 审计策略变更（4719）
const ACTIVITY_AUDIT_POLICY_CHANGE: u32 = 15;

/// Security 通道订阅：登录 + 账户管理 + 日志安全 + 审计策略
const SECURITY_QUERY: &str = "*[System[(EventID=4624) or (EventID=4625) or (EventID=4648) \
     or (EventID=4719) or (EventID=4720) or (EventID=4726) or (EventID=4732) or (EventID=1102)]]";
/// PowerShell 脚本块日志（需组策略开启 Script Block Logging）
const POWERSHELL_CHANNEL: &str = "Microsoft-Windows-PowerShell/Operational";
const POWERSHELL_QUERY: &str = "*[System[(EventID=4104)]]";

pub fn spawn(agent_id: String, sink: EventSink) {
    let (sec_id, sec_sink) = (agent_id.clone(), sink.clone());
    std::thread::spawn(move || {
        keep_subscribed(
            &sec_sink,
            || {
                subscribe(
                    &sec_id,
                    &sec_sink,
                    "Security",
                    SECURITY_QUERY,
                    "登录/安全日志监控: Security 日志 4624/4625/4648/4719/4720/4726/4732/1102",
                    parse_security_event,
                )
            },
            |e, new| {
                sec_sink.capability("auth", "event-log-security", "unavailable");
                if new {
                    eprintln!(
                        "登录/安全日志监控不可用（Event Log 错误码 {e}），需要管理员权限，稍后重订"
                    );
                }
            },
        );
    });
    // 4104 依赖组策略开启 Script Block Logging，默认可能未启用——
    // 订阅失败只打日志，不影响 Security 主路
    std::thread::spawn(move || {
        keep_subscribed(
            &sink,
            || {
                subscribe(
                    &agent_id,
                    &sink,
                    POWERSHELL_CHANNEL,
                    POWERSHELL_QUERY,
                    "PowerShell 脚本块监控: 4104 Script Block Logging",
                    parse_script_block,
                )
            },
            |e, new| {
                sink.capability("powershell", "event-log-4104", "unavailable");
                if new {
                    eprintln!(
                        "PowerShell 脚本块监控不可用（Event Log 错误码 {e}），\
                         可能未启用 Script Block Logging，不影响登录监控，稍后重订"
                    );
                }
            },
        );
    });
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 订阅出错后按退避重订，直到上报侧关闭（断线重连、配置切换后旧的一轮采集随之退出）。
/// EventLog 服务重启会让进行中的订阅失效，不重订这条通道就永久失明。
/// 退避 5 秒起、翻倍到 60 秒；订阅撑过 60 秒才断的，退避回到起点。
/// on_error 每次失败都调，第二个参数表示错误码与上次不同（只在变化时打日志，免得刷屏）
fn keep_subscribed(
    sink: &EventSink,
    mut run: impl FnMut() -> Result<(), u32>,
    mut on_error: impl FnMut(u32, bool),
) {
    const MIN_BACKOFF: Duration = Duration::from_secs(5);
    const MAX_BACKOFF: Duration = Duration::from_secs(60);
    let mut backoff = MIN_BACKOFF;
    let mut last = None;
    loop {
        let started = Instant::now();
        let Err(e) = run() else {
            return; // 上报侧关闭
        };
        if sink.is_closed() {
            return;
        }
        if started.elapsed() >= MAX_BACKOFF {
            backoff = MIN_BACKOFF;
            last = None;
        }
        on_error(e, last != Some(e));
        last = Some(e);
        // 分段睡，上报侧关闭时一秒内退出
        let deadline = Instant::now() + backoff;
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            if left.is_zero() || sink.is_closed() {
                break;
            }
            std::thread::sleep(left.min(Duration::from_secs(1)));
        }
        if sink.is_closed() {
            return;
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

/// 订阅一个通道并循环取事件，每条 XML 交给 parse 归一化后发出。
/// 订阅建立失败或中途取事件出错（如 EventLog 服务重启）时返回 Err（错误码）；
/// 正常情况循环到上报侧关闭为止。
fn subscribe(
    agent_id: &str,
    sink: &EventSink,
    channel: &str,
    query: &str,
    desc: &str,
    parse: fn(&str, &str) -> Option<AgentEvent>,
) -> Result<(), u32> {
    // 手动复位的信号：EvtNext 读空后复位，日志服务有新事件时置位
    // SAFETY: 安全属性与名称传空指针（匿名、默认安全描述符）是 API 允许的用法；空句柄下面已检查。
    let signal = unsafe { CreateEventW(std::ptr::null(), 1, 1, std::ptr::null()) };
    if signal.is_null() {
        // SAFETY: GetLastError 无参数，只读本线程的错误码。
        return Err(unsafe { GetLastError() });
    }
    let mut handles = Subscription { signal, sub: 0 };
    let channel_w = wide(channel);
    let query_w = wide(query);
    // SAFETY: signal 是上面创建、由 handles 持有的有效事件句柄；channel_w / query_w 是以 0 结尾的
    // UTF-16 串，在调用期间存活；书签传空、回调传 None 表示用信号拉取模式，返回 0 表示失败。
    let sub = unsafe {
        EvtSubscribe(
            0,
            signal,
            channel_w.as_ptr(),
            query_w.as_ptr(),
            0,
            std::ptr::null(),
            None,
            EvtSubscribeToFutureEvents,
        )
    };
    if sub == 0 {
        // SAFETY: GetLastError 无参数，只读本线程的错误码。
        return Err(unsafe { GetLastError() });
    }
    handles.sub = sub;
    let (capability, path) = match channel {
        "Security" => ("auth", "event-log-security"),
        "Microsoft-Windows-Sysmon/Operational" => ("sysmon", "event-log-sysmon-8-10-25"),
        _ => ("powershell", "event-log-4104"),
    };
    sink.capability(capability, path, "active");
    eprintln!("{desc}");
    while !sink.is_closed() {
        // SAFETY: signal 由 handles 持有，在循环期间一直有效，等待不涉及内存。
        match unsafe { WaitForSingleObject(signal, 1000) } {
            WAIT_TIMEOUT => continue,
            // SAFETY: GetLastError 无参数，只读本线程的错误码。
            WAIT_FAILED => return Err(unsafe { GetLastError() }),
            _ => {}
        }
        loop {
            let mut events = [0isize; 16];
            let mut got = 0u32;
            // SAFETY: sub 是成功订阅的句柄，由 handles 持有；events 是栈上 16 个句柄的数组，请求数也是 16，
            // 系统最多写 16 个并把实际数写进 got。
            if unsafe { EvtNext(sub, 16, events.as_mut_ptr(), 0, 0, &mut got) } == 0 {
                // SAFETY: GetLastError 无参数，只读本线程的错误码。
                let error = unsafe { GetLastError() };
                if error == ERROR_NO_MORE_ITEMS {
                    // SAFETY: signal 由 handles 持有，在本函数内一直有效。
                    unsafe { ResetEvent(signal) };
                    break;
                }
                return Err(error);
            }
            let mut open = true;
            for &event in &events[..got as usize] {
                let value = if open {
                    render_xml(event)
                        .as_deref()
                        .and_then(|xml| parse(xml, agent_id))
                } else {
                    None
                };
                // SAFETY: event 是 EvtNext 本轮返回的事件句柄（只取前 got 个），每个只在这里关闭一次。
                unsafe { EvtClose(event) };
                if let Some(value) = value {
                    open = sink.send(value);
                }
            }
            if !open {
                return Ok(());
            }
        }
    }
    Ok(())
}

struct Subscription {
    signal: HANDLE,
    sub: isize,
}
impl Drop for Subscription {
    fn drop(&mut self) {
        // SAFETY: Subscription 独占这两个句柄：signal 构造前已检查非空，sub 为 0 表示尚未订阅不关；
        // 不可 Clone，Drop 只执行一次。
        unsafe {
            if self.sub != 0 {
                EvtClose(self.sub);
            }
            CloseHandle(self.signal);
        }
    }
}

/// 把事件句柄渲染成 XML 文本。第一次调用探大小，第二次真渲染。
fn render_xml(event: isize) -> Option<String> {
    let mut used = 0u32;
    let mut props = 0u32;
    // SAFETY: 第一段只探大小：缓冲区传空指针、长度 0 是 API 约定的用法，系统只写 used / props；
    // event 是调用方持有、尚未关闭的事件句柄。
    unsafe {
        EvtRender(
            0,
            event,
            EvtRenderEventXml,
            0,
            std::ptr::null_mut(),
            &mut used,
            &mut props,
        )
    };
    if used == 0 {
        return None;
    }
    // used 是字节数，缓冲区按 u16 分配
    let mut buf = vec![0u16; used.div_ceil(2) as usize];
    // SAFETY: buf 是 ceil(used / 2) 个 u16，至少 used 字节，传入的容量就是 used，系统不会写出界；
    // 出参都指向栈上变量。
    if unsafe {
        EvtRender(
            0,
            event,
            EvtRenderEventXml,
            used,
            buf.as_mut_ptr().cast(),
            &mut used,
            &mut props,
        )
    } == 0
    {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..end]))
}

struct LoginRecord {
    user: String,
    sid: String,
    domain: String,
    logon_id: String,
    ip: String,
    logon_type: String,
    failure: bool,
    /// 4625 的失败原因码（NTSTATUS，如 0xC000006A）；4624 通常为空
    status: String,
    /// 更细的子状态码，区分"用户不存在"与"口令错误"等场景
    sub_status: String,
}

/// 取 <Tag>value</Tag> 文本内容并做 XML 实体反转义（用于 Event 1102 等 <UserData> 结构）。
fn xml_elem<'a>(xml: &'a str, tag: &str) -> Option<std::borrow::Cow<'a, str>> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let rest = &xml[xml.find(&open)? + open.len()..];
    let raw = &rest[..rest.find(&close)?];
    Some(unescape_xml(raw))
}

/// 取 <Data Name='X'>value</Data> 的值并做 XML 实体反转义。wevtapi 渲染用单引号属性。
fn xml_data<'a>(xml: &'a str, name: &str) -> Option<std::borrow::Cow<'a, str>> {
    let single = format!("Name='{name}'>");
    let double = format!("Name=\"{name}\">");
    let tag = if xml.contains(&single) {
        single
    } else {
        double
    };
    let rest = &xml[xml.find(&tag)? + tag.len()..];
    let raw = &rest[..rest.find("</Data>")?];
    Some(unescape_xml(raw))
}

/// 单趟反转义 XML 命名实体（&amp; &lt; &gt; &quot; &apos;）与数字字符引用（&#...; / &#x...;），
/// 避免多次 replace 导致 `&amp;lt;` 被错误二次展开。
fn unescape_xml(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.contains('&') {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';') {
            let entity = &after[..semi];
            let decoded = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if entity.starts_with('#') => {
                    entity[1..].parse::<u32>().ok().and_then(char::from_u32)
                }
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    std::borrow::Cow::Owned(out)
}

/// 从 System 段提取 EventID（标签可能带 Qualifiers 属性，不能按定长标签切）。
fn event_id(xml: &str) -> Option<u32> {
    let start = xml.find("<EventID")? + "<EventID".len();
    let start = start + xml[start..].find('>')? + 1;
    let end = start + xml[start..].find("</EventID>")?;
    xml[start..end].trim().parse().ok()
}

/// System/Execution 的 ProcessID 属性：`<Execution ProcessID='1234' ThreadID='...'/>`
fn execution_pid(xml: &str) -> Option<u32> {
    let tag = "ProcessID='";
    let rest = &xml[xml.find(tag)? + tag.len()..];
    rest[..rest.find('\'')?].parse().ok()
}

/// 机器账号与服务账号过滤器：账户管理类事件里域控的机器账号增删是日常噪声。
fn is_machine_or_service(user: &str) -> bool {
    user.is_empty() || user == "-" || user.ends_with('$') || user.eq_ignore_ascii_case("SYSTEM")
}

/// Security 通道事件分发：按 EventID 归一化成 OCSF 3002。
fn parse_security_event(xml: &str, agent_id: &str) -> Option<AgentEvent> {
    match event_id(xml)? {
        4624 | 4625 => parse_security_xml(xml).map(|rec| {
            let mut event = login_event(agent_id, &rec);
            let mut raw: serde_json::Value =
                serde_json::from_str(&event.raw_json).expect("内部生成 JSON");
            if let Some(fields) = windows_evidence::authentication_context(xml).as_object() {
                for (key, value) in fields {
                    raw[key] = value.clone();
                }
            }
            event.raw_json = raw.to_string();
            event
        }),
        4720 => account_mgmt_event(xml, agent_id, ACTIVITY_USER_CREATED),
        4726 => account_mgmt_event(xml, agent_id, ACTIVITY_USER_DELETED),
        4732 => group_add_event(xml, agent_id),
        1102 => Some(log_cleared_event(xml, agent_id)),
        4648 => explicit_cred_event(xml, agent_id),
        4719 => Some(audit_policy_event(xml, agent_id)),
        _ => None,
    }
}

/// 解析 4624/4625，滤掉机器账号与服务会话——人的登录才是信号。
fn parse_security_xml(xml: &str) -> Option<LoginRecord> {
    let failure = match event_id(xml)? {
        4625 => true,
        4624 => false,
        _ => return None,
    };
    let user = xml_data(xml, "TargetUserName").unwrap_or_default();
    if is_machine_or_service(&user) {
        return None;
    }
    let logon_type = xml_data(xml, "LogonType").unwrap_or_default();
    // Type 0/5 是系统与服务自身的会话，成功了也不是认证行为
    if !failure && matches!(logon_type.as_ref(), "0" | "5") {
        return None;
    }
    Some(LoginRecord {
        user: user.into_owned(),
        sid: xml_data(xml, "TargetUserSid")
            .unwrap_or_default()
            .into_owned(),
        domain: xml_data(xml, "TargetDomainName")
            .unwrap_or_default()
            .into_owned(),
        logon_id: xml_data(xml, "TargetLogonId")
            .unwrap_or_default()
            .into_owned(),
        ip: xml_data(xml, "IpAddress").unwrap_or_default().into_owned(),
        logon_type: logon_type.into_owned(),
        failure,
        status: xml_data(xml, "Status").unwrap_or_default().into_owned(),
        sub_status: xml_data(xml, "SubStatus").unwrap_or_default().into_owned(),
    })
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as i64
}

/// 组装一条 OCSF 3002 事件：raw 由调用方按事件类型构造，
/// user 同时写进事件的 username 字段，便于按人归一化检索。
fn auth_event(agent_id: &str, user: &str, raw: serde_json::Value) -> AgentEvent {
    AgentEvent {
        agent_id: agent_id.to_string(),
        ts_unix_ns: now_ns(),
        class_uid: CLASS_AUTH,
        process_guid: String::new(),
        parent_process_guid: String::new(),
        username: user.to_string(),
        conn_tuple: String::new(),
        raw_json: raw.to_string(),
        dropped_events: 0,
    }
}

fn login_event(agent_id: &str, rec: &LoginRecord) -> AgentEvent {
    let mut raw = serde_json::json!({
        "activity_id": ACTIVITY_LOGON,
        "event_id": if rec.failure { 4625 } else { 4624 },
        "log_name": "Security",
        "status_id": if rec.failure { 2 } else { 1 },
        "user": { "name": rec.user },
        "src_endpoint": { "ip": rec.ip },
        "service": { "name": format!("logon-type-{}", rec.logon_type) },
    });
    if !matches!(rec.sid.as_str(), "" | "-" | "S-1-0-0") {
        raw["user"]["uid"] = rec.sid.clone().into();
    }
    if !matches!(rec.domain.as_str(), "" | "-") {
        raw["user"]["domain"] = rec.domain.clone().into();
    }
    // 失败登录没有创建目标会话，SubjectLogonId 也不能当作目标会话。
    if !rec.failure
        && let Some(value) = rec.logon_id.strip_prefix("0x")
        && let Ok(value) = u64::from_str_radix(value, 16)
        && value != 0
    {
        raw["session"] = serde_json::json!({"uid": format!("0x{value:x}")});
    }
    // 失败原因码有值才写：4624 的 Status 恒为成功码，没有研判价值
    if !rec.status.is_empty() {
        raw["status_code"] = rec.status.clone().into();
    }
    if !rec.sub_status.is_empty() {
        raw["status_detail"] = rec.sub_status.clone().into();
    }
    auth_event(agent_id, &rec.user, raw)
}

/// 4720（创建用户）/ 4726（删除用户）：字段结构相同，activity 由分发处区分。
/// actor 是操作者，user 是被增删的账号。
fn account_mgmt_event(xml: &str, agent_id: &str, activity: u32) -> Option<AgentEvent> {
    let target = xml_data(xml, "TargetUserName").unwrap_or_default();
    if is_machine_or_service(&target) {
        return None;
    }
    let raw = serde_json::json!({
        "activity_id": activity,
        "status_id": 1,
        "user": { "name": target.as_ref() },
        "actor_user": xml_data(xml, "SubjectUserName").unwrap_or_default().as_ref(),
        "target_domain": xml_data(xml, "TargetDomainName").unwrap_or_default().as_ref(),
    });
    Some(auth_event(agent_id, &target, raw))
}

/// 4732（成员加入本地组）：组名进 raw，是否管理员组交给规则判定，
/// 采集端不替检测策略做取舍。
fn group_add_event(xml: &str, agent_id: &str) -> Option<AgentEvent> {
    let member = xml_data(xml, "MemberName").unwrap_or_default();
    if member.ends_with('$') {
        return None;
    }
    // MemberName 常是 '-' 或未解析的 SID，留空也不挡事件——组变更本身即信号
    let member = if member.as_ref() == "-" {
        ""
    } else {
        member.as_ref()
    };
    let raw = serde_json::json!({
        "activity_id": ACTIVITY_GROUP_MEMBER_ADDED,
        "status_id": 1,
        "user": { "name": member },
        "actor_user": xml_data(xml, "SubjectUserName").unwrap_or_default().as_ref(),
        "group_name": xml_data(xml, "TargetUserName").unwrap_or_default().as_ref(),
    });
    Some(auth_event(agent_id, member, raw))
}

/// 1102（Security 日志被清空）：独立 activity 取值 + log_cleared 显式标记，
/// 这条事件的含义是"有人在擦除审计痕迹"。
fn log_cleared_event(xml: &str, agent_id: &str) -> AgentEvent {
    // 真实 Windows Event 1102 使用 <UserData><LogFileCleared><SubjectUserName>...</SubjectUserName>
    let user = xml_elem(xml, "SubjectUserName")
        .or_else(|| xml_data(xml, "SubjectUserName"))
        .unwrap_or_default();
    let raw = serde_json::json!({
        "activity_id": ACTIVITY_LOG_CLEARED,
        "status_id": 1,
        "user": { "name": user.as_ref() },
        "log_cleared": true,
    });
    auth_event(agent_id, &user, raw)
}

/// 4648（显式凭据登录）：runas / net use 带口令时使用目标账号的凭据。
/// 该事件有噪声（计划任务、服务也会触发），级别与研判交给规则侧。
fn explicit_cred_event(xml: &str, agent_id: &str) -> Option<AgentEvent> {
    let target = xml_data(xml, "TargetUserName").unwrap_or_default();
    if is_machine_or_service(&target) {
        return None;
    }
    let raw = serde_json::json!({
        "activity_id": ACTIVITY_EXPLICIT_CREDENTIAL,
        "status_id": 1,
        "user": { "name": target.as_ref() },
        "actor_user": xml_data(xml, "SubjectUserName").unwrap_or_default().as_ref(),
        "src_endpoint": { "ip": xml_data(xml, "IpAddress").unwrap_or_default().as_ref() },
        "target_server": xml_data(xml, "TargetServerName").unwrap_or_default().as_ref(),
        "process_name": xml_data(xml, "ProcessName").unwrap_or_default().as_ref(),
    });
    Some(auth_event(agent_id, &target, raw))
}

/// 4719（审计策略变更）：关掉审计类别是擦除痕迹的前奏。
fn audit_policy_event(xml: &str, agent_id: &str) -> AgentEvent {
    let user = xml_data(xml, "SubjectUserName").unwrap_or_default();
    let raw = serde_json::json!({
        "activity_id": ACTIVITY_AUDIT_POLICY_CHANGE,
        "status_id": 1,
        "user": { "name": user.as_ref() },
        // 新旧系统字段名不同（Category / CategoryId），取到哪个用哪个
        "policy_category": xml_data(xml, "Category")
            .or_else(|| xml_data(xml, "CategoryId"))
            .unwrap_or_default()
            .as_ref(),
        "policy_subcategory": xml_data(xml, "Subcategory")
            .or_else(|| xml_data(xml, "SubcategoryId"))
            .unwrap_or_default()
            .as_ref(),
        "policy_changes": xml_data(xml, "AuditPolicyChanges").unwrap_or_default().as_ref(),
    });
    auth_event(agent_id, &user, raw)
}

/// 4104（PowerShell 脚本块）：归一化成 1007 进程事件，脚本体放 cmd_line，
/// Sigma 进程规则的 CommandLine 匹配因此直接作用于脚本内容。
/// 分片不拼接：单片（MessageTotal=1）直接发；分片每片各发一条并标注
/// message_number/message_total——特征落在单一片内时规则仍能命中。
fn parse_script_block(xml: &str, agent_id: &str) -> Option<AgentEvent> {
    if event_id(xml)? != 4104 {
        return None;
    }
    let text = xml_data(xml, "ScriptBlockText")?;
    if text.trim().is_empty() {
        return None;
    }
    let total: u32 = xml_data(xml, "MessageTotal")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let number: u32 = xml_data(xml, "MessageNumber")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let mut raw = serde_json::json!({
        "activity_id": 1, // OCSF 1007: Launch
        "process": {
            "pid": execution_pid(xml).unwrap_or_default(),
            "name": "powershell.exe",
            "cmd_line": text.as_ref(),
        },
    });
    if total > 1 {
        raw["message_number"] = number.into();
        raw["message_total"] = total.into();
    }
    // Path 是脚本文件路径（交互输入时为空）
    if let Some(path) = xml_data(xml, "Path")
        && !path.is_empty()
    {
        raw["script_path"] = path.into_owned().into();
    }
    Some(AgentEvent {
        agent_id: agent_id.to_string(),
        ts_unix_ns: now_ns(),
        class_uid: CLASS_PROCESS,
        process_guid: String::new(),
        parent_process_guid: String::new(),
        username: String::new(),
        conn_tuple: String::new(),
        raw_json: raw.to_string(),
        dropped_events: 0,
    })
}

/// 新采集能力只读取未来事件，不启用或修改 Sysmon 本身的采集策略。
pub fn spawn_sysmon(agent_id: String, sink: EventSink) {
    std::thread::spawn(move || {
        keep_subscribed(
            &sink,
            || {
                subscribe(
                    &agent_id,
                    &sink,
                    "Microsoft-Windows-Sysmon/Operational",
                    "*[System[(EventID=8) or (EventID=10) or (EventID=25)]]",
                    "Sysmon 8/10/25 事件监控",
                    parse_sysmon,
                )
            },
            |error, new| {
                sink.capability("sysmon", "event-log-sysmon-8-10-25", "unavailable");
                if new {
                    eprintln!("Sysmon 订阅失败（{error}），请检查安装、配置与读取权限，稍后重订");
                }
            },
        );
    });
}
fn parse_sysmon(xml: &str, agent_id: &str) -> Option<AgentEvent> {
    let raw = windows_evidence::sysmon(xml)?;
    Some(AgentEvent {
        agent_id: agent_id.to_owned(),
        ts_unix_ns: now_ns(),
        class_uid: CLASS_PROCESS,
        process_guid: String::new(),
        parent_process_guid: String::new(),
        username: String::new(),
        conn_tuple: String::new(),
        raw_json: raw.to_string(),
        dropped_events: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn xml(event_id: u16, user: &str, logon_type: &str, ip: &str) -> String {
        format!(
            "<Event><System><EventID>{event_id}</EventID></System><EventData>\
             <Data Name='TargetUserName'>{user}</Data>\
             <Data Name='LogonType'>{logon_type}</Data>\
             <Data Name='IpAddress'>{ip}</Data>\
             </EventData></Event>"
        )
    }

    /// 带失败原因码的完整事件（4625 的真实形态）
    fn xml_with_status(user: &str, logon_type: &str, ip: &str, status: &str, sub: &str) -> String {
        format!(
            "<Event><System><EventID>4625</EventID></System><EventData>\
             <Data Name='TargetUserName'>{user}</Data>\
             <Data Name='LogonType'>{logon_type}</Data>\
             <Data Name='IpAddress'>{ip}</Data>\
             <Data Name='Status'>{status}</Data>\
             <Data Name='SubStatus'>{sub}</Data>\
             </EventData></Event>"
        )
    }

    #[test]
    fn login_preserves_target_identity_without_inventing_session() {
        let input = xml(4624, "alice", "3", "10.0.0.7").replace("</EventData>",
            "<Data Name=\"TargetUserSid\">S-1-5-21-1-2-3-1001</Data><Data Name=\"TargetDomainName\">CONTOSO</Data><Data Name=\"TargetLogonId\">0x00ABC</Data></EventData>");
        let input = input.replace(
            "<EventID>4624</EventID>",
            "<EventID Qualifiers='0'>4624</EventID>",
        );
        let record = parse_security_xml(&input).unwrap();
        let event = login_event("agent", &record);
        let raw: serde_json::Value = serde_json::from_str(&event.raw_json).unwrap();
        assert_eq!(raw["user"]["uid"], "S-1-5-21-1-2-3-1001");
        assert_eq!(raw["user"]["domain"], "CONTOSO");
        assert_eq!(raw["session"]["uid"], "0xabc");
        assert_eq!(raw["event_id"], 4624);
        let failed = input
            .replace("4624", "4625")
            .replace("S-1-5-21-1-2-3-1001", "S-1-0-0");
        let event = login_event("agent", &parse_security_xml(&failed).unwrap());
        let raw: serde_json::Value = serde_json::from_str(&event.raw_json).unwrap();
        assert!(raw["user"].get("uid").is_none());
        assert!(raw.get("session").is_none());
        assert_eq!(raw["event_id"], 4625);
    }

    #[test]
    fn parses_failure() {
        let rec = parse_security_xml(&xml(4625, "admin", "3", "10.0.0.9")).expect("应解析");
        assert!(rec.failure);
        assert_eq!(rec.user, "admin");
        assert_eq!(rec.ip, "10.0.0.9");
    }

    #[test]
    fn parses_success() {
        let rec = parse_security_xml(&xml(4624, "alice", "10", "10.0.0.7")).expect("应解析");
        assert!(!rec.failure);
        assert_eq!(rec.logon_type, "10");
    }

    #[test]
    fn skips_noise() {
        assert!(
            parse_security_xml(&xml(4624, "WIN-DC01$", "3", "-")).is_none(),
            "机器账号应跳过"
        );
        assert!(
            parse_security_xml(&xml(4624, "svc-user", "5", "-")).is_none(),
            "服务登录应跳过"
        );
        assert!(
            parse_security_xml(&xml(4625, "svc-user", "5", "-")).is_some(),
            "服务账号的失败仍是信号"
        );
        assert!(
            parse_security_xml(&xml(4688, "x", "2", "-")).is_none(),
            "无关事件应跳过"
        );
    }

    #[test]
    fn parses_failure_status_codes() {
        // 口令错误：Status=0xC000006A，SubStatus 同值
        let rec = parse_security_xml(&xml_with_status(
            "admin",
            "3",
            "10.0.0.9",
            "0xC000006A",
            "0xC000006A",
        ))
        .expect("应解析");
        assert!(rec.failure);
        assert_eq!(rec.status, "0xC000006A");
        assert_eq!(rec.sub_status, "0xC000006A");

        let ev = login_event("agent-t", &rec);
        let v: Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert_eq!(v["status_code"], "0xC000006A");
        assert_eq!(v["status_detail"], "0xC000006A");
    }

    #[test]
    fn success_event_omits_status_codes() {
        let rec = parse_security_xml(&xml(4624, "alice", "10", "10.0.0.7")).expect("应解析");
        let ev = login_event("agent-t", &rec);
        let v: Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert!(v.get("status_code").is_none(), "无值时不写 status_code");
        assert!(v.get("status_detail").is_none(), "无值时不写 status_detail");
    }

    #[test]
    fn event_id_with_qualifiers() {
        let xml = "<Event><System><EventID Qualifiers='4776'>4720</EventID></System></Event>";
        assert_eq!(event_id(xml), Some(4720));
        assert_eq!(event_id("<Event><System/></Event>"), None);
    }

    /// 账户管理事件的通用 XML（4720/4726 字段结构相同）
    fn account_xml(event_id: u16, actor: &str, target: &str, domain: &str) -> String {
        format!(
            "<Event><System><EventID>{event_id}</EventID></System><EventData>\
             <Data Name='SubjectUserName'>{actor}</Data>\
             <Data Name='TargetUserName'>{target}</Data>\
             <Data Name='TargetDomainName'>{domain}</Data>\
             </EventData></Event>"
        )
    }

    #[test]
    fn parses_user_created() {
        let ev = parse_security_event(
            &account_xml(4720, "Administrator", "backdoor01", "CORP"),
            "agent-t",
        )
        .expect("应解析");
        assert_eq!(ev.class_uid, CLASS_AUTH);
        assert_eq!(ev.username, "backdoor01");
        let v: Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert_eq!(v["activity_id"], ACTIVITY_USER_CREATED);
        assert_eq!(v["user"]["name"], "backdoor01");
        assert_eq!(v["actor_user"], "Administrator");
        assert_eq!(v["target_domain"], "CORP");
    }

    #[test]
    fn parses_user_deleted() {
        let ev = parse_security_event(
            &account_xml(4726, "Administrator", "ex-employee", "CORP"),
            "agent-t",
        )
        .expect("应解析");
        let v: Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert_eq!(v["activity_id"], ACTIVITY_USER_DELETED);
        assert_eq!(v["user"]["name"], "ex-employee");
    }

    #[test]
    fn skips_machine_account_mgmt() {
        assert!(
            parse_security_event(
                &account_xml(4720, "Administrator", "NEWPC$", "CORP"),
                "agent-t"
            )
            .is_none(),
            "机器账号的创建应跳过"
        );
    }

    #[test]
    fn parses_group_member_added() {
        let xml = "<Event><System><EventID>4732</EventID></System><EventData>\
                   <Data Name='SubjectUserName'>Administrator</Data>\
                   <Data Name='MemberName'>backdoor01</Data>\
                   <Data Name='TargetUserName'>Administrators</Data>\
                   </EventData></Event>";
        let ev = parse_security_event(xml, "agent-t").expect("应解析");
        let v: Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert_eq!(v["activity_id"], ACTIVITY_GROUP_MEMBER_ADDED);
        assert_eq!(v["user"]["name"], "backdoor01");
        assert_eq!(v["group_name"], "Administrators");
        assert_eq!(v["actor_user"], "Administrator");
    }

    #[test]
    fn group_add_keeps_unresolved_member() {
        // MemberName 为 '-'（成员是未解析的 SID）时事件仍要出，user 留空
        let xml = "<Event><System><EventID>4732</EventID></System><EventData>\
                   <Data Name='SubjectUserName'>Administrator</Data>\
                   <Data Name='MemberName'>-</Data>\
                   <Data Name='TargetUserName'>Administrators</Data>\
                   </EventData></Event>";
        let ev = parse_security_event(xml, "agent-t").expect("应解析");
        let v: Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert_eq!(v["user"]["name"], "");
        assert_eq!(v["group_name"], "Administrators");
    }

    #[test]
    fn parses_log_cleared() {
        let xml = "<Event><System><EventID>1102</EventID></System><UserData>\
                   <LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'>\
                   <SubjectUserName>attacker</SubjectUserName>\
                   </LogFileCleared></UserData></Event>";
        let ev = parse_security_event(xml, "agent-t").expect("应解析");
        assert_eq!(ev.username, "attacker");
        let v: Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert_eq!(v["activity_id"], ACTIVITY_LOG_CLEARED);
        assert_eq!(v["log_cleared"], true, "日志清空必须有显式标记");

        // 旧式 EventData 渲染仍走回退路径
        let legacy = "<Event><System><EventID>1102</EventID></System><EventData>\
                      <Data Name='SubjectUserName'>a&amp;b</Data>\
                      </EventData></Event>";
        let ev = parse_security_event(legacy, "agent-t").expect("应解析");
        assert_eq!(ev.username, "a&b");
    }

    #[test]
    fn parses_explicit_credential() {
        let xml = "<Event><System><EventID>4648</EventID></System><EventData>\
                   <Data Name='SubjectUserName'>attacker</Data>\
                   <Data Name='TargetUserName'>admin</Data>\
                   <Data Name='TargetServerName'>WIN-DC01</Data>\
                   <Data Name='IpAddress'>10.0.0.5</Data>\
                   <Data Name='ProcessName'>C:\\Windows\\System32\\net.exe</Data>\
                   </EventData></Event>";
        let ev = parse_security_event(xml, "agent-t").expect("应解析");
        let v: Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert_eq!(v["activity_id"], ACTIVITY_EXPLICIT_CREDENTIAL);
        assert_eq!(v["user"]["name"], "admin");
        assert_eq!(v["actor_user"], "attacker");
        assert_eq!(v["target_server"], "WIN-DC01");
        assert_eq!(v["src_endpoint"]["ip"], "10.0.0.5");
        assert_eq!(v["process_name"], "C:\\Windows\\System32\\net.exe");
    }

    #[test]
    fn skips_machine_account_explicit_cred() {
        let xml = "<Event><System><EventID>4648</EventID></System><EventData>\
                   <Data Name='SubjectUserName'>svc</Data>\
                   <Data Name='TargetUserName'>WIN-DC01$</Data>\
                   </EventData></Event>";
        assert!(
            parse_security_event(xml, "agent-t").is_none(),
            "机器账号的显式凭据应跳过"
        );
    }

    #[test]
    fn parses_audit_policy_change() {
        let xml = "<Event><System><EventID>4719</EventID></System><EventData>\
                   <Data Name='SubjectUserName'>attacker</Data>\
                   <Data Name='CategoryId'>Logon/Logoff</Data>\
                   <Data Name='SubcategoryId'>Logon</Data>\
                   <Data Name='AuditPolicyChanges'>Success Removed</Data>\
                   </EventData></Event>";
        let ev = parse_security_event(xml, "agent-t").expect("应解析");
        let v: Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert_eq!(v["activity_id"], ACTIVITY_AUDIT_POLICY_CHANGE);
        assert_eq!(v["policy_category"], "Logon/Logoff");
        assert_eq!(v["policy_changes"], "Success Removed");
    }

    /// 4104 的通用 XML：Execution ProcessID 在 System 段，脚本体在 EventData
    fn script_block_xml(pid: u32, number: u32, total: u32, text: &str) -> String {
        format!(
            "<Event><System><EventID>4104</EventID>\
             <Execution ProcessID='{pid}' ThreadID='100'/>\
             </System><EventData>\
             <Data Name='MessageNumber'>{number}</Data>\
             <Data Name='MessageTotal'>{total}</Data>\
             <Data Name='ScriptBlockText'>{text}</Data>\
             <Data Name='ScriptBlockId'>guid-1</Data>\
             <Data Name='Path'></Data>\
             </EventData></Event>"
        )
    }

    #[test]
    fn parses_script_block_single() {
        let ev = parse_script_block(
            &script_block_xml(4212, 1, 1, "Get-ChildItem C:\\"),
            "agent-t",
        )
        .expect("应解析");
        assert_eq!(ev.class_uid, CLASS_PROCESS);
        let v: Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert_eq!(v["process"]["name"], "powershell.exe");
        assert_eq!(v["process"]["pid"], 4212);
        assert_eq!(v["process"]["cmd_line"], "Get-ChildItem C:\\");
        assert!(
            v.get("message_total").is_none(),
            "单片不应标注 message_total"
        );
    }

    #[test]
    fn parses_script_block_fragment() {
        let ev = parse_script_block(
            &script_block_xml(4212, 2, 3, "frombase64string("),
            "agent-t",
        )
        .expect("应解析");
        let v: Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert_eq!(v["message_number"], 2);
        assert_eq!(v["message_total"], 3);
        assert_eq!(v["process"]["cmd_line"], "frombase64string(");
    }

    #[test]
    fn skips_empty_script_block() {
        assert!(parse_script_block(&script_block_xml(1, 1, 1, "   "), "agent-t").is_none());
        let other = "<Event><System><EventID>4103</EventID></System><EventData/></Event>";
        assert!(
            parse_script_block(other, "agent-t").is_none(),
            "非 4104 应跳过"
        );
    }

    #[test]
    fn unescapes_xml_entities_in_powershell_script_block() {
        let escaped =
            "&amp; { $x = &quot;a&lt;b&gt;c&quot;; Write-Host &apos;hi&#39; &#x26; &amp;lt; }";
        let ev =
            parse_script_block(&script_block_xml(4212, 1, 1, escaped), "agent-t").expect("应解析");
        let v: Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert_eq!(
            v["process"]["cmd_line"],
            "& { $x = \"a<b>c\"; Write-Host 'hi' & &lt; }"
        );
    }
}

#[cfg(test)]
mod evidence_dispatch_tests {
    use super::*;
    #[test]
    fn ntlm_fields_survive_agent_event() {
        let xml = "<Event><System><EventID>4624</EventID></System><EventData><Data Name='TargetUserName'>alice</Data><Data Name='LogonType'>3</Data><Data Name='IpAddress'>192.0.2.9</Data><Data Name='AuthenticationPackageName'>NTLM</Data><Data Name='LogonProcessName'>NtLmSsp </Data><Data Name='WorkstationName'>WS01</Data></EventData></Event>";
        let event = parse_security_event(xml, "agent-test").unwrap();
        let raw: serde_json::Value = serde_json::from_str(&event.raw_json).unwrap();
        assert_eq!(raw["authentication_package"], "NTLM");
        assert_eq!(raw["logon_process"], "NtLmSsp");
        assert_eq!(raw["src_endpoint"]["ip"], "192.0.2.9");
        assert_eq!(raw["event_id"], 4624);
        assert_eq!(event.agent_id, "agent-test");
    }
    #[test]
    fn sysmon_event_preserves_evidence_without_fake_process_identity() {
        let xml = "<Event><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>25</EventID></System><EventData><Data Name='Image'>C:\\test.exe</Data><Data Name='Type'>Image is replaced</Data></EventData></Event>";
        let event = parse_sysmon(xml, "agent-test").unwrap();
        let raw: serde_json::Value = serde_json::from_str(&event.raw_json).unwrap();
        assert_eq!(event.class_uid, CLASS_PROCESS);
        assert_eq!(raw["sysmon"]["event_id"], 25);
        assert_eq!(raw["activity_id"], 125);
        assert!(event.process_guid.is_empty());
        assert_eq!(event.agent_id, "agent-test");
    }
}
