# 数据模型与存储

OpenXDR 的全部持久状态都在 PostgreSQL 中：Ent ORM 管理业务实体（52 个 schema 文件、69 个实体、69 张表），
`events` 及其分区、派生状态、时序检测、身份图、冷归档、认证物化等由各包自带的原生 SQL DDL 维护。
本文逐个列出实体与原生表、索引、生命周期与迁移方式，供改表结构、写查询与排查数据生命周期时查用。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[系统架构](architecture.md)、[事件模型](events.md)、
> [服务端运行时](runtime.md)、[按天分区](../07-platform/partitioning.md)、[冷归档](../07-platform/archive.md)、
> [检测链路](../03-detection/pipeline.md)、[时序检测](../03-detection/temporal.md)、[全局身份图](../06-assets/identity.md)、
> [认证与审计](../07-platform/security.md)。

## 1. 总览：两层表结构与迁移入口

### 1.1 两层结构

| 层 | 维护者 | 表 |
|---|---|---|
| Ent 实体表 | `server/ent/schema/*.go`（52 个文件）经 Ent 代码生成到 `server/ent/` | 69 张业务表（资产、告警、incident、研判、AI 会话、集成、身份审计等） |
| 原生 SQL 表 | 各业务包 `EnsureSchema` / `migrateSchema` 中的 DDL 常量 | `events` 分区表、`alert_dedup_state`、`temporal_*`、`lateral_evidence`、`event_archive_*`、`identity_*`、`feishu_approval_*`、`command_verifications`、`auth_*`、`assetmap_*`、`event_partition_migration` 等 |

没有独立的手动迁移框架：服务启动时在集群 schema 锁内自动建表并幂等补列
（`server/main.go:499` → `migrateSchema`，`server/main.go:507-536`）。`schema/001_init.sql` 只是最初的设计参考 DDL，
实际表结构以 Ent schema 与各包 DDL 为准。

### 1.2 启动建表顺序

`server/main.go:507-536` 在持有 `cluster.WithLock(ctx, db, "schema", ...)` 时依次执行：

1. `eventpart.Migrate(ctx, client, db)`（`server/internal/eventpart/schema.go:59`）：先 `client.Schema.Create(ctx, SchemaOption)` 跑 Ent 迁移，
   再判断 `events` 的 `relkind`：不存在就建分区父表、默认分区与索引；已是 `r`（普通表）原样保留等 `cmd/eventpartition` 在线迁移；
   已是 `p`（分区表）挂删除级联与证据保护触发器并预建今天起 7 天分区。
2. `eventsearch.Ensure(ctx, db)`（`server/internal/eventsearch/eventsearch.go:45`）：建 `pg_trgm`、`openxdr_event_search_text` 函数与 `events_search_trgm` 索引（已有旧索引时不在启动时现建）。
3. `commandgate.MigrateAllowToDeny`、`commandgate.UpgradeDefaults`、`standingrules.SeedBuiltins`。
4. `aijob.EnsureSchema`（部分唯一索引 `ai_jobs_one_running`）、`response.EnsureVerificationSchema`（`command_verifications`）、
   `ingest.EnsureSchema`（`alert_dedup_state`、`temporal_matches`、`lateral_evidence`，并级联调用 `temporal.EnsureSchema`、`identity.EnsureSchema`）、
   `upload.EnsureSchema`（`telemetry_uploads`，`server/internal/telemetry/upload/schema.go:15`）。
5. `authevents.EnsureRecordedSince`：把首次启用时间写入 `settings[auth_events.recorded_since]`。

其他包在各自启动点用独立锁或幂等 DDL 建表：`cluster.WithLock("feishu-schema")` 建飞书审批表（`server/main.go:350`）；
`graphqueue.EnsureSchema` 建 `assetmap_queue` 并写 `settings[assetmap.delivery]`（`server/internal/graphqueue/queue.go:22-45`）；
`EVENT_ARCHIVE_READ=1` 时 `archiveConn` 才调 `eventarchive.EnsureSchema`，失败只告警降级（`server/main.go:1474-1494`）。

## 2. Ent 实体（69 个，按域分组）

约定：所有 UUID 主键默认 `newV7`（`server/ent/schema/asset.go:13`）；未注明均为可空/默认值见来源；
“部分唯一”指带 `entsql.IndexWhere` 的条件索引。表中只列关键字段与全部非默认索引。

### 2.1 资产与分组

| 实体 → 表 | 关键字段 | 索引/约束 | 源码 |
|---|---|---|---|
| Asset → `assets` | hostname、os/os_display、ip_addrs、agent_id（唯一）、first/last_seen、collector_health、sensor_version/sensor_seen/sensor_health/sensor_problem、config、group_id、agent_version、silent_since、retired_at/by/reason、parked_at/by/reason、health_problem/health_dropped(_at)、resources、listening、cloud、inventory_at、containers、network（网卡与 Proxmox 虚拟机）、software(_at)、service_notes、egress_notes、zone_id、response_tier（lab/production/core）、response_tier_reason、role、summary、criticality、annotation_reason、relation_notes、locked_fields、annotated_at/facts、annotate_requested_at、owner_contact_id、location、notes | `agent_id` 唯一；无额外索引函数 | `server/ent/schema/asset.go:20-123` |
| AssetLink → `asset_links` | src_ip、src_asset_id、dst_ip、dst_port、proto、process、count、first_seen、last_seen、external（只由连接器流量得出） | 唯一 (src_ip,dst_ip,dst_port,proto,process)；索引 src_asset_id、dst_ip、last_seen | `server/ent/schema/assetlink.go:14-38` |
| Neighbor → `neighbors` | asset_id、ip、mac、first_seen、last_seen（主机邻居表里看到的设备，保留 30 天） | 唯一 (asset_id,ip,mac)；索引 last_seen | `server/ent/schema/neighbor.go:14-31` |
| Group → `groups` | name（唯一）、query_password（Sensitive） | name 唯一 | `server/ent/schema/group.go:17-29` |
| GroupMember → `group_members` | group_id、user_id、role | 唯一 (group_id,user_id)；user_id | `server/ent/schema/group.go:32-46` |
| Zone → `zones` | group_id、name、kind（internal/dmz/external/cloud）、cidrs、response_tier | 唯一 (group_id,name) | `server/ent/schema/zone.go:16-33` |
| EnrollToken → `enroll_tokens` | token_hash（唯一、Sensitive）、group_id、kind（agent/sensor）、created_by、expires_at、revoked、uses | group_id | `server/ent/schema/enrolltoken.go:17-35` |
| HostCredential → `host_credentials` | asset_id（唯一）、group_id、address、port（默认 22）、username、kind、host_key、sealed（Sensitive）、lease_until（默认 epoch） | group_id | `server/ent/schema/hostcredential.go:15-30` |
| SSHKeyBaseline → `ssh_key_baselines` | asset_id（唯一）、first/last_reported_at、authorized_keys_command(_user) | asset_id 唯一 | `server/ent/schema/sshkey.go:18-25` |
| SSHKeyObservation → `ssh_key_observations` | asset_id、account、file_path、key_type、fingerprint、comment、options、present、first/last_seen、added_by_user/ip/key_fp、last_login_at/ip、removal_approval_id | 唯一 (asset_id,account,file_path,fingerprint)；索引 (asset_id,present)、fingerprint | `server/ent/schema/sshkey.go:35-66` |
| SSHLogin → `ssh_logins` | id（无默认）、ts、group_id、asset_id、login_user、src_ip、auth_method、key_fp、key_type、recorded_at | 索引 (group_id,ts)、(asset_id,ts)、ts | `server/ent/schema/sshlogin.go:19-39` |
| VulnRecord → `vuln_records` | id（int 主键）、osv_id、ecosystem、package、ranges、aliases、summary、score、vector、published、synced_at | 索引 (ecosystem,package) | `server/ent/schema/vulnrecord.go:23-43` |
| ChangeSource → `change_sources` | provider（默认 github）、name、repo、branch、secret（Sensitive）、token_hint、enabled、since_cursor、last_synced_at、last_attempted_at、last_error、created_by | 唯一 (provider,repo)；enabled | `server/ent/schema/changerecord.go:18-44` |
| ChangeRecord → `change_records` | source_id、repo、sha、committed_at、author、title、body、files、file_count | 唯一 (source_id,sha)；committed_at | `server/ent/schema/changerecord.go:55-74` |
| ChangeRecordAsset → `change_record_assets` | change_record_id、asset_id、committed_at、clues | 唯一 (change_record_id,asset_id)；索引 (asset_id,committed_at) | `server/ent/schema/changerecord.go:84-98` |
| IPInfo → `ip_infos` | ip（唯一）、ptr、ptr_at、as_owner、asn、country、malicious、suspicious、domains、vt_at、ipdb_asn、ipdb_org、ipdb_country、ipdb_at | ip 唯一 | `server/ent/schema/ipinfo.go:14-42` |
| Contact → `contacts` | group_id、name、email、phone、org、note | 索引 (group_id,name) | `server/ent/schema/contact.go:18-41` |

关系边：`Asset` 有 `events`/`alerts`/`commands` 与 `owner_contact`（`server/ent/schema/asset.go:116-123`）；
`Contact.assets` 外键 `ON DELETE SET NULL`（`server/ent/schema/contact.go:32-36`）。

### 2.2 事件与检测

| 实体 → 表 | 关键字段 | 索引/约束 | 源码 |
|---|---|---|---|
| Event → `events`（分区表） | ts、class_uid、source、asset_id、process_guid、parent_process_guid、username、conn_tuple、raw | 见 §3.1；Ent 侧索引与分区父表同名（`eventpart` 建） | `server/ent/schema/event.go:19-50` |
| Alert → `alerts` | ts、rule_id、severity（int16）、event_id、asset_id、incident_id、count（默认 1）、last_ts、command_id、automation_id、automation_watch、healthcheck、detail、integration_id（连接器告警的来源集成，空即第一方）、group_id（连接器告警的归属组） | 索引 incident_id、(asset_id,ts)、command_id、automation_id、(group_id,ts)；边 event/asset/incident | `server/ent/schema/alert.go:16-61` |
| Incident → `incidents` | created_at、status（默认 open）、integration_revision、graph、ai_verdict、title、notified_at、resolution/resolved_by/resolved_at/resolution_source、triaged_at、triage_started_at/triage_heartbeat_at/triage_count、evidence_at、urgent_at、triage_failures/triage_retry_at、closure_proposal、work、work_next_check_at、site_key/site_ts（没认出资产的外部告警开出的事件，不出接口） | 索引 (status, work_next_check_at)、部分索引 (site_key, site_ts)；边 alerts | `server/ent/schema/incident.go:23-107` |
| Suppression → `suppressions` | rule_id、asset_id（空=全部资产）、reason、created_by（默认 api）、expires_at（空=长期）、matched_count、last_matched_at、status（默认 active）、builtin_key（唯一）、builtin_title、conditions、session_id、reviewed_by/at、evidence | rule_id；builtin_key 唯一 | `server/ent/schema/suppression.go:21-96` |
| IntelAllow → `intel_allows` | kind（ip/domain/hash/fuzzy；ip 存网段，hash 为 32/40/64 位精确哈希，fuzzy 为 TLSH）、value、reason、created_by、expires_at、matched_count（挡掉的情报命中）、last_matched_at | 唯一 (kind,value) | `server/ent/schema/intelallow.go:19-32` |
| Intel → `intels` | kind（ip/domain/hash/fuzzy）、value、source（默认 manual；`confirmed` 来自结案 / AI 研判确认）、severity（int16，默认 4）、note、expires_at、matched_count、last_matched_at | 唯一 (kind,value) | `server/ent/schema/intel.go:21-45` |
| IntelConfirmation → `intel_confirmations` | incident_id、intel_id、actor（用户名或 `ai`）、created_at | 唯一 (incident_id,intel_id)；索引 intel_id；`intel_id` 外键级联删除，删 IOC 时确认记录一起没 | `server/ent/schema/intelconfirmation.go:15-42` |
| CustomRule → `custom_rules` | id（string 主键，不可变）、content、enabled、created_by、updated_by、created_at、updated_at | 无额外索引 | `server/ent/schema/customrule.go:16-25` |
| AVRule → `av_rules` | engine（clamav/yara）、name、version（默认 1）、content、sha256、enabled（默认 true）、updated_by | 唯一 (engine,name) | `server/ent/schema/avrule.go:14-37` |
| TrustedSource → `trusted_sources` | group_id、name、reason、created_by、expires_at、key_fingerprint、source_cidr、login_user、matched_count、last_matched_at、revoked_at/by、origin（默认 manual）、pinned、evidence、notice、revoke_cause、revoke_incident_id、confirmed_at、deleted_at/by | group_id；部分唯一 (group_id,key_fingerprint,login_user) WHERE origin='auto' | `server/ent/schema/trustedsource.go:24-85` |
| BeaconBaseline → `beacon_baselines` | asset_id、flow、first_seen | 唯一 (asset_id,flow) | `server/ent/schema/beaconbaseline.go:17-28` |
| ProcessBaseline → `process_baselines` | asset_id、exe_path、first_seen | 唯一 (asset_id,exe_path) | `server/ent/schema/processbaseline.go:16-27` |

`Suppression.status` 取值语义：`active` 生效 / `disabled` 停用 / `proposed` AI 提议待批 / `rejected` 被拒；只有 `active` 进抑制索引
（`server/ent/schema/suppression.go:34-35`）。

### 2.3 研判、处置与结案

| 实体 → 表 | 关键字段 | 索引/约束 | 源码 |
|---|---|---|---|
| TriageRun → `triage_runs` | incident_id、started_at、ready_at、finished_at、trigger、status（running/succeeded/failed/interrupted）、model、error_code、duration_ms、model_ms、tool_ms、model_calls、tool_calls、tool_errors、tool_details、五类 token、validation_bounces、delegation_count | 索引 (incident_id,started_at)、(status,started_at)、(started_at) | `server/ent/schema/triagerun.go:14-42` |
| VerdictRevision → `verdict_revisions` | incident_id、revision_no、source（triage/retriage/enrichment/copilot_followup）、actor、solaris_session_id、evidence_key、verdict、confidence、summary、verdict_json、change_summary、downgrade_source | 唯一 (incident_id,revision_no)；索引 (incident_id,created_at) | `server/ent/schema/verdictrevision.go:20-43` |
| Finding → `findings` | group_id、asset_id、key、title、detail、severity（默认 low）、status（默认 open）、work_owner（默认 ai）、work_next_check_at、work_attempts、work_session_id、work_lease_until、work、first/last_seen、session_id、resolved_at/by、note | 唯一 (group_id,asset_id,key)；索引 (group_id,status)、(work_owner,status,work_next_check_at) | `server/ent/schema/finding.go:17-53` |
| Command → `commands` | kind、status（默认 pending）、asset_id、incident_id、process_guid、pid、allow_endpoints、issued_by（默认 api）、detail、cmd、timeout_ms、target、exit_code、stdout、stderr、truncated、completed_at、executor_id（外部执行器的任务，不经 agent）、claimed_at | 索引 (asset_id,status)、(executor_id,status)、created_at；边 asset（必填） | `server/ent/schema/command.go:19-59` |
| Containment → `containments` | asset_id、group_id、kind、target、pid、key、signal、alert_id、incident_id、source_asset_id、role（source/victim/host/edge）、state（pending/active/expired/executed/lifted/held/skipped/failed/proposed/declined）、reason、command_id、lift_command_id、executor_id、block_hours、expires_at、ended_at、lifted_by、decided_by、reviews、verify（blocked/quiet/answered/elsewhere/unknown）、verify_note、verified_at、verify_notice | 索引 (key,state)、(state,expires_at)、alert_id、created_at | `server/ent/schema/containment.go:16-75` |
| ExternalTicket → `external_tickets` | integration_id、incident_id、external_id、url、status、title、updated_at、source_deleted | 唯一 (integration_id,external_id)；incident_id | `server/ent/schema/externalticket.go:14-22` |
| Report → `reports` | session_id、group_id、title、markdown、level（默认 attention）、summary | 索引 (group_id,created_at)、session_id | `server/ent/schema/report.go:14-29` |
| ReportRead → `report_reads` | report_id、user_id、read_at | 唯一 (report_id,user_id)；user_id | `server/ent/schema/report.go:35-44` |
| CommandPolicy → `command_policies` | group_id、origin（ai/human）、mode（allow/deny）、pattern | 索引 (group_id,origin) | `server/ent/schema/commandpolicy.go:14-24` |
| Approval → `approvals` | group_id、session_id、asset_id、requested_by、origin、cmd、timeout_ms、status（pending/approved/rejected/expired/cancelled/consumed）、expires_at、decided_by/at、async | 索引 (group_id,status)、expires_at | `server/ent/schema/commandpolicy.go:28-49` |

### 2.4 AI 会话、自治与技能

| 实体 → 表 | 关键字段 | 索引/约束 | 源码 |
|---|---|---|---|
| AgentSession → `agent_sessions` | kind、group_id、initiator、model、title、status（默认 running）、error、finished_at、run_expires_at、run_owner、run_deadline_at、run_replay_safe、subjects、cancel_requested_at、owner_node_id | 索引 (group_id,created_at)、initiator、(status,run_expires_at) | `server/ent/schema/agentsession.go:19-54` |
| SessionMessage → `session_messages` | session_id、seq、role、content（JSON） | 唯一 (session_id,seq) | `server/ent/schema/agentsession.go:64-78` |
| AISessionBinding → `ai_session_bindings` | entity_kind、entity_id、group_id、stage、solaris_session_id（唯一）、node_id、evidence_key、profile_id、model、status（active/archived/pruned，默认 archived）、expires_at | 索引 (entity_kind,entity_id,created_at)、(status,expires_at)、(group_id,updated_at) | `server/ent/schema/aisessionbinding.go:22-50` |
| AIJob → `ai_jobs` | kind、subject、owner、variant、status（默认 running）、result、error、finished_at | 索引 (kind,subject,variant,created_at)、created_at；原生部分唯一 `ai_jobs_one_running` | `server/ent/schema/aijob.go:17-40`、`server/internal/aijob/aijob.go:83` |
| AIUsage → `ai_usages` | ts、feature、model、input、output、cache_read、cache_write、reasoning、calls（默认 1） | ts | `server/ent/schema/aiusage.go:16-35` |
| AIPolicy → `ai_policies` | scope_key（唯一）、group_id、title（默认 组织防御策略）、content、version（默认 1）、updated_by（默认 system） | scope_key、group_id | `server/ent/schema/aiknowledge.go:18-35` |
| AISkill → `ai_skills` | skill_id（唯一）、name、description、when_to_use、markdown、builtin、enabled（默认 true）、version、updated_by | skill_id、(enabled,updated_at) | `server/ent/schema/aiknowledge.go:44-64` |
| Memory → `memories` | group_id、asset_id、content、source、author、session_id | 索引 (group_id,updated_at) | `server/ent/schema/memory.go:19-38` |
| Fact → `facts` | kind、subject、group_id、asset_id、holder、shared、content、source（默认 human）、created_by、expires_at、retired_at/by、cited_count、last_cited_at | 索引 (kind,subject)、asset_id | `server/ent/schema/fact.go:21-52` |
| Intent → `intents` | created_by、key_fingerprint、source_addr、asset_ids、category、note、starts_at、expires_at、ended_at/by、late | 索引 (key_fingerprint,expires_at) | `server/ent/schema/intent.go:19-44` |
| Question → `questions` | kind、subject_kind、subject、status（默认 open）、group_ids、incident_ids、finding_ids、evidence、asked_count、created_by、answer、answered_by/at、fact_id、rule_id | 部分唯一 (kind,subject_kind,subject) WHERE status='open'（`question_open_subject`）；索引 (status,updated_at)、(subject_kind,subject) | `server/ent/schema/question.go:44-79` |
| StandingRule → `standing_rules` | builtin_key、name、condition_summary、condition、action_template、action_params、tier（auto/propose/human，默认 propose）、group_id、asset_ids、maintenance_window、cooldown_minutes（默认 360）、created_by、enabled（默认 false）、consecutive_failures、degraded_at/reason、last_run_at/status | 索引 builtin_key、(enabled,tier)、group_id | `server/ent/schema/standingrule.go:19-54` |
| StandingRuleRun → `standing_rule_runs` | rule_id、group_id、asset_id、finding_id、finding_first_seen、tier、status（枚举）、hit_summary、command、command_id、approval_id、reservation_id、result、rollback、completed_at | 索引 (rule_id,created_at)、status、(finding_id,rule_id)、(asset_id,created_at) | `server/ent/schema/standingrulerun.go:17-53` |
| Task → `tasks` | id（string 主键）、name/name_en、description/description_en、category、schedule、custom_schedule、enabled、group_enabled、model、target_group（默认 `*`）、approval_timeout_seconds（默认 600）、prompt、removed、run_requested_at | 主键 id；created_at 默认 `CURRENT_TIMESTAMP` | `server/ent/schema/task.go:19-47` |
| TaskRun → `task_runs` | task_id、group_id、session_id、started_at、scheduled_at、finished_at、status（默认 running）、error | 索引 (task_id,started_at)、唯一 (task_id,group_id,scheduled_at)、status | `server/ent/schema/task.go:56-75` |
| Setting → `settings` | id（string 主键）、value（JSON）、updated_at | 主键 id | `server/ent/schema/setting.go:16-22` |

`settings` 是控制台可改配置与运行状态标记的统一键值表（值均为 JSONB，`server/ent/schema/setting.go:19-21`）。
常见键包括 `notify`、`notify.since`、`notify.health`、`notify.daily`（`server/internal/notify/settings.go:16-19`、`server/internal/notify/health.go:27`、`server/internal/notify/daily.go:26`）。
`ai`（`server/internal/aiconf/aiconf.go:24`）；`containment`（`server/internal/containment/config.go:13`）；`feishu.approval`（`server/internal/feishuapproval/store.go:22`）；`runparam.<环境变量名>`（运行参数的控制台值，值为 JSON 字符串，`server/internal/runparam/store.go:23`）；
`intel_feeds`、`intel_feed_status`、`intel_custom_feeds`（`server/internal/intel/feeds.go:86-88`）；`disabled_rules`（`server/internal/customrule/customrule.go:25`）；
`commandgate.defaults_version`（`server/internal/commandgate/defaults.go:124`）；`auth_events.recorded_since`（`server/internal/authevents/authevents.go:22`）；
`assetmap.delivery`（`server/internal/graphqueue/queue.go:15`）；`archive.locator.complete`（`server/internal/eventarchive/backfill.go:44`）；
`archive.beacon.scan`（`server/internal/eventarchive/progress.go:27`）；`selfwatch.patroni_config`（`server/internal/selfwatch/selfwatch.go:35`）；`vtfile:cache:<hash>` 与 `vtfile:quota`（VirusTotal 文件查询缓存与跨节点额度，`server/internal/vtlookup/service.go:63-74`、:86）。

### 2.5 集成与诱饵

| 实体 → 表 | 关键字段 | 索引/约束 | 源码 |
|---|---|---|---|
| Integration → `integrations` | name、purpose、owner_id、enabled（默认 false）、scopes、permission_version（默认 1）、resolution_enabled、allowed_resolutions、allow_malicious_false_positive | 无额外索引 | `server/ent/schema/integration.go:14-24` |
| IntegrationGroup → `integration_groups` | integration_id、group_id | 唯一 (integration_id,group_id) | `server/ent/schema/integration.go:29-35` |
| Executor → `executors` | integration_id（唯一，不可改）、group_id（唯一）、asset_id、alert_integration_id（可空，同一台 WAF 报告警的集成）、label、enabled、ai_approve（封锁由 AI 审批，默认否）、last_seen_at | 每个集成、每个组至多一个外部执行器 | `server/ent/schema/executor.go` |
| Gateway → `gateways` | group_id、asset_id（唯一）、label、alert_integration_ids（流量探针报告警的集成）、enabled、ai_approve（默认否）、trust_forwarded（认网关转发时写的访客地址，默认否） | 公网入口上的封锁点，一台主机至多一个 | `server/ent/schema/gateway.go` |
| IntegrationToken → `integration_tokens` | integration_id、token_hash（唯一、Sensitive）、prefix、scopes、expires_at、revoked、last_used_at、last_remote_addr | integration_id | `server/ent/schema/integration.go:41-49` |
| IntegrationEvent → `integration_events` | incident_id、revision、kind、occurred_at、group_ids、payload、dispatched | 唯一 (incident_id,revision)；索引 (dispatched,occurred_at) | `server/ent/schema/integrationevent.go:15-25` |
| IntegrationSubscription → `integration_subscriptions` | integration_id、name、url、version、group_ids、kinds、enabled（默认 false）、periods、secret（Sensitive）、key_id、configurations（Sensitive）、deleted | integration_id | `server/ent/schema/integrationsubscription.go:31-43` |
| IntegrationDelivery → `integration_deliveries` | subscription_id、event_id、status（默认 pending）、created_at、retry_window_at、next_at、lease_until、lease_generation、attempts、target_url、target_version、secret、key_id、last_error、completed_at | 唯一 (subscription_id,event_id)；索引 (status,next_at) | `server/ent/schema/integrationsubscription.go:48-58` |
| IntegrationAttempt → `integration_attempts` | delivery_id、started_at、ended_at、http_status、result、lease_generation | 索引 (delivery_id,started_at) | `server/ent/schema/integrationsubscription.go:63-70` |
| IntegrationIdempotency → `integration_idempotencies` | integration_id、method、path、key、request_hash、status、response、expires_at | 唯一 (integration_id,method,path,key)；expires_at | `server/ent/schema/externalticket.go:27-35` |
| DecoyDeployment → `decoy_deployments` | asset_id、profile、template、port（0–65535）、status（registered/revoked）、created_by、revoked_at/by、kind（ssh/http/file/shell）、resource、marker/token_hash（Sensitive）、token_group_id/expires_at、runtime_instance_id/seen_at/pending/error/state/generation、install_state（idle/installing/installed/unconfirmed）、install_started_at、active_revision_id、token_revision_id、stop_requested | 部分唯一 (asset_id,port) WHERE status='registered' AND port>0；部分唯一 (asset_id,kind,resource) WHERE status='registered' AND kind IN ('file','shell')；索引 (asset_id,created_at) | `server/ent/schema/decoydeployment.go:16-51` |
| DecoyObservation → `decoy_observations` | deployment_id、incident_id、kind、generation、received_at、revision_id、session_id、trigger_key、payload_hash、occurred_at、details | 索引 received_at、(deployment_id,received_at)、(deployment_id,session_id)；部分唯一 (deployment_id,generation) WHERE kind='marker_used'；部分唯一 (deployment_id,trigger_key) WHERE trigger_key<>'' | `server/ent/schema/decoydeployment.go:58-75` |
| DecoyRevision → `decoy_revisions` | deployment_id、number、release_id、spec、created_by | 唯一 (deployment_id,number) | `server/ent/schema/decoydeployment.go:81-93` |
| DecoyEngineRelease → `decoy_engine_releases` | engine、version、digest、protocol、state_schema、enabled、created_by | 唯一 (engine,version,digest) | `server/ent/schema/decoydeployment.go:99-113` |

### 2.6 身份与审计（Ent 部分）

| 实体 → 表 | 关键字段 | 索引/约束 | 源码 |
|---|---|---|---|
| User → `users` | username（唯一）、password_hash（Sensitive）、role、created_at | username 唯一 | `server/ent/schema/user.go:16-23` |
| Session → `sessions` | token_hash（唯一）、user_id、expires_at | user_id | `server/ent/schema/session.go:18-30` |
| AuditLog → `audit_logs` | ts、username、action、target、detail、remote_addr、seq、seal | 索引 ts；seq 唯一 | `server/ent/schema/auditlog.go:18-38` |

审计链封存（`server/internal/auditchain/auditchain.go`）：单活任务把未封存审计按 `(ts, id)` 编号，
`seal = HMAC(密钥, 前一条 seal ‖ 本条内容)`（`server/internal/auditchain/auditchain.go:4-5`、`server/internal/auditchain/auditchain.go:155-164`）；密钥由指令签名私钥派生（`Key`，`server/internal/auditchain/auditchain.go:39`），
不在库里。`Verify` 从 1 起检查编号连续与每条 seal（`server/internal/auditchain/auditchain.go:168-204`）；篡改、删中间行报 `xdr:audit-tamper`（5 级，`server/internal/auditchain/auditchain.go:6`、`server/internal/auditchain/auditchain.go:206`），
有编号无 seal 的行会被清号重新排队并告警（`server/internal/auditchain/auditchain.go:135-145`）。删尾靠外部 Prometheus 指标 `openxdr_audit_sealed_seq`（`server/internal/auditchain/auditchain.go:7`、`server/internal/auditchain/auditchain.go:225`）。

## 3. 原生 SQL 表（不在 Ent 中）

### 3.1 `events` 分区表与公共列/索引

`eventpart` 维护按 `ts` 日分区的 `events` 父表（`server/internal/eventpart/schema.go:19-45`）：

- 列（与 Ent 一致，`Columns`）：`id, ts, class_uid, source, process_guid, parent_process_guid, username, conn_tuple, raw, asset_id`；
  类型 `uuid, timestamptz, bigint, varchar, uuid, uuid, varchar, varchar, jsonb, uuid`（`server/internal/eventpart/schema.go:22-26`）。
- 主键 `(id, ts)`（分区键必须含 ts）；外键 `asset_id → assets(id) ON DELETE SET NULL`（`events_assets_events`，`server/internal/eventpart/schema.go:129-132`）。
- 子分区：日分区 `events_pYYYYMMDD`（`DailyName`，`server/internal/eventpart/partitions.go:44`）、月归档分区 `events_aYYYYMM`（`ArchiveName`，`server/internal/eventpart/partitions.go:47`）、
  兜底默认分区 `events_default`（`server/internal/eventpart/partitions.go:16-17`）。默认分区兜住未来、远古与停机缺建日的事件，预建恢复时搬回日分区。
- 父表二级索引（`server/internal/eventpart/schema.go:28-34`）：`event_ts (ts)`、`event_asset_id_ts (asset_id, ts)`、
  `event_process_creation_guid (process_guid) WHERE class_uid = 1007 AND process_guid IS NOT NULL`、
  `event_process_guid_ts (process_guid, ts) WHERE process_guid IS NOT NULL`、
  `event_parent_process_guid (parent_process_guid)`、`event_conn_tuple_ts (conn_tuple, ts) WHERE conn_tuple IS NOT NULL`。
  与 `server/ent/schema/event.go:43-48` 同名同列；日分区建表时用 `LIKE parent INCLUDING DEFAULTS` 并克隆索引（`server/internal/eventpart/partitions.go:127`、`server/internal/eventpart/partitions.go:295-326`）。
- 预建：`PremakeDays = 7`（`server/internal/eventpart/partitions.go:19`）；`EnsureDays` 用“建独立表 → 搬走默认分区该日行 → ATTACH”避免 `PARTITION OF` 长锁（`server/internal/eventpart/partitions.go:97-145`）；
  `eventpart.Maintainer` 每小时单活预建（`server/main.go:652-653`、`server/internal/eventpart/maintain.go:39`）。
- 删除触发器替代指向 `events` 的外键（分区唯一约束须含 ts，单列外键建不起来，`server/internal/eventpart/schema.go:155-214`）：
  `openxdr_events_release`（AFTER DELETE，清理 `temporal_matches`/`temporal_candidates`/`temporal_detections`/`identity_observations`/`identity_local_snapshots`/`assetmap_queue` 中对应行；
  `assetmap_queue` 仅 class_uid 4001/5001/5020）；
  `openxdr_events_evidence`（CONSTRAINT TRIGGER DEFERRABLE INITIALLY DEFERRED，事件仍是 `temporal_evidence` 证据时抛 `foreign_key_violation` 拒绝删除）。
  搬分区事务内 `SET LOCAL openxdr.moving_rows = 'on'` 时触发器跳过（`server/internal/eventpart/schema.go:146-149`）。
- `PinnedIDs`（`server/internal/eventpart/schema.go:194-196`）：`alerts.event_id`、`temporal_evidence.event_id`、`temporal_detections.anchor_id WHERE alert_id IS NOT NULL`——保留期退役与冷归档都不删这些事件。
- `SchemaOption`（`server/internal/eventpart/schema.go:40-57`）：Ent diff hook 在比对前从 current/desired 两侧移除 `events` 表及指向它的外键，
  避免 Ent 按单列主键 diff 分区表或补/删外键；老库上 `alerts → events` 外键因此不被当多余删除。
- 迁移状态表 `event_partition_migration`（单行 `id=1`，记录阶段，`server/internal/eventpart/migration.go:30`）。

### 3.2 接入与检测派生表

| 表 | 列/约束 | 索引 | 源码 |
|---|---|---|---|
| `alert_dedup_state` | `fingerprint` text PK、`alert_id` uuid、`first_ts`、`last_ts` | `alert_dedup_last_ts(last_ts)` | `server/internal/ingest/processor.go:56-62` |
| `temporal_matches` | `rule_id`、`event_id`，PK(rule_id,event_id) | `temporal_matches_event(event_id)` | `server/internal/ingest/processor.go:63-67` |
| `lateral_evidence` | `event_id` PK、`src_asset`、`victim_asset`、`ts`、`src_ip`（`ADD COLUMN IF NOT EXISTS`） | `lateral_evidence_src_ts(src_asset, ts)` | `server/internal/ingest/processor.go:69-77` |
| `connector_event_alerts` | `event_id`、`alert_id`（FK alerts ON DELETE CASCADE）、`ts`，PK(event_id,alert_id) | `connector_event_alerts_alert(alert_id)`、`connector_event_alerts_ts(ts)` | `server/internal/ingest/processor.go:79-87` |
| `temporal_rule_snapshots` | `revision` text PK、`document` jsonb、`created_at` | 主键 | `server/internal/temporal/postgres.go:22-23` |
| `temporal_candidates` | `revision`、`event_id`、`asset_id`（FK assets ON DELETE CASCADE）、`group_id`、`ts`、`rules`、`account`、`source_entity`；PK(revision,event_id) | `temporal_candidates_window`、`_source`（部分）、`_ts`、`_account`（部分）、`_event` | `server/internal/temporal/postgres.go:24-33` |
| `temporal_evaluation_gaps` | `revision`、`event_id`、`asset_id`（FK assets）、`group_id`、`reason`、`candidate_count_lower_bound`、`window_from/to`、`created_at`；PK(revision,event_id) | `_scope`、`_asset`、`_created`、`_event` | `server/internal/temporal/postgres.go:35-41` |
| `temporal_detections` | `revision`、`rule_id`、`anchor_id`、`group_id`、`entity`、`evidence`、`alert_id`（FK alerts ON DELETE CASCADE）；PK(revision,rule_id,anchor_id) | `temporal_detections_anchor(anchor_id)` | `server/internal/temporal/postgres.go:44-52` |
| `temporal_evidence` | `revision`、`rule_id`、`anchor_id`、`event_id`；PK 四列；FK 到 detections ON DELETE CASCADE | `temporal_evidence_event(event_id)` | `server/internal/temporal/postgres.go:57-60` |
| `auth_events` | `event_id` PK、`asset_id`、`ts`、`src_ip`、`service`、`source_kind`、`account`、`success` | `_src_ip_ts`、`_asset_id_ts`、`_ts` | `server/internal/authevents/authevents.go:48-59` |
| `auth_attempt_closures` | `incident_id`、`src_ip`、`asset_id`、`group_id`、`first_failure`、`resolved_at`；PK(incident_id,src_ip,asset_id) | `_src_ip_resolved`、`_resolved_at` | `server/internal/authevents/authevents.go:62-72` |
| `assetmap_queue` | `event_id` PK、`event_ts`、`enqueued_at` | `assetmap_queue_pending(enqueued_at,event_id)` | `server/internal/graphqueue/queue.go:22-29` |
| `assetmap_rebuilds` | `id` PK、`since`、`snapshot_at`、`events`、`links`、`previous_links` | 主键 | `server/internal/assetmap/rebuild.go:98-100` |
| `command_verifications` | `id` PK、`command_id`（FK commands ON DELETE CASCADE）、`group_id`、`created_at`、`reviewer`、`command_status`、`outcome`（CHECK effective/ineffective/inconclusive）、`expected`、`observed`、`evidence`、`source`（human/system/ai）、`method`、`session_id`、`context` | `command_verifications_command(command_id,created_at)` | `server/internal/response/verification.go:70-83` |
| `telemetry_uploads` | `batch_id` uuid PK、`window_from`/`window_to` date、`tiers` text[]、`payload_sha256`、`bytes`、`status`、`http_status`、`error`、`sent_at`；无外键 | `telemetry_uploads_sent_at(sent_at)` | `server/internal/telemetry/upload/schema.go:15-29` |

指向 `events` 的列（`alert_dedup_state` 无 event 列；`temporal_*` 的 `event_id`/`anchor_id`、`lateral_evidence.event_id`、`auth_events.event_id`）
不建外键，删除级联由 `eventpart` 触发器与分区退役显式清理（`server/internal/ingest/processor.go:51-54`、`server/internal/authevents/authevents.go:44-45`）。

### 3.3 冷归档、检索与审计封存

- 冷归档三表（`server/internal/eventarchive/schema.go:25-66`）：`event_archive_chunks`（`id` PK、`run_id`、`seq`、`day`、`class_uid`、`source`、
  `first_ts`/`last_ts`、`event_count`、`format`、`codec`、`plain_len`、`payload_len`、`plain_sha256`、`payload`、`id_bloom`、`created_at`；唯一 `(run_id,seq)`；
  索引 `event_archive_chunks_day(day,class_uid,source)`、`event_archive_chunks_ts(first_ts,last_ts)`）、
  `event_archive_runs`（`id` PK、`started_at`/`finished_at`、`status` building/verified/failed、`day_from/to`、`classes`、`sources`、计数列、`error`、`detail`）、
  `event_archive_locator`（`event_id`、`chunk_id` FK chunks ON DELETE CASCADE，PK(event_id,chunk_id)；索引 `event_archive_locator_chunk(chunk_id)`）。
  三表都不引用 `events`；`EnsureSchema` 幂等补 `id_bloom` 列与新表（`server/internal/eventarchive/schema.go:83-88`）。归档块不随 `RETENTION_DAYS` 删除，由 CLI `swap`/`restore` 与生命周期锁管理。
- 关键词检索（`server/internal/eventsearch/eventsearch.go:28-75`）：`CREATE EXTENSION pg_trgm` + 函数 `openxdr_event_search_text(raw jsonb)`（只聚合标量值，
  排除长度 ≥32 的 UUID 与长十六进制串）+ 索引 `events_search_trgm USING gin (openxdr_event_search_text(raw) gin_trgm_ops)`。
  旧索引 `events_raw_trgm` 存在时启动不现建新索引；`indisvalid` 为假不算可用；`byValue` 决定匹配口径（`server/internal/eventsearch/eventsearch.go:42-75`）。
- 审计封存列：`audit_logs.seq`（唯一）、`audit_logs.seal`（`server/ent/schema/auditlog.go:30-31`）；封存用 advisory xact 锁 `openxdr-audit-chain` 串行（`server/internal/auditchain/auditchain.go:91`）。

### 3.4 身份图、目录与本地账号

| 表 | 要点 | 源码 |
|---|---|---|
| `identity_observations` | `event_id` PK、`asset_id`（FK assets）、`group_id`、`account_key`、`account_sid`、`account_name`、`account_domain`、`logon_id`、`success`、`state`、`detail`；索引 (group_id,account_key)、asset_id | `server/internal/identity/postgres.go:14-20` |
| `identity_local_snapshots` | `event_id` PK、`asset_id`（FK assets）、`group_id`、`state`（observed/unavailable/invalid）、`source`（`etc-passwd`）；索引 (asset_id,group_id)、`recorded_at`、`(asset_id,group_id,ts)`、部分 `(event_id) WHERE ts IS NULL` | `server/internal/identity/linux_accounts_postgres.go:13-17`、`server/internal/identity/graph_schema.go:30-32` |
| `identity_local_accounts` | `event_id` FK snapshots ON DELETE CASCADE、`name`、`uid`、`gid`、`shell`；PK(event_id,name) | `server/internal/identity/linux_accounts_postgres.go:19-22` |
| `identity_directory_sources` | `id` PK、`group_id`（FK groups）、`kind`、`authority`、`last_started_at`、`last_finished_at`；索引 group_id | `server/internal/identity/directory/postgres.go:16-20` |
| `identity_directory_accounts` | `id` PK、`source_id`（FK sources ON DELETE CASCADE）、`external_id`、`username`、`enabled`、`observed_at`、`windows_sid`；唯一 (source_id,external_id)；索引部分 `(windows_sid,source_id) WHERE windows_sid IS NOT NULL` | `server/internal/identity/directory/postgres.go:21-26` |
| `identity_directory_runs` | `id` PK、`source_id`（FK）、`started_at`、`finished_at`、`status`（running/succeeded/failed）、`error_code`、`account_count`；索引 (source_id,started_at DESC)、部分 pending、部分 finished | `server/internal/identity/directory/postgres.go:27-35` |
| `identity_accounts` | `id` PK、`group_id`（FK groups）、`kind`（directory/windows/linux）、`account_key`、`asset_id`、`directory_account_id`、`sid`、`uid`、`name`、`domain`、`first_seen`/`last_seen`；唯一 (group_id,account_key)、(group_id,id)；多项 CHECK；索引 asset/directory/sid/name | `server/internal/identity/graph_schema.go:33-50` |
| `identities` | `id` PK、`group_id`（FK groups）、`kind`（directory/host）、`anchor_account_id`（唯一）、`created_at`；唯一 (group_id,id)；复合 FK (group_id,anchor_account_id) | `server/internal/identity/graph_schema.go:51-58` |
| `identity_links` | `id` PK、`group_id`、`identity_id`、`account_id`、`basis`（directory_anchor/ad_sid/host_local/manual）、`confidence`、`evidence`、`source`、`created_at`、`revoked_at/by/reason`；复合 FK；部分唯一 `identity_links_active(account_id) WHERE revoked_at IS NULL`；索引 (identity_id,created_at DESC)、account_id | `server/internal/identity/graph_schema.go:59-75` |
| `identity_candidate_rejections` | `id` PK、`group_id`、`identity_id`、`account_id`、`created_by`、`created_at`、`revoked_at/by`；部分唯一 active (identity_id,account_id)；索引 account_id | `server/internal/identity/graph_schema.go:76-88` |
| `identity_login_matches` | `event_id` PK FK observations ON DELETE CASCADE、`group_id`、`asset_id`、`ts`、`account_name`、`success`、`source_address`、`state`（matched/no_account/no_snapshot/snapshot_unavailable）、`snapshot_event_id`、`snapshot_ts`、`uid`、`matched_at`；索引 (asset_id,ts)、部分 snapshot、部分 matched | `server/internal/identity/graph_schema.go:89-101` |
| `identity_graph_cursors` | `name` PK、`at` | `server/internal/identity/graph_schema.go:102` |

### 3.5 飞书审批、只读角色与迁移状态

- 飞书审批四表（`server/internal/feishuapproval/store.go:70-90`）：`feishu_approval_bindings`（PK(app_id,user_id)，唯一 (app_id,tenant,open_id)）、
  `feishu_approval_codes`（`code_hash` PK，user_id 唯一）、`feishu_approval_deliveries`（`nonce` PK、`approval_id` FK approvals、`containment_id` 可补列 FK containments、唯一 (approval_id,user_id)、部分唯一 `(containment_id,user_id)`、索引 `expires_at`）、
  `feishu_approval_fallbacks`（`approval_id` PK FK approvals）。
- 每组只读查询身份（`server/internal/queryrole/queryrole.go`）：为每个组建 schema `xdr_g_<UUID 末 12 位>` 与角色 `xdr_g_<...>_ro`（`server/internal/queryrole/queryrole.go:39-43`），
  内含 `security_barrier` 视图 `assets`、`findings`、`suppressions`、`trusted_sources`、`memories`、`asset_links`、`ip_infos`、`managed_addresses`、`reports`、
  `events`、`alerts`、`alert_events`、`incidents`、`commands`、`identity_accounts`、`identities`、`identity_links`、`identity_linux_logins`（`server/internal/queryrole/queryrole.go:183-311`）；
  角色限制 `NOCREATEROLE CONNECTION LIMIT 5`、`default_transaction_read_only=on`、`statement_timeout='5s'`、`jit=off`（`server/internal/queryrole/queryrole.go:298-310`）。
  视图定义与 `deploy/pi-query/group-views.sql` 同口径（`server/internal/queryrole/queryrole.go:172`）。
- `event_partition_migration`：在线迁移阶段状态（`server/internal/eventpart/migration.go:30`）。

## 4. 索引与查询模式

| 模式 | 支撑索引/机制 | 说明 |
|---|---|---|
| 事件按时间/资产扫 | `event_ts`、`event_asset_id_ts`（每分区克隆） | 查询务必带 `ts` 范围，便于分区裁剪（`queryrole` 视图注释同样要求，`server/internal/queryrole/queryrole.go:282`） |
| 进程血缘 | `event_process_creation_guid`（1007 且非空）、`event_process_guid_ts`（非空）、`event_parent_process_guid` | 部分索引显著减小体积（`server/ent/schema/event.go:45-47`） |
| 五元组关联 | `event_conn_tuple_ts (conn_tuple, ts) WHERE conn_tuple IS NOT NULL` | 网络事件与流归属（`server/ent/schema/event.go:48`） |
| 事件关键词 | `events_search_trgm` GIN trgm；UUID/长哈希回退 `raw::text` | `Keyword`/`ValuesKeyword`/`RawKeyword` 与 `Predicate`/`scan` 共用同一口径（`server/internal/eventsearch/eventsearch.go:83-114`） |
| 告警聚合与研判 | `alerts(incident_id)`、`alerts(asset_id,ts)`；`incidents(status, work_next_check_at)`、`incidents(site_key, site_ts)`；`findings(group_id,asset_id,key)` | `server/ent/schema/alert.go:55-58`、`server/ent/schema/incident.go:103-106`、`server/ent/schema/finding.go:51-53` |
| 单活任务/单跑互斥 | `ai_jobs_one_running (kind,subject,variant,owner) WHERE status='running'`；`task_runs(task_id,group_id,scheduled_at)` 唯一 | 建索引前把卡死与重复 running 记失败（`server/internal/aijob/aijob.go:75-84`） |
| 待批/到期扫描 | `approvals(group_id,status)`、`approvals(expires_at)`；`containments(state,expires_at)` | janitor 收口过期审批（`server/internal/janitor/janitor.go:125-131`） |
| 去重状态 | `alert_dedup_state` 主键 `fingerprint`、`alert_dedup_last_ts` | 接入事务内查/更新，窗口内复用告警（`server/internal/ingest/processor.go:465-513`） |
| 组隔离视图 | `xdr_g_*` schema + `security_barrier` 视图 | Pi query 工具只读身份（`server/internal/queryrole/queryrole.go:183-310`） |

部分索引清单：`event_process_creation_guid`、`event_process_guid_ts`、`event_conn_tuple_ts`、`trusted_sources` 自动来源唯一、
`questions` 开放问题唯一、`decoy_deployments` 两条注册态唯一、`decoy_observations` 两条、`identity_links_active`、`identity_candidate_rejections_active`、
`identity_accounts` 三条、`identity_login_matches` 两条、`identity_local_snapshots_missing_ts`、`identity_directory_accounts_sid`、`identity_directory_runs_pending/finished`、
`ai_jobs_one_running`。

## 5. 生命周期：保留期、分区退役、冷归档与清理

### 5.1 保留与退役（janitor + eventpart）

`janitor.Janitor` 为单活任务（`server/main.go:634-644`），默认 `RETENTION_DAYS=30`、`RETENTION_INTERVAL_MINUTES=60`、
`TEMPORAL_GAP_RETENTION_DAYS=30`（`server/main.go:642`）；`RETENTION_DAYS=0` 关闭事件清理并告警（`server/internal/janitor/janitor.go:56-58`）。

- 分区退役：`retireCutoff = now - max(retention, retireGuard)`，`retireGuard = 24h + temporal.LateGrace + 1h`（`server/internal/janitor/janitor.go:152-154`），
  保证只退役不会再被新时序证据引用的日子。`retireExpired` 按 UTC 日升序逐日取排他生命周期锁 `openxdr:lifecycle:<YYYY-MM-DD>`（`server/internal/janitor/janitor.go:331-372`、`server/internal/eventpart/rewrite.go:22-27`）。
  `eventpart.Retire`（`server/internal/eventpart/partitions.go:157-181`）对 `day+1 <= cutoff` 的日分区逐个 `retireDay`（`server/internal/eventpart/partitions.go:184-260`）：
  把被 `PinnedIDs` 钉住的事件并入当月归档分区 `events_aYYYYMM`（连同该月已有归档与默认分区该日行），显式清理派生表差集，
  再 DETACH/DROP 旧日分区与旧归档、RENAME 暂存表并 ATTACH 新归档；父表排他锁用 SAVEPOINT + NOWAIT 反复试最多 30 秒（`server/internal/eventpart/partitions.go:263-293`）。
- 逐行清理：`sweep` 在分区表上只清最老日分区之前（归档/默认分区）的到期行，逐日取排他锁后选批删批，批大小 `batchSize = 10000`（`server/internal/janitor/janitor.go:36`、`server/internal/janitor/janitor.go:156-197`）；
  筛选口径 = 到期且无告警引用、无时序证据与已出告警锚点引用（`server/internal/janitor/janitor.go:199-226`、`server/internal/janitor/janitor.go:406-426`）。
- 其他清理：`temporal.PruneArchives`、`authevents.Prune`（按 `RETENTION_DAYS`）；`temporal.PruneGaps` 按 `GapRetention` 独立清理
  （`TEMPORAL_GAP_RETENTION_DAYS=0` 关闭，`server/internal/janitor/janitor.go:431-437`）；诱饵观察至少保留 48 小时且不删被 incident 复核引用的行（`server/internal/janitor/janitor.go:440-459`）；
  过期审批置 `expired`、超过 `commandgate.UnsettledWindow`（24 小时）无回执的指令置 `unknown`、删除过期 `sessions`（`server/internal/janitor/janitor.go:55-135`、`server/internal/janitor/janitor.go:135-151`）。
- AI 会话目录回收在各节点本地执行（`RunLocalAISessionSweeper`，`SOLARIS_SESSION_TTL_DAYS` / `SOLARIS_SESSION_MAX_MB`，默认 2048 MB，`server/main.go:646-648`）。
- 冷归档（`EVENT_ARCHIVE_READ=1` 才接读、`EVENT_ARCHIVE_DEDUP=1` 才接重传判重，两者独立，`server/main.go:430`、`server/main.go:1154-1170`、`server/main.go:1474-1494`）：
  块由 `cmd/eventarchive` 的 `shadow` 写入、`verify` 置 `verified`、`swap` 重建日分区移走已归档且未钉住的行、`restore` 物化回 `events`；
  `EVENT_ARCHIVE_MIN_AGE_DAYS` 默认 14 天为切换运营下限（`server/internal/eventarchive/guard.go:33`、`server/internal/eventarchive/guard.go:89`）。
  详见 [冷归档](../07-platform/archive.md) 与 [按天分区](../07-platform/partitioning.md)。

### 5.2 外键与级联策略

- Ent 内：`Contact.assets` `ON DELETE SET NULL`（`server/ent/schema/contact.go:35`）；`temporal_candidates`/`temporal_evaluation_gaps` 的 `asset_id` 随资产 CASCADE；
  `temporal_detections.alert_id` 随告警 CASCADE；`temporal_evidence` 随 detections CASCADE；`identity_*` 多数 FK 带 CASCADE；
  `feishu_approval_*` 随 users/approvals/containments CASCADE；`command_verifications` 随 commands CASCADE。
- 指向 `events` 的外键被替换为 `eventpart` 的 `openxdr_events_release`（清理派生行）与 `openxdr_events_evidence`（证据保护）触发器（`server/internal/eventpart/schema.go:155-214`），
  分区退役时由 `derived` 清单（`server/internal/eventpart/schema.go:178-192`）显式做同样清理；`temporal_evaluation_gaps` 不在清单中，按自身保留期清理。
- `assetmap_queue` 的 `openxdr_assetmap_release` 触发器仅在 `events` 仍为普通表时创建（`server/internal/graphqueue/queue.go:30-45`），分区表上由 release 触发器负责。

## 6. 迁移与兼容

- 新库：启动时 `client.Schema.Create(ctx, eventpart.SchemaOption)` + 各包 `EnsureSchema` 直接建出最终结构，无手动迁移步骤。
- 老库（普通 `events` 表）：启动时 `eventpart.Migrate` 检测到 `relkind='r'` 原样保留（`server/internal/eventpart/schema.go:59-86`）；
  用 `cmd/eventpartition`（`server/cmd/eventpartition/main.go:1-12`、`server/cmd/eventpartition/main.go:32-38`）在线迁移：
  `check → prepare → copy → index → verify [→ repair → verify] → switch → （观察）→ finish`，切换前可 `abort`，切换后可 `rollback`（`server/internal/eventpart/migration.go:20-31`）。
  `prepare` 建 `events_next` 与镜像触发器 `openxdr_events_mirror`（`server/internal/eventpart/migration.go:48-60`、`server/internal/eventpart/migration.go:422`），`copy` 按时间段分批回填并落游标，`index` 逐分区 CONCURRENTLY 建索引，`switch` 在短排他锁内改名、去外键、重绑视图并挂反向镜像。
  所需额外空间 = 老表（含索引与 TOAST）× 1.2（`SpaceFactor`，`server/internal/eventpart/migration.go:33`）。保留期外证据在 `prepare` 时按月建归档分区（`server/internal/eventpart/migration.go:435-450`）。
- 幂等补列：`temporal_candidates.account/source_entity`、`temporal_detections.alert_id`、`lateral_evidence.src_ip`、`command_verifications.source/method/session_id/context`、
  `event_archive_chunks.id_bloom`、`identity_directory_accounts.windows_sid`、`feishu_approval_deliveries.containment_id` 均用 `ADD COLUMN IF NOT EXISTS` 或 `DO $$ ... END $$` 补齐；
  `queryrole` 启动时清理旧列 `dry_run`（`server/internal/queryrole/queryrole.go:425-452`）。
- `schema/001_init.sql`（52 行）是最初设计参考 DDL，只含 `assets`、`events` 等少数表且列类型与现表已有差异（如 `ip_addrs INET[]` vs Ent 的 JSON 数组）；
  实际结构以 `server/ent/schema/` 与各包 DDL 为准（`schema/001_init.sql:1-52`）。

## 7. 失败策略、边界与限制

- 拿不准就拒绝或降级：Ent 迁移与各 `EnsureSchema` 失败会使启动失败（`server/main.go:499-504`）；但 `eventsearch.Ensure` 建索引失败只告警、检索退化全表扫
  （`server/internal/eventsearch/eventsearch.go:50-56`）；`archiveConn` 建表失败只告警并按无冷层运行（`server/main.go:1486-1493`）；
  `eventpart.Migrate` 在已有分区表上预建失败只告警交后台重试（`server/internal/eventpart/schema.go:77-84`）。
- 分区表限制：主键必须含 `ts`，故所有指向 `events` 的引用不建单列外键；查询不带 `ts` 无法裁剪分区。
- 索引限制：`events_search_trgm` 是有损索引，命中后需重算函数（`server/internal/eventsearch/eventsearch.go:24-27`）；大表上建 GIN 需按文档在线建（`server/internal/eventsearch/eventsearch.go:48-50`）。
- 运行依赖：`queryrole` 需要数据库权限创建角色与 schema；`eventarchive` 阶段 B1 只读，归档写入仍走 CLI；`EVENT_ARCHIVE_READ` 与 `EVENT_ARCHIVE_DEDUP` 必须分别显式开启。
- 已知边界：`schema/001_init.sql` 与现表漂移（仅参考）；其余以当前源码为准。

## 8. 源码地图

| 路径 | 职责 |
|---|---|
| `server/ent/schema/`（52 个文件） | 69 个 Ent 实体定义（字段、边、索引、部分索引） |
| `server/ent/`（生成物） | Ent 客户端、查询、迁移（`migrate`）、各表名常量 |
| `server/ent/hook/hook.go` | Ent 钩子 |
| `server/main.go:499-536` | schema 锁与启动迁移入口 `migrateSchema` |
| `server/internal/eventpart/schema.go` | `events` 父表 DDL、索引、`SchemaOption`、`Migrate`、触发器、`PinnedIDs` |
| `server/internal/eventpart/partitions.go` | 日/月分区命名、`EnsureDays`、`Retire`/`retireDay`、预建与锁 |
| `server/internal/eventpart/rewrite.go` | 日分区重写暂存表与同日生命周期 advisory 锁 |
| `server/internal/eventpart/migration.go` | 老库 `events` 在线迁移状态机与镜像触发器 |
| `server/internal/eventpart/maintain.go` | 分区预建定时维护 |
| `server/internal/eventsearch/eventsearch.go` | `openxdr_event_search_text`、trgm 索引与匹配谓词 |
| `server/internal/ingest/processor.go` | `alert_dedup_state`、`temporal_matches`、`lateral_evidence` DDL 与去重状态更新 |
| `server/internal/temporal/postgres.go` | 时序规则快照、候选、缺口、命中、证据表 |
| `server/internal/authevents/authevents.go` | `auth_events`、`auth_attempt_closures` 与 `auth_events.recorded_since` |
| `server/internal/eventarchive/schema.go` | 冷归档 chunks/runs/locator 三表 |
| `server/internal/eventarchive/`（lifecycle/guard/swap/verify 等） | 冷归档生命周期锁、切换闸门、对拍、恢复 |
| `server/internal/identity/`（`postgres.go`、`graph_schema.go`、`linux_accounts_postgres.go`、`directory/postgres.go`） | 身份观察、本地账号快照、目录源与全局身份图 |
| `server/internal/queryrole/queryrole.go` | 每组只读 schema/角色与 `security_barrier` 视图 |
| `server/internal/audit/audit.go`、`server/internal/auditchain/auditchain.go` | 审计落库与 HMAC 链封存/校验 |
| `server/internal/response/verification.go` | `command_verifications` 与校验输入 |
| `server/internal/telemetry/upload/schema.go` | 匿名遥测上传记录 `telemetry_uploads` DDL |
| `server/internal/feishuapproval/store.go` | 飞书审批绑定、验证码、投递与兜底表 |
| `server/internal/aijob/aijob.go` | `ai_jobs_one_running` 部分唯一索引 |
| `server/internal/graphqueue/queue.go`、`server/internal/assetmap/rebuild.go` | `assetmap_queue`、`assetmap_rebuilds` 与触发器 |
| `server/internal/janitor/janitor.go` | 保留期退役、逐行清理、过期审批/指令/会话、诱饵观察清理 |
| `server/cmd/eventpartition/main.go` | 老库 `events` 在线迁移 CLI |
| `server/cmd/eventarchive/main.go` | 冷归档 CLI（`ensure-schema`/`shadow`/`verify`/`swap`/`restore` 等） |
| `schema/001_init.sql` | 最初设计参考 DDL（非实际表结构） |
| `deploy/pi-query/group-views.sql` | 组只读视图 SQL（与 `queryrole` 同口径） |
