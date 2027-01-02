export interface RecordEvidence {
  id: string
  facts: { event_id: string; asset_id?: string; ts?: string; process_guid?: string; parent_process_guid?: string }
}

export interface QueryEvidence {
  records?: (RecordEvidence | { id: string; facts: Record<string, unknown> })[]
  id: string
  tool: string
  facts: { status?: string; returned?: number; truncated?: boolean; missing_ancestor?: boolean; raw_truncated_records?: number; dns_omitted_records?: number; baseline_status?: string; baseline_id?: string; baseline_path?: string; exe_path?: string; baseline_first_recorded_at?: string; collection_status?: string; collection_received_at?: string; collection_states?: Record<string, string> }
}

export interface ControllerQuestionRef {
  ref: string
  id: string
  status?: string
  kind: string
  subject_kind: string
  subject: string
  merged?: boolean
}

export interface SpecialistFinding {
  conversation_id?: string
  scope: string
  risk_signal?: 'malicious' | 'suspicious' | 'benign' | 'inconclusive' | string
  summary: string
  evidence_ids?: string[]
  gaps?: string
}

export interface Verdict {
  evidence_observations?: { evidence_id: string; field: string; text: string }[]
  query_evidence?: QueryEvidence[]
  controller_questions?: ControllerQuestionRef[]
  specialist_findings?: SpecialistFinding[]
  verdict?: 'malicious' | 'suspicious' | 'benign'
  confidence?: number
  summary?: string
  kill_chain?: string[]
  action_codes?: string[]
  actions?: string[]
  error?: string
  raw?: string
  // 平台标记：得出结论时模型看过第三方连接器或 AV 扫描集成提交的内容
  external_evidence?: boolean
}

export interface GraphNode {
  id: string
  type: 'asset' | 'process' | 'alert' | string
  label: string
}

export interface GraphEdge {
  from: string
  to: string
  rel: string
}

export interface Graph {
  nodes: GraphNode[]
  edges: GraphEdge[]
  overflow: number
}

export interface IncidentWork {
  version: number
  owner: 'ai' | 'human'
  stage: string
  evidence_key: string
  verdict_at: string
  gap_kind?: string
  attempts: number
  wake_on: string[]
  reason: string
}

export interface IncidentSummary {
  id: string
  createdAt: string
  status: string
  title: string | null
  aiVerdict: Verdict | null
  alertCount: number
  severity: number
  // 告警主机所在组，逐行判断能否处置
  groupId: string | null
  // 结案：谁、何时、为什么、哪条机制
  resolution: string | null
  resolutionSource?: string | null
  resolvedBy: string | null
  resolvedAt: string | null
  // AI 的结案建议：人一键采纳（结案仍记在人名下）或忽略
  closureProposal: ClosureProposal | null
  // 研判节奏：上次研判时刻与累计次数；retriage 为 pending（研判后又有新证据，冷却到期重研判）或 urgent（升级类，立即重研判）
  triagedAt: string | null
  triageCount: number
  triageStartedAt?: string
  retriage?: 'pending' | 'urgent'
  // 研判连续失败次数与下次重试时刻
  triageFailures?: number
  triageRetryAt?: string
  work?: IncidentWork | null
  workNextCheckAt?: string
}

export type ResolutionStatus = 'closed' | 'authorized' | 'false_positive'

export interface ClosureProposal {
  status: ResolutionStatus
  note: string
  sessionId: string
  reportId?: string
  at: string
}

export interface AlertRow {
  id: string
  ts: string
  lastTs: string | null
  count: number
  severity: number
  ruleId: string
  ruleTitle: string | null
  // 规则作者：社区规则（DRL 1.1）要求命中展示时保留
  ruleAuthor?: string
  event: unknown
  // 合成检测（心跳等）的依据
  detail?: string
  // 来自运维自动化（进得了 incident 的只有高危例外）
  automation?: AutomationRef
  // 来自容器健康检查（同上，只有高危例外）
  healthcheck?: boolean
  // 由第三方连接器或 AV 扫描集成提交，内容未经平台核实
  integration?: IntegrationRef
  assetId?: string
  hostname?: string
  // 能从流量源回查这条告警前后的流量
  traffic?: boolean
}

// 提交告警的第三方集成；集成已不在时 name 为空
export interface IntegrationRef { id: string; name: string }

// 告警或事件标注的运维自动化；watch 为高危例外（仍进研判）
export interface AutomationRef {
  id: string
  name: string
  watch: boolean
}

export interface IncidentDetail extends Omit<IncidentSummary, 'alertCount'> {
  graph: Graph
  assetId: string | null
  alerts: AlertRow[]
}

// 会话失效时抛出，App 捕获后切回登录页
export class Unauthorized extends Error {}
export const SESSION_EXPIRED = 'openxdr:session-expired'

// 接口报错：保留状态码与后端给的说明，界面按状态码选文案（见 components/format errText）
export class HttpError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

function check(r: Response) {
  if (r.status === 401) {
    window.dispatchEvent(new Event(SESSION_EXPIRED))
    throw new Unauthorized()
  }
}

async function fail(r: Response): Promise<never> {
  throw new HttpError(r.status, (await r.text()).trim() || r.statusText)
}

async function get<T>(url: string, signal?: AbortSignal): Promise<T> {
  const r = await fetch(url, { signal })
  check(r)
  if (!r.ok) await fail(r)
  return r.json()
}

// 列表接口：后端会截断（limit），总数走 X-Total-Count、截断走 X-Truncated，界面据此提示而不是假装看全了
export interface Page<T> {
  items: T[]
  total?: number
  truncated: boolean
}

async function list<T>(url: string): Promise<Page<T>> {
  const r = await fetch(url)
  check(r)
  if (!r.ok) await fail(r)
  const total = r.headers.get('X-Total-Count')
  return { items: await r.json(), total: total === null ? undefined : Number(total), truncated: r.headers.get('X-Truncated') === '1' }
}

async function post(url: string, body?: unknown): Promise<Response> {
  const r = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  check(r)
  return r
}

export interface Me {
  username: string
  role: 'admin' | 'analyst' | 'viewer'
}

export const fetchMe = () => get<Me>('/api/me')

export async function login(username: string, password: string): Promise<Me> {
  const r = await fetch('/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  })
  if (!r.ok) await fail(r)
  return r.json()
}

export const logout = () => send('POST', '/api/logout')

// status 可取 unresolved（open + triaged，未人工结案）、review（未结案里需要人复核的）；按 offset/limit 翻页，total 是筛选后的总数
export const fetchIncidents = (params: { status?: string; assetId?: string; limit?: number; offset?: number } = {}) => {
  const qs = new URLSearchParams()
  if (params.status) qs.set('status', params.status)
  if (params.assetId) qs.set('assetId', params.assetId)
  qs.set('limit', String(params.limit ?? 50))
  if (params.offset) qs.set('offset', String(params.offset))
  return list<IncidentSummary>(`/api/incidents?${qs}`)
}

export interface ProcessTreeAlert {
  id: string
  ruleId: string
  title: string
  severity: number
  ts: string
}

export interface ProcessTreeNode {
  id: string
  parentId?: string
  assetId?: string
  hostname?: string
  name: string
  executable?: string
  cmdLine?: string
  args?: string[]
  pid?: number
  ppid?: number
  username?: string
  container?: string
  startedAt?: string
  endedAt?: string
  terminated: boolean
  synthetic?: boolean
  alerted?: boolean
  maxSeverity?: number
  alerts?: ProcessTreeAlert[]
  eventCount: number
  fileCount?: number
  networkCount?: number
  dnsCount?: number
  raw?: unknown
}

export interface ProcessTreeEdge {
  from: string
  to: string
  deltaMs?: number
}

export interface ProcessTreeResponse {
  nodes: ProcessTreeNode[]
  edges: ProcessTreeEdge[]
  truncated?: boolean
}

export const fetchIncident = (id: string) => get<IncidentDetail>(`/api/incidents/${id}`)
export const fetchIncidentProcessTree = (id: string) => get<ProcessTreeResponse>(`/api/incidents/${id}/process-tree`)

// 结案（closed / authorized / false_positive）必须带结论备注，改回 open 不用
export const dismissClosureProposal = (id: string) => send('DELETE', `/api/incidents/${id}/closure-proposal`)

export async function setIncidentStatus(id: string, status: string, note?: string): Promise<void> {
  const r = await post(`/api/incidents/${id}/status`, { status, note })
  if (!r.ok) await fail(r)
}

// 按规则归并：未结案事件按主告警的规则 + 主机分组（情报命中按同一目标），只是视图，不合并 incident
export interface IncidentGroup {
  key: string
  ruleId: string
  ruleTitle: string | null
  assetId: string | null
  hostname: string | null
  count: number
  severity: number
  firstAt: string
  lastAt: string
  // AI 研判分布，none 为未研判
  verdicts: Partial<Record<'benign' | 'suspicious' | 'malicious' | 'none', number>>
  incidents: IncidentSummary[]
}

// status 只能是 review / unresolved；后端最多扫最近 2000 个事件，超出时 truncated
export const fetchIncidentGroups = (status: string) => list<IncidentGroup>(`/api/incidents/groups?status=${status}`)

// 批量结案上限，与后端一致
export const BATCH_RESOLVE_MAX = 200

// 批量结案：一个事务内整批成功或整批不动；含 AI 判恶意的按误报或授权活动关须 confirmMalicious
export async function resolveIncidents(ids: string[], status: ResolutionStatus, note: string, confirmMalicious = false): Promise<number> {
  const r = await post('/api/incidents/batch-status', { ids, status, note, confirmMalicious })
  if (!r.ok) await fail(r)
  return (await r.json()).resolved
}

// 运维待办：巡检 AI 登记与复查；人标已处理或忽略（须写原因，忽略原因会告诉 AI）
export interface FindingWork {
  blocker_detail?: string
  // 等管理员作答时关联的总控问题 Q-xxxxxxxx
  question?: string
  repair_command?: string
  repair_mount?: string
  retry_at?: string
  wake_at?: string
  depends_on?: string[]
  last_wake_reason?: string
  version?: number
  investigation_attempts?: number
  repair_attempts?: number
  verification_attempts?: number
  transport_failures?: number
  evidence_at?: string
  evidence_stale?: boolean
  risk_kind?: string
  risk_target?: { kind: string; mount?: string; pool?: string }
  risk_since?: string
  escalated_at?: string
  stage?: string
  plan?: string
  wake_on?: string
  blocker?: string
  evidence_commands?: string[]
  original_title?: string
  original_problem?: string
}

export interface FindingRow {
  id: string
  groupId: string
  assetId: string
  hostname: string
  key: string
  title: string
  detail: string
  severity: 'info' | 'low' | 'medium' | 'high'
  status: 'open' | 'resolved' | 'ignored'
  firstSeen: string
  lastSeen: string
  workOwner?: string
  workNextCheckAt?: string
  workAttempts?: number
  workSessionId?: string
  workLeaseUntil?: string
  work?: FindingWork | null
  sessionId: string | null
  resolvedAt: string | null
  resolvedBy: string | null
  note: string | null
}

export const fetchFindingsByID = (ids: string[]) => get<FindingRow[]>(`/api/findings?${new URLSearchParams({ ids: ids.join(',') })}`)
export const fetchFindingsPage = (params: { status?: string; workOwner?: 'ai' | 'human'; assetId?: string; ids?: string; limit?: number; offset?: number } = {}) => {
  const query = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) if (value !== undefined) query.set(key, String(value))
  return list<FindingRow>(`/api/findings?${query}`)
}
export const setFindingStatus = (id: string, status: string, note?: string) =>
  send('POST', `/api/findings/${id}/status`, { status, note })
export const batchSetFindingStatus = async (ids: string[], status: string, note?: string): Promise<{ affected: number }> =>
  (await send('POST', '/api/findings/batch-status', { ids, status, note })).json()

export type FindingDecision = {
  requestId: string; findingId: string; assetId: string; groupId: string; sessionId: string
  author: string; instruction: string; createdAt: string; expiresAt: string; revoked: boolean
}
export const fetchFindingDecision = (id: string) => get<FindingDecision | null>(`/api/findings/${id}/decision`)
export const delegateFinding = async (id: string, body: { requestId: string; instruction: string; expiresAt: string }): Promise<{ decision: FindingDecision; created: boolean; runError?: string }> =>
  (await send('POST', `/api/findings/${id}/decision`, body)).json()
export const revokeFindingDecision = (id: string) => send('DELETE', `/api/findings/${id}/decision`)

// 报告是文件下载：拿到 blob 后用临时链接触发浏览器保存
export async function downloadReport(id: string, title: string | null): Promise<void> {
  const r = await fetch(`/api/incidents/${id}/report`)
  check(r)
  if (!r.ok) await fail(r)
  const url = URL.createObjectURL(await r.blob())
  const a = document.createElement('a')
  a.href = url
  a.download = `${(title ?? id).replace(/[/\\?%*:|"<>]/g, '-')}.md`
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export interface CommandRow {
  id: string
  createdAt: string
  kind: string
  status: string
  assetId: string
  incidentId: string | null
  issuedBy: string
  detail: string | null
  completedAt: string | null
  cmd?: string
  stdout?: string
  stderr?: string
  exitCode?: number
  truncated?: boolean
  target?: string
  // 这条指令拉起的进程触发的检测（来源已知，不进事件）
  detections?: { ruleId: string; title?: string; author?: string; count: number }[]
}

export const fetchCommandsPage = (filter: { incidentId?: string; assetId?: string }, page: number, pageSize = 10) =>
  get<{ items: CommandRow[]; total: number }>(`/api/commands?${new URLSearchParams({ ...filter, view: 'summary', page: String(page), pageSize: String(pageSize) })}`)
export const fetchCommand = (id: string) => get<CommandRow>(`/api/commands/${id}`)

export async function issueCommand(body: {
  kind: string
  assetId: string
  incidentId?: string
  pid?: number
  // kill_process 必带：agent 按 GUID + 启动时间核对进程身份
  processGuid?: string
  // 封锁（IP、网段或域名）、隔离文件（绝对路径）、锁定账号（账号名）的目标
  target?: string
}): Promise<CommandRow> {
  const r = await post('/api/commands', body)
  if (!r.ok) await fail(r)
  return r.json()
}

export interface CommandVerificationInput {
  outcome: 'effective' | 'ineffective' | 'inconclusive'
  expected: string
  observed: string
  eventIds: string[]
}
export interface VerificationEvidence {
  id: string
  ts: string
  source: string
  classUid: number
  processGuid?: string
  raw?: unknown
}
export interface CommandVerification extends Omit<CommandVerificationInput, 'eventIds'> {
  id: string
  commandId: string
  groupId: string | null
  createdAt: string
  reviewer: string
  commandStatus: string
  source?: 'human' | 'system' | 'ai'
  method?: string
  sessionId?: string
  evidence: VerificationEvidence[]
  context?: VerificationEvidence[]
}
export const fetchCommandVerifications = (id: string) =>
  get<{ items: CommandVerification[]; truncated: boolean }>(`/api/commands/${id}/verifications`)
export const fetchCommandVerification = (id: string, verificationId: string) =>
  get<CommandVerification>(`/api/commands/${id}/verifications/${verificationId}`)
export async function recordCommandVerification(id: string, input: CommandVerificationInput): Promise<CommandVerification> {
  return (await send('POST', `/api/commands/${id}/verifications`, input)).json()
}

export interface Suppression {
  id: string
  createdAt: string
  ruleId: string
  ruleTitle: string | null
  builtinKey?: string | null
  builtinTitle?: string | null
  assetId: string | null
  reason: string | null
  createdBy: string
  expiresAt: string | null
  matchedCount: number
  lastMatchedAt: string | null
  // active 生效 / disabled 已停用（内置良性链）/ proposed AI 提议待批准 / rejected 已拒绝
  status: 'active' | 'disabled' | 'proposed' | 'rejected'
  sessionId: string | null
  reviewedBy: string | null
  reviewedAt: string | null
  // 字段条件（AND）：只压字段对得上的命中；为空表示整条规则
  conditions: SuppressCondition[] | null
  // 误报统计草案（createdBy = fp-stats）的依据，其余为 null
  evidence: SuppressEvidence | null
}

export interface SuppressEvidence {
  // rule 整条规则（实体分散）/ entity 按实体收窄
  scope: 'rule' | 'entity'
  windowDays: number
  falsePositives: number
  truePositives: number
  pending: number
  ratioPercent: number
  // 不计入的：采纳 AI 结案建议、系统自动结案
  aiProposals: number
  autoClosed: number
  incidents: { id: string; title?: string; resolvedBy: string; resolvedAt: string; source?: string }[]
  // ai_benign：按 AI 研判良性的模式生成（另有 aiBenign 个研判良性的未结案事件），只能由人批准
  basis?: 'ai_benign'
  aiBenign?: number
}

export interface SuppressCondition {
  field: string
  op: 'equals' | 'contains' | 'startswith' | 'endswith' | 'in' | 'not_contains' | 'regex' | 'tokens'
  value?: string
  values?: string[]
  group?: number
}

export const reviewSuppression = (id: string, decision: 'approve' | 'reject') =>
  send('POST', `/api/suppressions/${id}/review`, { decision })

export const setSuppressionEnabled = (id: string, enabled: boolean) =>
  send('PATCH', `/api/suppressions/${id}`, { enabled })

// reason：agent 活性检测判定通道开着却持续收不到事件时给出（只跟着 degraded），文字由 agent 生成；
// rebuilds：本轮静默里已自动重建几次仍未恢复（只跟着 reason）；recoveries：静默后靠自动重建恢复的累计次数
export interface CollectorCapability { path: string; state: 'active' | 'degraded' | 'unavailable' | 'disabled' | 'unknown'; reason?: string; rebuilds?: number; recoveries?: number }
export interface CollectorHealthSnapshot {
  bootId: string; sequence: number; reportedUnixMs: number; receivedAt: string
  queueBytes: number; queueBatches: number; queueLimitBytes: number; droppedEvents: number; writeBlocked: boolean
  receipts?: { pending: number; incomplete: number }
  capabilities: Record<string, CollectorCapability>
}
export interface SensorHealthSnapshot {
  bootId: string; sequence: number; reportedUnixMs: number; receivedAt: string
  iface: string; backend: 'afpacket' | 'afxdp'; workers: number; workersAlive: number
  packets: number; flows: number; kernelDrops: number; queueDrops: number
  // TLS 重组预算打满、放弃证书解析的流数；为 0 或旧版探针不带
  tlsBudgetExhausted?: number
  // 每秒包数、每分钟会话数，按上一次快照以来的增量算
  packetRate: number; flowRate: number
  capabilities: Record<string, CollectorCapability>
}
export interface Asset {
  id: string
  hostname: string
  os: string | null
  // 发行版与版本的显示名（如 Ubuntu 24.04.1 LTS、银河麒麟 V10）；agent 上线后为实测值
  osDisplay: string | null
  ipAddrs: string[] | null
  agentId: string | null
  firstSeen: string
  lastSeen: string
  groupId: string | null
  // 已发出失联通知的起始时刻，恢复后为 null
  silentSince: string | null
  agentVersion: string | null
  collectorHealth?: CollectorHealthSnapshot | null
  // 同机流量探针：版本、最近心跳与抓包状态，没有探针时为空
  sensorVersion?: string | null
  sensorSeen?: string | null
  sensorHealth?: SensorHealthSnapshot | null
  // 下线：时间、操作人与原因，没下线时为空
  retiredAt?: string | null
  retiredBy?: string | null
  retiredReason?: string | null
  // 停机保留：管理员确认按计划关机保留，没设时为空
  parkedAt?: string | null
  parkedBy?: string | null
  parkedReason?: string | null
  // 资产台账与画像摘要字段（列表可选展示；不含负责人邮箱/手机）
  role?: string | null
  criticality?: number | null
  location?: string | null
  cloudRegion?: string | null
  notes?: string | null
  ownerContactId?: string | null
  ownerContactName?: string | null
  ownerContactOrg?: string | null
  // 主机资源指标（选配采集）：只存最新一份样本，没开采集或样本被丢弃时缺省
  resources?: HostResources | null
}

// 主机资源样本：整数用字节/秒；load* 仅 Linux 有，cpuPercent 首个样本可能没有
export interface HostResources {
  sampledUnixMs: number
  // server 计算：样本超过 5 分钟没更新
  stale: boolean
  cpuPercent?: number
  load1?: number; load5?: number; load15?: number
  memTotalBytes: number; memAvailableBytes: number
  swapTotalBytes: number; swapUsedBytes: number
  uptimeSecs: number
  disks: { mount: string; fs: string; totalBytes: number; availableBytes: number }[]
}

// 下线的主机默认不列出；retired 为 true 时连同它们一起
export const fetchAssets = (retired = false) => get<Asset[]>(`/api/assets${retired ? '?retired=1' : ''}`)
export const retireAsset = (id: string, reason: string) => send('POST', `/api/assets/${id}/retire`, { reason })
// 卸载 agent：下发即返回，agent 回执成功后平台自动下线这台主机
export const uninstallAgent = (id: string, reason: string) => send('POST', `/api/assets/${id}/uninstall`, { reason })
export const restoreAsset = (id: string) => send('POST', `/api/assets/${id}/restore`)
export const parkAsset = (id: string, reason: string) => send('POST', `/api/assets/${id}/park`, { reason })
export const unparkAsset = (id: string) => send('POST', `/api/assets/${id}/unpark`)

export interface TemporalGap {
  revision: string
  eventId: string
  assetId: string
  groupId: string
  reason: string
  candidateCountLowerBound: number
  windowFrom: string
  windowTo: string
  createdAt: string
}
export function fetchTemporalGaps(assetId: string, hours: number) {
  const to = new Date()
  const from = new Date(to.getTime() - hours * 3600000)
  const params = new URLSearchParams({ assetId, from: from.toISOString(), to: to.toISOString(), limit: '200' })
  return get<{ items: TemporalGap[]; truncated: boolean }>(`/api/temporal-gaps?${params}`)
}

// 告警命中时所用的时序规则版本：单事件告警或旧版本告警返回空列表
export interface TemporalRuleVersion { revision: string; createdAt: string; temporalRules: string[] }
export const fetchAlertTemporalRevisions = (alertId: string) =>
  get<{ items: TemporalRuleVersion[] }>(`/api/temporal-rule-snapshots?${new URLSearchParams({ alertId })}`)

export interface ArchivedTemporalRule {
  id: string
  title: string
  author?: string
  kind: 'event_count' | 'sequence' | 'temporal'
  groupBy: 'asset' | 'account' | 'asset_source_ip'
  severity: number
  windowSeconds: number
  threshold?: number
  minAssets: number
  references: string[]
  source: string
  base: Record<string, string>
}
export const fetchArchivedTemporalRule = (revision: string, rule: string) =>
  get<{ revision: string; createdAt: string; rules: ArchivedTemporalRule[] }>(`/api/temporal-rule-snapshots/${encodeURIComponent(revision)}?${new URLSearchParams({ rule })}`)

export interface DirectorySource {
  id: string
  groupId: string
  kind: string
  authority: string
  lastStartedAt: string | null
  lastFinishedAt: string | null
  latestRunId: string | null
  latestStatus: string | null
  latestErrorCode: string | null
  latestStartedAt: string | null
  latestFinishedAt: string | null
}
export interface DirectoryAccount {
  windowsSid: string | null
  id: string
  sourceId: string
  externalId: string
  username: string
  enabled: boolean | null
  observedAt: string
}
export interface DirectoryRun {
  id: string
  sourceId: string
  startedAt: string
  finishedAt: string | null
  status: string
  errorCode: string
  accountCount: number
}
export const fetchDirectories = (groupId: string) => get<{ items: DirectorySource[]; truncated: boolean }>(`/api/identity-directories?${new URLSearchParams({ groupId, limit: '200' })}`)
export const fetchDirectoryAccounts = (sourceId: string, after = '') => get<{ items: DirectoryAccount[]; truncated: boolean; next: string | null }>(`/api/identity-directories/${encodeURIComponent(sourceId)}/accounts?${new URLSearchParams({ limit: '25', ...(after ? { after } : {}) })}`)
export const fetchDirectoryRuns = (sourceId: string) => get<{ items: DirectoryRun[]; truncated: boolean }>(`/api/identity-directories/${encodeURIComponent(sourceId)}/runs?limit=200`)

export interface IdentityObservation {
  eventId: string
  assetId: string
  groupId: string | null
  ts: string
  sid: string | null
  name: string | null
  domain: string | null
  logonId: string | null
  success: boolean | null
  state: string
  detail: string
}

export interface IdentityDirectoryCandidate {
  accountId: string
  sourceId: string
  authority: string
  username: string
  sid: string
  enabled: boolean | null
  observedAt: string
  lastSuccessfulSync: string | null
  seenInLatestSync: boolean
}
export const fetchIdentityCandidates = (eventId: string) => get<{ items: IdentityDirectoryCandidate[]; truncated: boolean; ambiguous: boolean }>(`/api/identity-observations/${encodeURIComponent(eventId)}/directory-accounts`)

export function fetchIdentityObservations(assetId: string, hours: number) {
  const to = new Date()
  const from = new Date(to.getTime() - hours * 3600000)
  const params = new URLSearchParams({ assetId, from: from.toISOString(), to: to.toISOString(), limit: '200' })
  return get<{ items: IdentityObservation[]; truncated: boolean }>(`/api/identity-observations?${params}`)
}

// 全局身份图：目录账号为锚点，强证据自动链接，其余人工确认
export interface LoginStat {
  success: number
  failure: number
  last: string | null
  sources: string[]
}
export interface IdentitySummary {
  id: string
  groupId: string
  kind: 'directory' | 'host'
  anchorKind: AccountKind
  name: string | null
  sid: string | null
  uid: number | null
  assetId: string | null
  hostname: string | null
  authority: string | null
  createdAt: string
  accounts: number
  hosts: number
  lastSeen: string | null
  manual: boolean
  // 系统账号（UID 在系统范围且没登录过），只在列表里给
  system?: boolean
}
export type AccountKind = 'directory' | 'windows' | 'linux'
export type LinkBasis = 'directory_anchor' | 'ad_sid' | 'host_local' | 'manual'
export interface IdentityAccount {
  id: string
  kind: AccountKind
  name: string | null
  domain: string | null
  sid: string | null
  uid: number | null
  assetId: string | null
  hostname: string | null
  authority: string | null
  firstSeen: string
  lastSeen: string
  linkId: string | null
  identityId: string | null
  basis: LinkBasis | null
  confidence: string | null
  evidence: Record<string, unknown> | null
  source: string | null
  linkedAt: string | null
  logins: LoginStat | null
}
export interface IdentityLinkHistory {
  id: string
  accountId: string
  accountKind: AccountKind
  accountName: string | null
  assetId: string | null
  basis: LinkBasis
  confidence: string
  evidence: Record<string, unknown>
  source: string
  createdAt: string
  revokedAt: string | null
  revokedBy: string | null
  revokeReason: string | null
}
export interface IdentityMergeCandidate {
  account: IdentityAccount
  fromIdentityId: string
  toIdentityId: string
  toName: string | null
  toKind: 'directory' | 'host'
  toHostname: string | null
  matchedAccountId: string
  matchedName: string | null
  matchedKind: AccountKind
  reason: 'same_name' | 'similar_name' | 'sid_ambiguous'
  direction: 'incoming' | 'outgoing'
  rejectionId: string | null
}
export interface UnmatchedLogin {
  name: string
  state: 'no_account' | 'no_snapshot' | 'snapshot_unavailable'
  success: number
  failure: number
  last: string
  sources: string[]
}
export const fetchIdentities = (groupId: string, q: string, kind: string, offset: number, includeSystem = false) =>
  get<{ items: IdentitySummary[]; truncated: boolean }>(`/api/identities?${new URLSearchParams({ groupId, q, kind, offset: String(offset), limit: '100', includeSystem: String(includeSystem) })}`)
export const fetchIdentity = (id: string, hours: number) =>
  get<{ identity: IdentitySummary; accounts: IdentityAccount[]; truncated: boolean; history: IdentityLinkHistory[] }>(`/api/identities/${encodeURIComponent(id)}?hours=${hours}`)
export const fetchIdentityMergeCandidates = (id: string) =>
  get<{ items: IdentityMergeCandidate[]; truncated: boolean }>(`/api/identities/${encodeURIComponent(id)}/candidates`)
export const confirmIdentityLink = async (identityId: string, accountId: string) => { await send('POST', `/api/identities/${encodeURIComponent(identityId)}/links`, { accountId }) }
export const rejectIdentityCandidate = async (identityId: string, accountId: string) => { await send('POST', `/api/identities/${encodeURIComponent(identityId)}/rejections`, { accountId }) }
export const revokeIdentityLink = async (linkId: string) => { await send('DELETE', `/api/identity-links/${encodeURIComponent(linkId)}`) }
export const revokeIdentityRejection = async (id: string) => { await send('DELETE', `/api/identity-rejections/${encodeURIComponent(id)}`) }
export const fetchAssetIdentityAccounts = (assetId: string, hours: number) =>
  get<{ accounts: IdentityAccount[]; unmatched: UnmatchedLogin[]; pending: number; truncated: boolean }>(`/api/assets/${encodeURIComponent(assetId)}/identity-accounts?hours=${hours}`)

export const fetchSuppressions = () => get<Suppression[]>('/api/suppressions')

// 运维自动化：运维脚本、AI 运维插件这类日常自动化的 SSH 登录身份。平台自动识别（origin=auto），
// 组管理员也可以手工添加；它们的告警保留可查，但不进事件与研判
export interface AutomationEvidence {
  windowDays: number
  days: number
  logins: number
  hosts: number
  addresses: string[]
  lastLogin: string
  humanBenign: number
  aiBenign: number
  alerts: number
  checkedAt: string
}

export interface TrustedSource {
  id: string
  createdAt: string
  groupId: string
  name: string
  reason: string | null
  createdBy: string
  expiresAt: string
  keyFingerprint: string | null
  sourceCidr: string | null
  loginUser: string | null
  matchedCount: number
  lastMatchedAt: string | null
  revokedAt: string | null
  revokedBy: string | null
  origin: 'auto' | 'manual'
  pinned: boolean
  evidence: AutomationEvidence | null
  // verdict：它的告警被判属实、恶意或可疑，系统停用
  revokeCause: string | null
  revokeIncidentId: string | null
}

// 组内近期 SSH 登录，按登录身份归并，说明为什么（没）被自动识别
export type CandidateReason = 'eligible' | 'no_key' | 'public' | 'scattered' | 'flagged' | 'irregular' | 'quiet' | 'pending'
  | 'few_verdicts' | 'covered' | 'declined' | 'disabled'
export interface TrustedCandidate {
  user: string
  addresses: string[]
  keyType: string | null
  keyFingerprint: string | null
  logins: number
  days: number
  hosts: number
  lastSeen: string
  alerts: number
  humanBenign: number
  aiBenign: number
  pending: number
  reason: CandidateReason
  trustedSourceIds: string[]
}

export const fetchTrustedSources = (groupId: string) => get<TrustedSource[]>(`/api/trusted-sources?groupId=${encodeURIComponent(groupId)}`)
export const fetchTrustedCandidates = (groupId: string) => get<TrustedCandidate[]>(`/api/trusted-sources/candidates?groupId=${encodeURIComponent(groupId)}`)
export async function createTrustedSource(body: {
  groupId: string
  name: string
  reason?: string
  keyFingerprint?: string
  sourceCidr?: string
  loginUser?: string
  expiresInDays: number
}): Promise<TrustedSource> {
  return (await send('POST', '/api/trusted-sources', body)).json()
}
export const updateTrustedSource = (id: string, body: {
  name?: string
  reason?: string
  expiresInDays?: number
  pinned?: boolean
  enabled?: boolean
}) => send('PATCH', `/api/trusted-sources/${encodeURIComponent(id)}`, body)
export const deleteTrustedSource = (id: string) => send('DELETE', `/api/trusted-sources/${encodeURIComponent(id)}`)

// 自治总控：权威事实（管理员录入，研判当前提引用）与运维意图（登记人声明的操作范围）
export type FactKind = 'key' | 'channel' | 'asset_role' | 'decision' | 'change'
export interface Fact {
  id: string
  // 研判结论里引用的编号，F-xxxxxxxx
  ref: string
  createdAt: string
  updatedAt: string
  kind: FactKind
  subject: string
  groupId: string | null
  assetId: string | null
  hostname?: string
  holder: string
  // 持有人的可读名字：集成显示集成名称，用户显示用户名
  holderName: string
  shared?: boolean
  content: string
  source: string
  createdBy: string
  expiresAt: string | null
  retiredAt: string | null
  retiredBy: string | null
  citedCount: number
  lastCitedAt: string | null
}

export interface Intent {
  id: string
  // I-xxxxxxxx
  ref: string
  createdAt: string
  createdBy: string
  // 登记人的可读名字
  createdByName: string
  keyFingerprint: string
  sourceAddr: string
  assetIds: string[]
  hostnames: string[] | null
  category: string
  note: string
  startsAt: string
  expiresAt: string
  endedAt: string | null
  endedBy: string | null
  late: boolean
  active: boolean
}

export const fetchFacts = (q: { assetId?: string; retired?: boolean } = {}) =>
  get<Fact[]>(`/api/facts?${new URLSearchParams({ ...(q.assetId ? { assetId: q.assetId } : {}), ...(q.retired ? { retired: '1' } : {}) })}`)
export async function createFact(body: {
  kind: FactKind
  subject: string
  assetId?: string
  groupId?: string
  holder: string
  shared?: boolean
  content: string
  expiresInDays: number
}): Promise<Fact> {
  return (await send('POST', '/api/facts', body)).json()
}
export const updateFact = (id: string, body: { holder?: string; shared?: boolean; content?: string; expiresInDays?: number }) =>
  send('PATCH', `/api/facts/${encodeURIComponent(id)}`, body)
export const retireFact = (id: string) => send('POST', `/api/facts/${encodeURIComponent(id)}/retire`)

export const fetchIntents = (active = false) => get<Intent[]>(`/api/intents${active ? '?active=1' : ''}`)
export async function createIntent(body: {
  keyFingerprint: string
  sourceAddr: string
  assetIds: string[]
  category: string
  note: string
  durationMinutes: number
  startedAt?: string
}): Promise<Intent> {
  return (await send('POST', '/api/intents', body)).json()
}
export const endIntent = (id: string) => send('POST', `/api/intents/${encodeURIComponent(id)}/end`)

// 自治总控：SSH 授权钥匙盘点观测与管理员认领
export interface SSHKeyObservation {
  id: string
  assetId: string
  groupId: string | null
  hostname: string
  account: string
  filePath: string
  keyType: string
  fingerprint: string
  comment: string
  options: string[]
  firstSeen: string
  lastSeen: string
  lastLoginAt: string | null
  lastLoginIp?: string
  usageStatus: 'active' | 'idle'
  claimStatus: 'claimed' | 'unclaimed'
  shared?: boolean
  factRef?: string
  holder?: string
  holderName?: string
  factContent?: string
  addedByUser?: string
  addedByIp?: string
  addedByKeyFp?: string
  removalApprovalId?: string
  removalStatus?: string
}

export interface SSHKeyHostConfig {
  assetId: string
  hostname: string
  authorizedKeysCommand: string
  authorizedKeysCommandUser?: string
  lastReportedAt: string
}

export interface SSHKeysResponse {
  keys: SSHKeyObservation[]
  hostConfigs: SSHKeyHostConfig[]
}

export const fetchSSHKeys = (assetId?: string) =>
  get<SSHKeysResponse>(`/api/ssh-keys${assetId ? `?${new URLSearchParams({ assetId })}` : ''}`)

export async function claimSSHKey(body: {
  fingerprint: string
  holder: string
  shared?: boolean
  machine: string
  purpose: string
  groupId?: string
  assetId?: string
  expiresInDays: number
}): Promise<Fact> {
  return (await send('POST', '/api/ssh-keys/claim', body)).json()
}

export async function proposeSSHKeyRemoval(id: string): Promise<Approval> {
  return (await send('POST', `/api/ssh-keys/${encodeURIComponent(id)}/propose-removal`)).json()
}
export type StandingRuleTier = 'auto' | 'propose' | 'human'

export interface StandingRuleTemplate {
  key: string
  name: string
  conditionSummary: string
  defaultTier: StandingRuleTier
  allowedTiers: StandingRuleTier[]
  defaultWindow?: string
  defaultCooldownMinutes: number
  defaultParams?: Record<string, unknown>
  rollbackHint: string
  builtin: boolean
  requiresHostScope?: boolean
}

export interface StandingRule {
  id: string
  ref: string
  createdAt: string
  updatedAt: string
  builtinKey: string
  name: string
  conditionSummary: string
  condition?: Record<string, unknown>
  actionTemplate: string
  actionParams?: Record<string, unknown>
  tier: StandingRuleTier
  allowedTiers: StandingRuleTier[]
  rollbackHint: string
  groupId: string | null
  groupName?: string
  assetIds: string[]
  hostnames?: string[]
  maintenanceWindow: string
  cooldownMinutes: number
  createdBy: string
  createdByName: string
  enabled: boolean
  consecutiveFailures: number
  degradedAt: string | null
  degradedReason?: string
  lastRunAt: string | null
  lastRunStatus: string
  hitsToday: number
  hits30d: number
  autoToday: number
}

export interface StandingRuleRun {
  id: string
  createdAt: string
  completedAt: string | null
  ruleId: string
  groupId: string
  assetId: string
  hostname: string
  findingId: string | null
  tier: StandingRuleTier
  status: string
  hitSummary: string
  command: string
  commandId: string | null
  approvalId: string | null
  result: string
  rollback: string
}

export const fetchStandingRules = () => get<StandingRule[]>('/api/standing-rules')
export const fetchStandingRuleTemplates = () => get<StandingRuleTemplate[]>('/api/standing-rules/templates')
export async function createStandingRule(body: {
  name: string
  conditionSummary: string
  actionTemplate: string
  actionParams?: Record<string, unknown>
  tier: StandingRuleTier
  groupId?: string | null
  assetIds?: string[]
  maintenanceWindow?: string
  cooldownMinutes: number
  enabled: boolean
}): Promise<StandingRule> {
  return (await send('POST', '/api/standing-rules', body)).json()
}
export async function updateStandingRule(id: string, body: {
  name?: string
  conditionSummary?: string
  actionParams?: Record<string, unknown>
  tier?: StandingRuleTier
  groupId?: string | null
  clearGroup?: boolean
  assetIds?: string[]
  maintenanceWindow?: string
  cooldownMinutes?: number
  enabled?: boolean
}): Promise<StandingRule> {
  return (await send('PATCH', `/api/standing-rules/${encodeURIComponent(id)}`, body)).json()
}
export const deleteStandingRule = (id: string) => send('DELETE', `/api/standing-rules/${encodeURIComponent(id)}`)

// 总控待答问题：子 Agent 与结案审计答不了的归属、授权、策略、权限问题，按主题合并，只有平台管理员在这里作答
export type QuestionKind = 'owner' | 'authorization' | 'policy' | 'permission'
export type QuestionSubjectKind = 'key' | 'ip' | 'asset' | 'domain' | 'change' | 'rule' | 'fact' | 'renewal'
export interface QuestionAnswer {
  choice: string
  holder?: string
  content?: string
  ruleId?: string
  tier?: StandingRuleTier
  scope?: string
  expiresAt?: string
}
export interface RenewalSummary {
  expiryDate: string
  targetKind: string
  total: number
  pending: number
  renewed: number
  declined: number
  skipped: number
}
export interface RenewalItemView {
  factId: string
  factRef: string
  factKind: string
  subject: string
  subjectLabel: string
  content: string
  createdBy: string
  assetId?: string
  hostname?: string
  expiresAt?: string
  baselineExpiresAt: string
  retired?: boolean
  expired?: boolean
  decision?: string
  newExpiresAt?: string
  decidedBy?: string
  decidedAt?: string
}
export interface RenewalDecisionInput {
  factId: string
  choice: 'grant' | 'deny'
  expiresInDays?: number
}
export interface RenewalItemResult {
  factId: string
  factRef: string
  choice: string
  status: 'renewed' | 'declined' | 'failed'
  expiresAt?: string
  error?: string
}
export interface Question {
  id: string
  // Q-xxxxxxxx
  ref: string
  createdAt: string
  updatedAt: string
  kind: QuestionKind
  subjectKind: QuestionSubjectKind
  subject: string
  subjectLabel: string
  status: 'open' | 'answered' | 'voided'
  incidentCount: number
  findingCount: number
  askedCount: number
  answer?: QuestionAnswer
  answeredBy?: string
  answeredAt?: string
  factRef?: string
  ruleRef?: string
  ruleId?: string
  // 域名问题：注册域只用于分组展示；scopes 是可选父域，共享托管、外带、隧道类域为空
  domainGroup?: string
  scopes?: string[]
  // 同一次结案审计拒绝里一并提出的同类待答问题，作答时可一并答掉
  siblings?: { id: string; ref: string; subjectLabel: string }[]
  // 批量续期问题汇总
  renewalSummary?: RenewalSummary
}
export interface QuestionEvidence {
  at: string
  source: string
  incident?: string
  finding?: string
  session?: string
  ref?: string
  // 可能含攻击者可控的原文，只在控制台显示
  note?: string
}
export interface QuestionDetail extends Question {
  evidence: QuestionEvidence[]
  incidents: { id: string; title: string; status: string }[]
  findings: { id: string; title: string; hostname: string; status: string }[]
  renewalItems?: RenewalItemView[]
}
export const fetchQuestions = (status: 'open' | 'answered' | 'voided' = 'open') => get<Question[]>(`/api/questions?status=${status}`)
export const fetchQuestion = (id: string) => get<QuestionDetail>(`/api/questions/${encodeURIComponent(id)}`)
export async function answerQuestion(id: string, body: {
  choice?: string
  scope?: string
  holder?: string
  content?: string
  ruleId?: string
  tier?: StandingRuleTier
  expiresInDays?: number
  siblings?: boolean
  items?: RenewalDecisionInput[]
}): Promise<{
  factRef?: string
  ruleRef?: string
  requeuedFindings: number
  siblingsAnswered?: number
  questionStatus?: string
  succeeded?: number
  failed?: number
  remaining?: number
  renewalResults?: RenewalItemResult[]
  warning?: string
}> {
  return (await send('POST', `/api/questions/${encodeURIComponent(id)}/answer`, body)).json()
}
export const fetchStandingRuleRuns = (id: string) => get<StandingRuleRun[]>(`/api/standing-rules/${encodeURIComponent(id)}/runs`)

export async function createSuppression(body: {
  ruleId: string
  assetId?: string | null
  reason?: string
  expiresInDays?: number
  conditions?: SuppressCondition[]
}): Promise<Suppression> {
  const r = await post('/api/suppressions', body)
  if (!r.ok) await fail(r)
  return r.json()
}

export async function deleteSuppression(id: string): Promise<void> {
  const r = await fetch(`/api/suppressions/${id}`, { method: 'DELETE' })
  check(r)
  if (!r.ok) await fail(r)
}

export interface Stats {
  events24h: number
  alerts24h: number
  openIncidents: number
  // 未结案里需要人看的：AI 非良性，或良性但高危及以上（与通知策略同一口径）
  reviewIncidents: number
  incidentsByStatus: Record<string, number>
  alertTrend: { hour: string; count: number }[]
  topRules: { ruleId: string; ruleTitle: string | null; ruleAuthor?: string; count: number }[]
  alertsBySeverity: Record<string, number>
  assetsTotal: number
  assetsOnline: number
}

export const fetchStats = () => get<Stats>('/api/stats')

// 通知渠道健康：pendingIncidents 是需人工处理、超过 15 分钟仍没推送的事件（按可见范围计）
export interface NotifyHealth {
  status: 'ok' | 'unconfigured' | 'failing'
  pendingIncidents: number
  consecutiveFailures: number
  lastSuccessAt?: string
  lastFailureAt?: string
  lastError?: string
}

export const fetchNotifyHealth = () => get<NotifyHealth>('/api/notify/health')

export interface EventRow {
  id: string
  ts: string
  classUid: number
  source: string
  assetId: string | null
  username: string | null
  connTuple: string | null
  raw: unknown
  // 这条事件的告警来自已知自动化
  automation?: AutomationRef
}

// /api/events 的响应契约：items 是事件行，truncated 表示返回条数达到 limit（可能还有更早的），
// coverage 说明冷热两层的覆盖缺口（reason 非空 = 有缺口，与 scan_complete=false 同义）
export interface EventCoverage {
  hot_searched: boolean
  cold_searched: boolean
  scan_complete: boolean
  reason: '' | 'hot_keyword_degraded' | 'keyword_not_searched' | 'no_archive_schema' | 'scan_incomplete' | 'before_archive'
}

export interface EventsResult {
  from: string
  to: string
  nextCursor?: string
  items: EventRow[]
  truncated: boolean
  coverage: EventCoverage
}

// 问 AI 的数据来源边界：candidates_hot_only 恒为 true（关联候选只查热表，热目标的历史
// 关联也可能已归档）；target_from_archive 表示目标事件本身来自冷层（热表已无此行）
export interface EventAIArchive {
  target_from_archive: boolean
  candidates_hot_only: boolean
}

// 问 AI：related 是查库得出的确定关联（父进程链、同一进程、子进程、同一连接、同一远端、前后同主机）；
// explain 是模型读这条日志与候选后的解读，挑出的相关日志只会来自候选
export type Relation = 'ancestor' | 'process' | 'child' | 'connection' | 'peer' | 'nearby'
export interface RelatedGroup { relation: Relation; events: EventRow[] }
export interface RelatedEvents { groups: RelatedGroup[]; archive?: EventAIArchive }
export interface EventExplanation {
  verdict: 'benign' | 'suspicious' | 'malicious' | 'unknown'
  title: string; summary: string; points: string[]; next: string[]
  related: { id: string; why: string }[]
  // 候选边界说明（candidates_hot_only=true 表示候选未覆盖冷层，热目标也会带）
  archive?: EventAIArchive
}
export const fetchRelatedEvents = (id: string) => get<RelatedEvents>(`/api/events/${id}/related`)
// 后台 AI 任务：发起后立即返回，结果在服务端，前端轮询；换页、刷新都能接着看
export interface AIJob<T> { id?: string; status: 'none' | 'running' | 'done' | 'failed'; result?: T; error?: string; createdAt?: string; finishedAt?: string }
export const fetchExplain = (id: string, lang: string) => get<AIJob<EventExplanation>>(`/api/events/${id}/explain?lang=${lang}`)
export const startExplain = async (id: string, lang: string, refresh = false): Promise<AIJob<EventExplanation>> =>
  (await send('POST', `/api/events/${id}/explain?lang=${lang}${refresh ? '&refresh=1' : ''}`)).json()

export const searchEvents = async (params: {
  srcIp?: string
  dstIp?: string
  srcPort?: string
  dstPort?: string
  processName?: string
  commandLine?: string
  filePath?: string
  cursor?: string
  username?: string
  assetId?: string
  q?: string
  source?: string
  classUid?: number
  hours?: number
  // 给了精确时间窗就不看 hours（事件详情跳"日志上下文"用）
  from?: string
  to?: string
}) => {
  // /api/events 是对象契约 {items, truncated, coverage}：条数截断与覆盖缺口都在响应体里，
  // X-Truncated / X-Archive-Coverage 头只是调试摘要，前端不读
  const qs = new URLSearchParams()
  for (const key of ['srcIp', 'dstIp', 'srcPort', 'dstPort', 'processName', 'commandLine', 'filePath'] as const) {
    if (params[key]) qs.set(key, params[key])
  }
  if (params.cursor) qs.set('cursor', params.cursor)
  if (params.username) qs.set('username', params.username)
  if (params.q) qs.set('q', params.q)
  if (params.assetId) qs.set('assetId', params.assetId)
  if (params.source) qs.set('source', params.source)
  if (params.classUid) qs.set('classUid', String(params.classUid))
  if (params.from) {
    qs.set('from', params.from)
    if (params.to) qs.set('to', params.to)
  } else if (params.hours)
    qs.set('from', new Date(Date.now() - params.hours * 3_600_000).toISOString())
  qs.set('limit', '200')
  const r = await fetch(`/api/events?${qs}`)
  check(r)
  if (!r.ok) await fail(r)
  return r.json() as Promise<EventsResult>
}

export interface AttackCoverage {
  tactics: {
    tactic: string
    rules: number
    techniques: { id: string; rules: number; hasData: boolean }[] | null
  }[]
  untagged: number
  noDataSource: number
}

export const fetchAttack = () => get<AttackCoverage>('/api/attack')

export interface RuleRow {
  kind?: 'event_count' | 'sequence' | 'temporal'
  windowSeconds?: number
  threshold?: number
  references?: string[]
  id: string
  title: string
  // 规则原文标题（有中文译名时才有），英文界面显示它
  titleEn?: string
  author?: string
  severity: number
  classUid: number
  product: string
  signal?: boolean
  locked?: boolean
  custom?: boolean
  enabled: boolean
  ingested: boolean
  source: string
}

export const fetchRules = () => get<RuleRow[]>('/api/rules')
export const toggleRuleEnabled = async (id: string, enabled: boolean): Promise<{ id: string; enabled: boolean }> =>
  (await send('PUT', `/api/rules/${encodeURIComponent(id)}/enabled`, { enabled })).json()

export interface CustomRule {
  id: string
  title: string
  severity: number
  classUid: number
  product: string
  author?: string
  enabled: boolean
  content: string
  createdBy: string
  updatedBy: string
  updatedAt: string
  error?: string
}
export interface CustomRuleImportReasonGroup {
  reason: string
  count: number
  sources?: string[]
}
export interface CustomRuleImportResult {
  imported: number
  skipped: number
  unsupported?: number
  failed: number
  enabled: boolean
  unsupportedReasons?: CustomRuleImportReasonGroup[]
  errors?: { source: string; reason: string }[]
}
export const fetchCustomRules = () => get<CustomRule[]>('/api/custom-rules')
export const checkCustomRule = async (content: string, hours = 24): Promise<BacktestResult> =>
  (await send('POST', `/api/custom-rules/check?hours=${hours}`, { content, enabled: true })).json()
export const saveCustomRule = async (id: string | null, content: string, enabled: boolean): Promise<{ id: string }> =>
  (await send(id ? 'PUT' : 'POST', id ? `/api/custom-rules/${encodeURIComponent(id)}` : '/api/custom-rules', { content, enabled })).json()
export const deleteCustomRule = (id: string) => send('DELETE', `/api/custom-rules/${encodeURIComponent(id)}`)
export async function importCustomRules(files: File[], enabled: boolean): Promise<CustomRuleImportResult> {
  const body = new FormData()
  body.append('enabled', enabled ? 'true' : 'false')
  for (const f of files) body.append('file', f)
  const r = await fetch('/api/custom-rules/import', { method: 'POST', body })
  check(r)
  if (!r.ok) await fail(r)
  return await r.json()
}
// 后端一次最多收 2000 个 id，全选大规则包时分批发
export const batchCustomRules = async (action: 'enable' | 'disable' | 'delete', ids: string[]): Promise<{ affected: number }> => {
  let affected = 0
  for (let i = 0; i < ids.length; i += 2000) {
    const res: { affected: number } = await (await send('POST', '/api/custom-rules/batch', { action, ids: ids.slice(i, i + 2000) })).json()
    affected += res.affected
  }
  return { affected }
}

export interface BacktestSample {
  id: string
  ts: string
  classUid: number
  source: string
  assetId?: string
  hostname?: string
  raw: unknown
}

export interface BacktestResult {
  ruleId: string
  hours: number
  scannedEvents: number
  truncated: boolean
  matchedCount: number
  hosts: { hostname: string; assetId?: string; count: number }[]
  samples: BacktestSample[]
}

export const backtestRule = async (id: string, hours = 24): Promise<BacktestResult> =>
  (await send('POST', `/api/rules/${encodeURIComponent(id)}/backtest?hours=${hours}`)).json()

export interface IntelRow {
  id: string
  createdAt: string
  kind: 'ip' | 'domain' | 'hash' | 'fuzzy'
  value: string
  source: string
  severity: number
  note: string | null
  expiresAt: string | null
  matchedCount: number
  lastMatchedAt: string | null
}

export const fetchIntel = () => get<IntelRow[]>('/api/intel')

// 情报订阅：内置公开源与自定义源的开关与同步状态，以及命中过的订阅情报
export interface IntelFeed {
  id: string
  name: string
  url: string
  severity: number
  enabled: boolean
  optional: boolean
  attribution?: string
  // 自定义源的格式与认证头名称，内置源为 null；url 只有主机名
  custom: { format: CustomFeedFormat; headerName?: string } | null
  count: number
  hits: number
  syncedAt: string | null
  attemptedAt?: string | null
  error?: string
}
export interface IntelFeeds {
  feeds: IntelFeed[]
  hits: IntelRow[]
  intervalHours: number
}
export const fetchIntelFeeds = () => get<IntelFeeds>('/api/intel/feeds')
export const saveIntelFeeds = async (enabled: string[]): Promise<IntelFeeds> =>
  (await send('PUT', '/api/intel/feeds', { enabled })).json()
export const syncIntelFeeds = async (): Promise<IntelFeeds> => (await send('POST', '/api/intel/feeds/sync')).json()
export type CustomFeedFormat = 'list' | 'hosts' | 'threatfox'
export interface CustomFeedInput {
  name: string
  url: string
  format: CustomFeedFormat
  severity: number
  headerName?: string
  headerValue?: string
}
export const addCustomIntelFeed = async (body: CustomFeedInput): Promise<IntelFeeds> =>
  (await send('POST', '/api/intel/feeds/custom', body)).json()
export const deleteCustomIntelFeed = async (id: string): Promise<IntelFeeds> =>
  (await send('DELETE', `/api/intel/feeds/custom/${encodeURIComponent(id)}`)).json()

export async function importIntel(body: {
  text: string
  source?: string
  severity?: number
  expiresInDays?: number
  replace?: boolean
}): Promise<{ imported: number; updated: number; skipped: number; revoked: number }> {
  const r = await post('/api/intel/import', body)
  if (!r.ok) await fail(r)
  return r.json()
}

// 单条情报写入：kind 可为 ip / domain / hash / fuzzy；已存在返回 409
export async function addIntel(body: { kind: 'ip' | 'domain' | 'hash' | 'fuzzy'; value: string; source?: string; severity?: number; note?: string; expiresInDays?: number }): Promise<IntelRow> {
  const r = await send('POST', '/api/intel', body)
  return r.json()
}

// 自定义与导入情报按来源分组的条数（以库为准，不含订阅）
export const fetchIntelSources = () => get<{ source: string; count: number }[]>('/api/intel/sources')

export const revokeIntelSource = async (source: string): Promise<{ revoked: number }> =>
  (await send('DELETE', `/api/intel?source=${encodeURIComponent(source)}`)).json()

export async function deleteIntel(id: string): Promise<void> {
  const r = await fetch(`/api/intel/${id}`, { method: 'DELETE' })
  check(r)
  if (!r.ok) await fail(r)
}

// 情报白名单：这些 IP、网段、域名撞上任何情报都不出告警，挡掉的次数计在 matchedCount
export interface IntelAllowRow {
  id: string
  createdAt: string
  createdBy: string
  kind: 'ip' | 'domain' | 'hash' | 'fuzzy'
  value: string
  reason: string
  expiresAt: string | null
  matchedCount: number
  lastMatchedAt: string | null
}

export const fetchIntelAllowlist = () => get<IntelAllowRow[]>('/api/intel/allowlist')
export const addIntelAllow = async (body: { value: string; reason: string; expiresInDays: number }): Promise<IntelAllowRow> =>
  (await send('POST', '/api/intel/allowlist', body)).json()
export const deleteIntelAllow = (id: string) => send('DELETE', `/api/intel/allowlist/${id}`)

// 运行参数：生效值与来源；env 为部署配置锁定，控制台只读
export interface RunParam {
  key: string
  group: 'detection' | 'operations' | 'ai' | 'session' | 'response' | 'intel'
  type: 'int' | 'bool' | 'text'
  default: string
  min: number
  max: number
  unit?: 'seconds' | 'minutes' | 'hours' | 'days' | 'percent' | 'count' | 'tokens' | 'mb'
  restart?: boolean
  value: string
  source: 'default' | 'console' | 'env'
}
export interface RunParamChange { key: string; value?: string; reset?: boolean }

export const fetchRunParams = () => get<RunParam[]>('/api/settings/runparams')
export const saveRunParams = async (changes: RunParamChange[]): Promise<RunParam[]> =>
  (await send('PUT', '/api/settings/runparams', { changes })).json()

export interface UserRow {
  id: string
  createdAt: string
  username: string
  role: string
}

export const fetchUsers = () => get<UserRow[]>('/api/users')

export async function createUser(body: {
  username: string
  password: string
  role: string
}): Promise<UserRow> {
  const r = await post('/api/users', body)
  if (!r.ok) await fail(r)
  return r.json()
}

export async function deleteUser(id: string): Promise<void> {
  const r = await fetch(`/api/users/${id}`, { method: 'DELETE' })
  check(r)
  if (!r.ok) await fail(r)
}

export async function resetUserPassword(id: string, password: string): Promise<void> {
  const r = await post(`/api/users/${id}/password`, { password })
  if (!r.ok) await fail(r)
}

export interface AuditRow {
  id: string
  ts: string
  username: string
  action: string
  target: string | null
  detail: string | null
  remoteAddr: string
}

// 关键词在后端匹配（用户、动作、对象、详情），最多返回最近 500 条
export const fetchAudit = (q?: string) => list<AuditRow>(`/api/audit${q ? `?q=${encodeURIComponent(q)}` : ''}`)

// 资产组：组是纳管与授权单位，role 为当前用户在组内的有效角色
export interface GroupRow {
  id: string
  createdAt: string
  name: string
  role: 'admin' | 'analyst' | 'viewer'
  assetCount: number
}

export interface MemberRow {
  userId: string
  username: string
  role: string
}

async function send(method: string, url: string, body?: unknown): Promise<Response> {
  const r = await fetch(url, {
    method,
    headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  check(r)
  if (!r.ok) await fail(r)
  return r
}

export interface MemoryRow {
  id: string
  groupId: string
  assetId: string | null
  hostname?: string
  content: string
  source: 'ai' | 'human'
  author: string
  sessionId: string | null
  createdAt: string
  updatedAt: string
}

// 组内长期记忆：AI 在会话里记下的环境知识，人可以补充、改正、删除
export const fetchMemories = () => get<MemoryRow[]>('/api/memories')
export const createMemory = (body: { groupId: string; assetId?: string; content: string }) => send('POST', '/api/memories', body)
export const updateMemory = (id: string, content: string) => send('PATCH', `/api/memories/${id}`, { content })
export const deleteMemory = (id: string) => send('DELETE', `/api/memories/${id}`)

// 安装初始化：管理员同意用户协议、走完（或跳过）首次引导
export interface SetupState {
  agreementVersion: string
  accepted: boolean
  acceptedBy: string
  acceptedAt: string | null
  onboarded: boolean
}
export const fetchSetup = () => get<SetupState>('/api/setup')
export const acceptAgreement = (version: string) => send('POST', '/api/setup/agreement', { version })
export const finishOnboarding = (skipped: string[]) => send('POST', '/api/setup/onboarded', { skipped })

export const fetchGroups = () => get<GroupRow[]>('/api/groups')
export const createGroup = async (name: string): Promise<GroupRow> =>
  (await send('POST', '/api/groups', { name })).json()
export const deleteGroup = (id: string) => send('DELETE', `/api/groups/${id}`)
export const fetchMembers = (groupId: string) => get<MemberRow[]>(`/api/groups/${groupId}/members`)
export const setMember = (groupId: string, userId: string, role: string) =>
  send('PUT', `/api/groups/${groupId}/members/${userId}`, { role })
export const removeMember = (groupId: string, userId: string) =>
  send('DELETE', `/api/groups/${groupId}/members/${userId}`)
// 通知配置：控制台保存的为准，未保存过时后端返回环境变量默认值
export interface NotifySettings {
  url: string
  format: 'generic' | 'dingtalk' | 'feishu' | 'wecom'
  linkBase: string
  minSeverity: number
}
export const fetchNotifySettings = () => get<NotifySettings>('/api/settings/notify')
export const saveNotifySettings = (s: NotifySettings) => send('PUT', '/api/settings/notify', s)
export const testNotifySettings = (s: NotifySettings) => send('POST', '/api/settings/notify/test', s)

// AI 与外部情报配置：密钥只回是否已设与末四位；source 标明每项来自控制台还是环境变量
export type AIProtocol = 'chat-completions' | 'openai-responses' | 'anthropic-messages'
export type AIReasoningEffort = '' | 'none' | 'minimal' | 'low' | 'medium' | 'high' | 'xhigh' | 'max'
export interface AIProvider {
  id: string; name: string; baseUrl: string; protocol?: AIProtocol; model: string; piModel: string; fallbackModels: string; enabled: boolean
  apiKeySet: boolean; apiKeyHint?: string
}
export type AIProviderPatch = Omit<AIProvider, 'apiKeySet' | 'apiKeyHint'> & { apiKey?: string }
export interface AISettings {
  providers: AIProvider[]
  baseUrl: string; protocol: AIProtocol; model: string; piModel: string; fallbackModels: string; reasoningEffort: AIReasoningEffort
  contextWindow: number; maxOutputTokens: number; requestTimeoutSeconds: number; maxRetries: number; taskMaxRunning: number
  ptr: boolean; vtAlertMin: number
  threatBookKeySet: boolean; threatBookKeyHint?: string; apiKeySet: boolean; apiKeyHint?: string; vtKeySet: boolean; vtKeyHint?: string
  source: Record<string, 'console' | 'env'>
  canSaveSecrets: boolean
}
// 只发改动的项；密钥传空串表示清空；reset 里的项回到环境变量
export interface AISettingsPatch {
  providers?: AIProviderPatch[]
  baseUrl?: string; protocol?: AIProtocol; model?: string; piModel?: string; fallbackModels?: string; reasoningEffort?: AIReasoningEffort
  contextWindow?: number; maxOutputTokens?: number; requestTimeoutSeconds?: number; maxRetries?: number; taskMaxRunning?: number
  ptr?: boolean; vtAlertMin?: number; apiKey?: string; vtKey?: string; threatBookKey?: string; reset?: string[]
}
export const fetchAIModels = async (p: AISettingsPatch & { providerId?: string }): Promise<{ models: string[] }> => (await send('POST', '/api/settings/ai/models', p)).json()
export const fetchAISettings = () => get<AISettings>('/api/settings/ai')
export const saveAISettings = async (p: AISettingsPatch): Promise<AISettings> => (await send('PUT', '/api/settings/ai', p)).json()
export const testAISettings = async (p: AISettingsPatch & { target: 'model' | 'piModel' | 'vt' }): Promise<{ ms: number; reply: string }> =>
  (await send('POST', '/api/settings/ai/test', p)).json()

// AI 用量：按天、用途、模型聚合；支持 Solaris 五维精确统计（input / output / cacheRead / cacheWrite / reasoning）
export interface AIUsageRow {
  day: string; feature: string; model: string
  input: number; output: number; cacheRead: number; cacheWrite?: number; reasoning?: number; calls: number
}
export interface AIUsageTop { id: string; title: string; kind: string; group: string; model: string; tokens: number; calls: number; lastAt: string }
// 研判准确度：只有人写理由的结案算独立判断，采纳 AI 与自动结案只计数
export interface AccuracyCounts { reviewed: number; aiBenign: number; missed: number; aiAlarm: number; falseAlarm: number; authorized: number; adopted: number; auto: number }
export interface AccuracyRow extends AccuracyCounts { key: string; title?: string }
export interface AccuracyCase { id: string; title: string; verdict: string; model: string; status: string; resolvedBy: string; resolvedAt: string }
export const fetchAIAccuracy = (days: number) =>
  get<{ days: number; total: AccuracyCounts; byModel: AccuracyRow[] | null; byRule: AccuracyRow[] | null; missed: AccuracyCase[] | null; falseAlarms: AccuracyCase[] | null }>(`/api/settings/ai/accuracy?days=${days}`)

export const fetchAIUsage = (days: number) =>
  get<{ rows: AIUsageRow[]; top: AIUsageTop[] }>(`/api/settings/ai/usage?days=${days}&tz=${encodeURIComponent(Intl.DateTimeFormat().resolvedOptions().timeZone)}`)

// 主机接入：令牌按组签发，明文只在创建时返回一次
export interface EnrollStatus {
  enabled: boolean
  reason: string
  platforms: string[]
  // 流量探针：只看 sensor 安装包，与 agent 分开判断
  sensorEnabled?: boolean
  sensorReason?: string
  sensorPlatforms?: string[] | null
}
// agent 令牌接端点 agent；sensor 令牌接流量探针，只有平台管理员能签
export type EnrollKind = 'agent' | 'sensor'
export interface EnrollToken {
  id: string
  groupId: string
  kind?: EnrollKind
  createdBy: string
  createdAt: string
  expiresAt: string
  revoked: boolean
  uses: number
  token?: string
}
export const fetchEnrollStatus = () => get<EnrollStatus>('/api/enroll-tokens/status')
export const fetchEnrollTokens = (groupId: string) => get<EnrollToken[]>(`/api/enroll-tokens?groupId=${groupId}`)
export const createEnrollToken = async (groupId: string, days: number, kind: EnrollKind = 'agent'): Promise<EnrollToken> =>
  (await send('POST', '/api/enroll-tokens', { groupId, days, kind })).json()
export const revokeEnrollToken = (id: string) => send('DELETE', `/api/enroll-tokens/${id}`)

export const assignAsset = (groupId: string, assetId: string) =>
  send('PUT', `/api/groups/${groupId}/assets/${assetId}`)
export const unassignAsset = (groupId: string, assetId: string) =>
  send('DELETE', `/api/groups/${groupId}/assets/${assetId}`)

// Pi 会话。后端直接返回 ent 实体，字段是 snake_case
export interface AgentSession {
  id: string
  created_at: string
  kind: 'chat' | 'task'
  group_id: string
  initiator: string
  model: string
  title?: string
  status: 'running' | 'idle' | 'succeeded' | 'failed'
  error?: string
  // 「交给 AI」绑定的对象：incident:<id> / finding:<id>
  subjects?: string[]
  // 交互式 Solaris 会话归属节点标识
  owner_node_id?: string
}

export interface TaskBoardItem {
  id: string
  title: string
  status: 'pending' | 'in_progress' | 'done' | 'blocked' | 'skipped' | string
  note?: string
}

export interface TaskBoardRecord {
  rev?: number
  active_headline?: string
  activeHeadline?: string
  summary?: { total?: number; done?: number; in_progress?: number; pending?: number; blocked?: number; skipped?: number }
  items: TaskBoardItem[]
}

export interface AskUserOption {
  id: string
  label: string
  description?: string
}

export interface SessionInteraction {
  interactionId: string
  kind: 'ask_user' | 'tool_approval' | string
  status: 'pending' | 'resolved' | 'expired' | 'cancelled' | string
  payload?: {
    question?: string
    options?: AskUserOption[]
    multiSelect?: boolean
    allowFreeText?: boolean
    context?: string
  }
  expiresAt?: string
}

export interface SessionLiveEvent {
  type: string
  session_id: string
  conversation_id?: string
  data?: Record<string, unknown>
  at: string
}

export interface ArtifactSlice {
  artifactRef: string
  sha256: string
  kind: string
  text: string
  offset: number
  byteLength?: number
  nextOffset?: number
  totalBytes: number
  done: boolean
}

// Pi 原生消息，原样存库、原样回放
export type ContentPart =
  | { type: 'text'; text: string }
  | { type: 'thinking'; thinking: string }
  | { type: 'toolCall'; id: string; name: string; arguments: Record<string, unknown> }
  | { type: 'image' }

export type PiMessage =
  | { role: 'user'; content: string | ContentPart[] }
  | { role: 'assistant'; content: ContentPart[]; stopReason?: string; errorMessage?: string; partial?: boolean; partialTruncated?: boolean }
  | { role: 'toolResult'; toolCallId: string; toolName: string; content: ContentPart[]; isError: boolean }

export interface SessionMessage {
  id: string
  created_at: string
  seq: number
  role: string
  content: PiMessage
}

export const fetchAgentSessions = (groupId: string) =>
  get<AgentSession[]>(`/api/agent-sessions?groupId=${groupId}`)

// 列表只有最近 100 个，深链接必须按 id 直接取
export const fetchAgentSession = (id: string) => get<AgentSession>(`/api/agent-sessions/${id}`)

export const createAgentSession = async (body: {
  groupId: string
  title?: string
  subjects?: string[]
}): Promise<AgentSession> => (await send('POST', '/api/agent-sessions', body)).json()

// 旧版补证会话把 assistant 的 content 存成了字符串（库里仍有），在这里统一成分段数组，各处都按 PiMessage 用
const normalizeMessage = (m: SessionMessage): SessionMessage => {
  const content: unknown = m.content.content
  return m.content.role === 'assistant' && typeof content === 'string'
    ? { ...m, content: { ...m.content, content: [{ type: 'text', text: content }] } }
    : m
}

export const fetchSessionMessages = async (id: string, afterSeq = 0) =>
  (await get<SessionMessage[]>(`/api/agent-sessions/${id}/messages${afterSeq ? `?afterSeq=${afterSeq}` : ''}`)).map(normalizeMessage)

// 服务端按 seq 升序每页最多返回 1000 条。追到末页后只保留最近一页，后续刷新从末条续取。
export interface SessionHistory {
  items: SessionMessage[]
  total: number
}

export async function fetchSessionHistory(id: string, previous: SessionHistory | undefined, signal: AbortSignal): Promise<SessionHistory> {
  const limit = 1000
  let history = previous ?? { items: [], total: 0 }
  for (;;) {
    const after = history.items.at(-1)?.seq ?? 0
    const page = await fetchSessionMessages(id, after)
    signal.throwIfAborted()
    if (!page.length) return history
    if (!(page[page.length - 1].seq > after)) throw new Error('会话消息序号未递增')
    history = { items: history.items.concat(page).slice(-limit), total: history.total + page.length }
    if (page.length < limit) return history
  }
}

// 发消息只是让后台开跑：会话切到 running 就返回，运行不随页面走；进度靠轮询会话与消息
export interface AttachedContext {
  kind: 'incident' | 'finding' | 'asset' | 'question' | 'task_run'
  id: string
  label?: string
  groupId?: string
}

export const startSessionMessage = (id: string, prompt: string, attachedContext?: AttachedContext | null) =>
  send(
    'POST',
    `/api/agent-sessions/${id}/messages`,
    attachedContext
      ? { prompt, attachedContext: { kind: attachedContext.kind, id: attachedContext.id, label: attachedContext.label } }
      : { prompt },
  )

// 停止：写一条停止请求，后台运行所在节点几秒内收手，会话回到空闲可以接着问
export const cancelSession = (id: string) => send('POST', `/api/agent-sessions/${id}/cancel`)

// 实时事件流地址（SSE）：推送 delta、工具执行态、TaskBoard、ask_user 交互与压紧提示
export const sessionEventsUrl = (id: string) => `/api/agent-sessions/${id}/events`

// 中途纠偏（Steer）：对话运行中直接发送补充指引，无需中止当前轮次
export const steerSession = (id: string, prompt: string) =>
  send('POST', `/api/agent-sessions/${id}/steer`, { prompt })

// 回复 AI 运行中发起的 ask_user 人机交互问题
export const resolveSessionInteraction = (id: string, interactionId: string, resolution: Record<string, unknown>) =>
  send('POST', `/api/agent-sessions/${id}/interactions/${encodeURIComponent(interactionId)}`, resolution)

// 读取会话最新 Solaris TaskBoard
export const fetchSessionTaskBoard = (id: string) => get<TaskBoardRecord>(`/api/agent-sessions/${id}/tasks`)

// 分片读取 Solaris 工具大输出产物（Artifact）
export const fetchSessionArtifact = (id: string, ref: string, offset = 0, limit = 65536) =>
  get<ArtifactSlice>(`/api/agent-sessions/${id}/artifacts/${encodeURIComponent(ref)}?offset=${offset}&limit=${limit}`)

// 审批与命令名单（组 admin）。实体字段 snake_case
export interface Approval {
  id: string
  created_at: string
  group_id: string
  session_id?: string
  asset_id: string
  requested_by: string
  origin: 'ai' | 'human'
  cmd: string
  timeout_ms: number
  status: 'pending' | 'approved' | 'rejected' | 'expired' | 'cancelled' | 'consumed'
  expires_at: string
  decided_by?: string
  decided_at?: string
}

export interface CommandPolicy {
  id: string
  created_at: string
  group_id: string
  origin: 'ai' | 'human'
  mode: 'allow' | 'deny'
  pattern: string
}

export const fetchApprovals = (groupId: string) => get<Approval[]>(`/api/approvals?groupId=${groupId}`)
export const decideApproval = (id: string, approve: boolean) =>
  send('POST', `/api/approvals/${id}/decision`, { approve })
export const fetchPolicies = (groupId: string) =>
  get<CommandPolicy[]>(`/api/command-policies?groupId=${groupId}`)
export const createPolicy = (groupId: string, origin: 'ai' | 'human', pattern: string) =>
  send('POST', '/api/command-policies', { groupId, origin, pattern })
export const deletePolicy = (id: string) => send('DELETE', `/api/command-policies/${id}`)

// 飞书私聊审批：本人绑定状态、连接状态与应用配置（密钥不回显）
export interface FeishuApprovalState {
  enabled: boolean
  app_id: string
  secret_set: boolean
  bound: boolean
  connection: string
  callback_verified: boolean
}
export const fetchFeishuApproval = () => get<FeishuApprovalState>('/api/approvals/feishu')
export const saveFeishuApproval = (body: { enabled: boolean; app_id: string; app_secret?: string }) =>
  send('PUT', '/api/settings/feishu-approval', body)
export const requestFeishuBinding = async () =>
  (await send('POST', '/api/approvals/feishu/bind')).json() as Promise<{ code: string; expires_in: number }>
export const unbindFeishu = () => send('DELETE', '/api/approvals/feishu/bind')
export const sendFeishuTest = () => send('POST', '/api/approvals/feishu/test')

// Pi 报告：库里只有 Markdown，HTML / PDF 由后端按需渲染
export interface AgentReport {
  id: string
  created_at: string
  session_id: string
  group_id: string
  title: string
  markdown: string
  // ok 无需处理（只存档不推送）/ attention 有需要人处理的事项 / urgent 需要立即处理
  level: 'ok' | 'attention' | 'urgent'
  // 一句话结论；旧报告为空
  summary?: string
  // 当前用户是否看过：打开预览、HTML 或 PDF 都算
  read?: boolean
}

export const fetchAgentReports = (groupId: string) =>
  get<AgentReport[]>(`/api/agent-reports?groupId=${groupId}`)
export const reportHtmlUrl = (id: string) => `/api/agent-reports/${id}/html`

export async function markReportRead(id: string): Promise<void> {
  const r = await post(`/api/agent-reports/${id}/read`)
  if (!r.ok) await fail(r)
}

export async function markAllReportsRead(groupId: string): Promise<void> {
  const r = await post(`/api/agent-reports/read?groupId=${encodeURIComponent(groupId)}`)
  if (!r.ok) await fail(r)
}

// 走 fetch 而不是直接跳转：没装 Chromium 时后端回 503，要能在界面上报错
export async function downloadAgentPdf(r: AgentReport): Promise<void> {
  const resp = await fetch(`/api/agent-reports/${r.id}/pdf`)
  check(resp)
  if (!resp.ok) await fail(resp)
  const url = URL.createObjectURL(await resp.blob())
  const a = document.createElement('a')
  a.href = url
  a.download = `${r.title.replace(/[/\\?%*:|"<>]/g, '-')}.pdf`
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

// 预设任务：定义在仓库 YAML，界面只能启停与改周期（admin）
export type TaskCategory = 'ops' | 'security' | 'report' | ''
export interface TaskRow {
  id: string
  name: string
  nameEn: string
  description: string
  descriptionEn: string
  category: TaskCategory
  schedule: string
  customSchedule: string | null
  // 全局默认：没有单独设置的组跟它走
  enabled: boolean
  // 按组开关：组 ID → 是否运行，只含自己看得到的组
  groupEnabled: Record<string, boolean>
  model: string
  targetGroup: string
  prompt: string
  // 每个看得到且启用的组下一次开跑时间（含按组错峰偏移）
  nextRuns: Record<string, string>
  // nextRuns 里最早的一个；没有启用的组时为空
  nextRun: string | null
}

export interface TaskRunRow {
  reportId: string | null
  reportTitle: string | null
  // 这一轮做了多少步（工具调用次数）
  steps: number
  id: string
  taskId: string
  groupId: string
  sessionId: string | null
  startedAt: string
  finishedAt: string | null
  // interrupted：被停机打断，接手的调度器稍后重跑；skipped：并发上限已满、排队超过一个周期没轮到
  status: 'running' | 'succeeded' | 'failed' | 'interrupted' | 'skipped'
  error: string | null
  // 模型没在时限内交报告，报告是平台整理的保底报告（status 仍为 succeeded）
  partial: boolean
}

export const fetchTasks = () => get<TaskRow[]>('/api/tasks')
export const updateTask = async (
  id: string,
  body: { enabled?: boolean; customSchedule?: string },
): Promise<TaskRow> => (await send('PATCH', `/api/tasks/${id}`, body)).json()
export const fetchTaskRuns = (id: string) => get<TaskRunRow[]>(`/api/tasks/${id}/runs`)
// 立即运行只是记下请求，调度器下一次检查（默认 30 秒内）拉起
export const runTask = (id: string) => send('POST', `/api/tasks/${id}/run`)
// 任务日历：[from, to) 内已发生的运行与推算的计划；高频任务按天汇总，时间都由服务端算好
export interface TaskCalendarTask {
  id: string
  name: string
  nameEn: string
  category: TaskCategory
  // 周期不超过一小时：不逐次出格子，看 days
  frequent: boolean
  // 最近成功运行时长的中位数（秒）
  duration: number
}
export type TaskSlotStatus = TaskRunRow['status'] | 'planned'
export interface TaskCalendarSlot {
  taskId: string
  groupId: string
  start: string
  end: string
  status: TaskSlotStatus
  partial?: boolean
  runId?: string
  sessionId?: string
  error?: string
}
export interface TaskCalendar {
  tasks: TaskCalendarTask[]
  slots: TaskCalendarSlot[]
  // 高频任务某天（按请求的时区）的运行次数与失败次数
  days: { taskId: string; groupId: string; day: string; runs: number; failed: number }[]
  // 启用了夜间维护时的各晚维护时段
  maintenance: { start: string; end: string }[]
  truncated: boolean
}
export const fetchTaskCalendar = (from: Date, to: Date, tz: string) =>
  get<TaskCalendar>(`/api/tasks/calendar?${new URLSearchParams({ from: from.toISOString(), to: to.toISOString(), tz })}`)
// 任务在某个组上的开关；null 恢复跟随全局默认
export const setTaskGroup = (id: string, groupId: string, enabled: boolean | null) => send('PUT', `/api/tasks/${id}/groups/${groupId}`, { enabled })

// 采集配置：随 Register 下发给 agent；字段缺省表示用 agent 内置默认
export interface AgentConfig {
  fileWatchDirs?: string[]
  collectFiles?: boolean
  collectAuth?: boolean
  collectSysmon?: boolean
  collectPersist?: boolean
  collectNetwork?: boolean
  collectInventory?: boolean
  // 主机资源指标默认关闭，只有显式 true 才采
  collectResources?: boolean
  collapsePeriodic?: boolean
}

export const fetchAgentConfig = (assetId: string) => get<AgentConfig>(`/api/assets/${assetId}/config`)
export const saveAgentConfig = async (assetId: string, cfg: AgentConfig): Promise<AgentConfig> =>
  (await send('PUT', `/api/assets/${assetId}/config`, cfg)).json()

export interface ImportedHost {
  hostname: string; address: string; os: string; osDisplay?: string; port: number; username: string
  kind: 'none' | 'password' | 'private_key'; hostKey: string
}
export interface ReviewedHost extends ImportedHost { credentialToken?: string; images?: number[]; lines: number[]; needsReview: boolean; issues: string[]; reviewId?: string }
export interface HostImportPreview { hosts: ReviewedHost[] }
export interface HostCredential extends ImportedHost { id: string; assetId: string }
export const fetchHostImportStatus = () => get<{ credentialStorage: boolean; sshEnrollment: boolean; aiParsing: boolean }>('/api/host-import/status')
export const fetchHostCredentials = (groupId: string) => get<HostCredential[]>(`/api/host-import/credentials?groupId=${encodeURIComponent(groupId)}`)
export async function startHostImport(groupId: string, document: string, images: HostDocumentImage[] = []): Promise<AIJob<HostImportPreview>> {
  const r = await post('/api/host-import/analyze', { groupId, document, images })
  if (!r.ok) await fail(r)
  return r.json()
}
export const fetchHostImportJob = (groupId: string) => get<AIJob<HostImportPreview>>(`/api/host-import/analyze?groupId=${encodeURIComponent(groupId)}`)
export const discardHostImportJob = (groupId: string) => send('DELETE', `/api/host-import/analyze?groupId=${encodeURIComponent(groupId)}`)
export async function commitHostImport(groupId: string, hosts: ReviewedHost[]): Promise<{ assetIds: string[] }> {
  const r = await post('/api/host-import/confirm', { groupId, hosts, confirmed: true })
  if (!r.ok) await fail(r)
  return r.json()
}
export async function enrollHostCredential(id: string, fingerprint: string): Promise<{ status: string; message: string }> {
  const r = await post(`/api/host-import/credentials/${id}/enroll`, { fingerprint })
  if (!r.ok) await fail(r)
  return r.json()
}
export async function deleteHostCredential(id: string): Promise<void> {
  const r = await fetch(`/api/host-import/credentials/${id}`, { method: 'DELETE' })
  check(r)
  if (!r.ok) await fail(r)
}

// 资产图谱与攻击面。区域 name 为空表示自动划分，按 kind 显示内置名称；云上自动划分时 name 是云厂商
export type ZoneKind = 'internal' | 'dmz' | 'external' | 'cloud'
export type ExposureLevel = 'internet' | 'dmz' | 'internal'
export interface ZoneRef { id?: string; name: string; kind: ZoneKind; source: 'manual' | 'cidr' | 'cloud' | 'auto' }
export interface ZoneRow { id: string; group_id: string; name: string; kind: ZoneKind; cidrs?: string[] }

// 未纳管地址背后的设备：asset 与某台纳管主机同一块网卡，guest 虚拟机或 LXC，virtual VRRP 虚拟地址，container 容器网段
export interface NetDevice {
  kind?: 'asset' | 'guest' | 'virtual' | 'container'
  name?: string; host?: string; runtime?: 'qemu' | 'lxc'; uid?: string; mac?: string; vendor?: string
  // 同一地址同时有几个 MAC 应答，说不清是哪台
  conflict?: string[]
}
export interface MapNode {
  id: string
  kind: 'asset' | 'discovered' | 'managed' | 'internet'
  label: string
  zone: ZoneRef
  exposure?: ExposureLevel
  role?: string
  criticality?: number
  os?: string
  online?: boolean
  listening?: number
  ports?: string[]
  device?: NetDevice
  // 资产所在的组：全部组视图里点开详情按资产自己的组取
  groupId?: string
}
// 公网目的地址：按地址合并的外联明细，带反向解析、离线归属库、VirusTotal 信息与 AI 给的用途
export interface PeerStat {
  count: number
  lastSeen: string
}

export interface PublicDest {
  ip: string; ports: string[]; processes?: string[]; count: number; lastSeen: string
  ptr?: string; owner?: string; asn?: number; country?: string; malicious?: number; suspicious?: number; domains?: string[]; checked?: boolean; purpose?: string
  // 归属里用到了离线库（DB-IP Lite）的数据：按 CC BY 4.0 要署名
  ipdb?: boolean
  // 上机调查或人工给的结论，优先于 AI 推断的 purpose
  note?: ServiceNote
}
export interface MapEdge {
  from: string; to: string; ports: string[]; processes: string[]; count: number; lastSeen: string; note?: string; targets?: PublicDest[]
}
export interface AssetMap { nodes: MapNode[]; edges: MapEdge[] }

export interface PortService { name: string; category: string; risk: 'high' | 'medium' | 'low' }
export interface ExposedService {
  assetId: string; hostname: string; zone: ZoneRef; level: ExposureLevel; proto: string; addrs: string[]; port: number
  process?: string; service: PortService; criticality?: number; score: number; peers: string[] | null; peerCount: number; fromPublic: boolean
  note?: ServiceNote
  // 服务进程所属的包，用来对上这台资产的漏洞
  package?: string
}
// 服务说明：端口表认不出时靠它命名；来源优先级 human > investigation > ai
export interface ServiceNote { name: string; note?: string; risk?: 'high' | 'medium' | 'low'; source: 'ai' | 'investigation' | 'human'; by?: string; at: string }
export interface SurfacePeer { id: string; label: string; kind: 'asset' | 'discovered' | 'managed' | 'internet'; zone: ZoneRef; device?: NetDevice }
export interface SurfacePath { from: string; assetId: string; service: string; count: number }
export interface BlindSpot {
  ip: string; zone: ZoneRef; ports: string[]; accessed: string[]; seenBy: string[]; count: number; lastSeen: string; device?: NetDevice
  // false 多半是扫描扫过的空地址
  confirmed?: boolean
}
export interface AttackSurface {
  summary: { internet: number; dmz: number; internal: number; high: number; blind: number; unconfirmed?: number; noInventory: string[] }
  exposures: ExposedService[]
  blind: BlindSpot[]
  peers: SurfacePeer[]
  paths: SurfacePath[]
}

export interface Listener { proto: string; addr: string; port: number; pid?: number; process?: string; path?: string }
export interface CloudInfo { provider: string; instanceId: string; region?: string; publicIp?: string }
export interface AssetProfile {
  zone: ZoneRef
  exposure: ExposureLevel
  cloud?: CloudInfo | null
  listening: Listener[] | null
  inventoryAt?: string | null
  services?: Record<string, ServiceNote> | null
  outbound: string[] | null
  inbound: string[] | null
  // 按对端合计的连接次数与最近一次时间，键与 outbound / inbound 里的对端一致
  outboundStats?: Record<string, PeerStat> | null
  inboundStats?: Record<string, PeerStat> | null
  publicDestinations: number
  public?: PublicDest[] | null
  role?: string | null
  summary?: string | null
  criticality?: number | null
  reason?: string | null
  relationNotes?: Record<string, string> | null
  lockedFields?: string[] | null
  annotatedAt?: string | null
  annotateRequestedAt?: string | null
  aiEnabled: boolean
  groupId?: string | null
  location?: string | null
  notes?: string | null
  ownerContact?: Contact | null
}
export type ProfileEdit = { role?: string; summary?: string; criticality?: number; unlock?: string[] }
export interface Contact {
  id: string
  groupId: string
  name: string
  email?: string | null
  phone?: string | null
  org?: string | null
  note?: string | null
  assetCount: number
  createdAt: string
  updatedAt: string
}
export interface ContactInput {
  groupId?: string
  name: string
  email?: string
  phone?: string
  org?: string
  note?: string
}
export interface AssetMetadataEdit {
  ownerContactId?: string
  location?: string
  notes?: string
}
export const fetchContacts = (groupId: string) => get<Contact[]>(`/api/contacts?groupId=${encodeURIComponent(groupId)}`)
export const createContact = async (body: ContactInput & { groupId: string }): Promise<Contact> =>
  (await send('POST', '/api/contacts', body)).json()
export const updateContact = async (id: string, body: ContactInput): Promise<Contact> =>
  (await send('PUT', `/api/contacts/${encodeURIComponent(id)}`, body)).json()
export const deleteContact = (id: string) => send('DELETE', `/api/contacts/${encodeURIComponent(id)}`)
export const saveAssetMetadata = (assetId: string, body: AssetMetadataEdit) =>
  send('PUT', `/api/assets/${encodeURIComponent(assetId)}/metadata`, body)

// groupId 为 all 是全部组视图（仅全局管理员），跨组的连接连成主机到主机
export const fetchAssetMap = (groupId: string) => get<AssetMap>(`/api/asset-map?groupId=${groupId}`)
// 软件漏洞：按源码包归组，可升级修复与暂无修复分开
export interface VulnItem { id: string; aliases?: string[]; summary?: string; score: number; vector?: string; fixed?: string }
export interface VulnPackage { source: string; version: string; binaries: string[]; exposed: boolean; maxScore: number; fixedIn?: string; vulns: VulnItem[] }
export interface VulnReport {
  ecosystem: string; packages: number; fixable: VulnPackage[] | null; unfixed: VulnPackage[] | null
  softwareAt: string | null; sync: { at: string; records: number; error?: string } | null
}
export interface VulnSummary {
  assetId: string; fixable: number; high: number; exposed: number; unfixed: number; maxScore: number
  exposedPackages: { source: string; binaries: string[]; maxScore: number; vulns: number; fixedIn?: string }[] | null
}
export const fetchAssetVulns = (assetId: string) => get<VulnReport | null>(`/api/assets/${assetId}/vulns`)
export const fetchVulnSummary = () => get<VulnSummary[]>('/api/vulns/summary')

export const fetchAttackSurface = (groupId: string) => get<AttackSurface>(`/api/attack-surface?groupId=${groupId}`)
export const fetchZones = (groupId: string) => get<ZoneRow[]>(`/api/zones?groupId=${groupId}`)
export const createZone = async (z: { groupId: string; name: string; kind: ZoneKind; cidrs: string[] }) => { await send('POST', '/api/zones', z) }
export const updateZone = async (id: string, z: { name: string; kind: ZoneKind; cidrs: string[] }) => { await send('PUT', `/api/zones/${id}`, z) }
export const deleteZone = async (id: string) => { await send('DELETE', `/api/zones/${id}`) }
export const fetchAssetProfile = (id: string) => get<AssetProfile>(`/api/assets/${id}/profile`)
export const saveAssetProfile = async (id: string, edit: ProfileEdit) => { await send('PUT', `/api/assets/${id}/profile`, edit) }
export const assignAssetZone = async (id: string, zoneId: string | null) => { await send('PUT', `/api/assets/${id}/zone`, { zoneId }) }
export const saveServiceNote = async (id: string, body: { port: string; name: string; note?: string; risk?: string }) => {
  await send('PUT', `/api/assets/${id}/services`, body)
}
export const requestAnnotate = async (id: string) => { await send('POST', `/api/assets/${id}/annotate`) }

export interface LocalAccountSnapshot {
  eventId: string
  assetId: string
  groupId: string | null
  ts: string
  state: string
  source: string
  accountCount: number | null
}
export interface LocalAccount {
  name: string
  uid: number
  gid: number
  shell: string
}
export function fetchLocalAccountSnapshots(assetId: string, hours: number) {
  const to = new Date()
  const params = new URLSearchParams({ assetId, from: new Date(to.getTime() - hours * 3600000).toISOString(), to: to.toISOString(), limit: '200' })
  return get<{ items: LocalAccountSnapshot[]; truncated: boolean }>(`/api/local-account-snapshots?${params}`)
}
export const fetchLocalAccountSnapshot = (eventId: string) => get<LocalAccountSnapshot & { items: LocalAccount[] | null }>(`/api/local-account-snapshots/${encodeURIComponent(eventId)}`)

export interface LocalIdentityCandidate extends LocalAccount {
  eventId: string
  observedAt: string
}
export const fetchLocalIdentityCandidates = (eventId: string) => get<{ items: LocalIdentityCandidate[]; truncated: boolean }>(`/api/identity-observations/${encodeURIComponent(eventId)}/local-accounts`)
export interface HostDocumentImage { name: string; dataUrl: string }
export async function extractHostDocument(groupId: string, file: File): Promise<{ document: string; images: HostDocumentImage[] | null }> {
  const body = new FormData()
  body.append('groupId', groupId)
  body.append('file', file)
  const r = await fetch('/api/host-import/extract', { method: 'POST', body })
  check(r)
  if (!r.ok) await fail(r)
  return await r.json()
}

export type DecoyKind = 'ssh' | 'http' | 'file' | 'shell'
export interface DecoyProfile {
  kind: DecoyKind
  id: string
  name: string
  layer: string
  template: string
  evidence: string
}
export const fetchDecoyInstallStatus = () => get<{ enabled: boolean }>('/api/decoy-install/status')
export const installDecoy = (id: string, body: { fingerprint: string; arch: string; listenHost: string; fileRoot?: string }) => send('POST', `/api/decoy-install/${encodeURIComponent(id)}`, body)
export interface DecoyDeployment {
  runtime_pending?: number | null
  runtime_error?: string
  hosted?: boolean
  active_revision_id?: string | null
  stop_requested?: boolean
  remote_installable: boolean
  install_state: 'idle' | 'installing' | 'installed' | 'unconfirmed'
  install_started_at?: string
  runtime_status?: 'unreported' | 'starting' | 'running' | 'stopped' | 'failed' | 'stale' | 'stopping'
  runtime_seen_at?: string
  kind: DecoyKind
  resource: string
  id: string
  asset_id: string
  profile: string
  template: string
  port: number
  status: 'registered' | 'revoked'
  created_at: string
  created_by: string
  revoked_at?: string
  revoked_by?: string
}
export const fetchDecoyProfiles = () => get<DecoyProfile[]>('/api/decoy-profiles')
export const fetchDecoys = (groupId: string, offset: number) => get<{ items: DecoyDeployment[]; more: boolean }>(`/api/decoys?groupId=${encodeURIComponent(groupId)}&offset=${offset}`)
export const registerDecoy = (body: { assetId: string; profile: string; port: number; kind: DecoyKind; resource: string }) => send('POST', '/api/decoys', body)
export const revokeDecoy = (id: string) => send('POST', `/api/decoys/${encodeURIComponent(id)}/revoke`)

export async function issueDecoyToken(id: string): Promise<{ token: string; expiresAt: string }> {
  return (await send('POST', `/api/decoys/${encodeURIComponent(id)}/token`)).json()
}
export interface DecoyObservation { id: string; kind: string; received_at: string; occurred_at?: string | null; session_id?: string; revision_id?: string | null; incident_id?: string | null }
export const fetchDecoyObservations = (id: string) => get<{ items: DecoyObservation[]; more: boolean }>(`/api/decoys/${encodeURIComponent(id)}/observations`)

export async function reviewDecoyObservation(id: string, observation: string): Promise<{ incidentId: string }> {
  return (await send('POST', `/api/decoys/${encodeURIComponent(id)}/observations/${encodeURIComponent(observation)}/review`)).json()
}

export interface DeceptionReleaseInput { engine: 'native' | 'dygk'; version: string; digest: string; protocol: number; stateSchema: string }
export interface DeceptionRelease { id: string; engine: 'native' | 'dygk'; version: string; digest: string; protocol: number; state_schema: string; enabled: boolean }
export interface DeceptionConfig { hosted?: boolean; attachment: 'standalone' | 'gateway'; mode: 'observe' | 'block' | 'quarantine'; origin: string; upstream?: string; prefix: string; trustedProxies?: string[]; entries: number; branches: number; depth: number; maxNodes: number; requestLimit: number }
export interface DeceptionRevision { id: string; number: number; release_id: string; spec: DeceptionConfig; created_at: string }
export const fetchDeceptionReleases = () => get<DeceptionRelease[]>('/api/deception/releases')
export const fetchHostedDeceptionRelease = () => get<DeceptionRelease | null>('/api/deception/hosted-release')
export const admitDeceptionRelease = (body: DeceptionReleaseInput) => send('POST', '/api/deception/releases', body)
export const disableDeceptionRelease = (id: string) => send('POST', `/api/deception/releases/${encodeURIComponent(id)}/disable`)
export const fetchDeceptionRevisions = (id: string) => get<{ items: DeceptionRevision[]; more: boolean }>(`/api/decoys/${encodeURIComponent(id)}/revisions`)
export const selectDeceptionRevision = (id: string, body: { releaseId: string; config: DeceptionConfig; expectedRevision?: string | null }) => send('POST', `/api/decoys/${encodeURIComponent(id)}/revisions`, body)
export const stopDeceptionRuntime = (id: string) => send('POST', `/api/decoys/${encodeURIComponent(id)}/stop`)

export async function downloadAssets(format: 'csv' | 'json', selection: { mode: 'filter'; q: string; groupId: string } | { mode: 'ids'; ids: string[] }): Promise<void> {
  const r = await fetch('/api/assets/export', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ format, selection }) })
  check(r)
  if (!r.ok) await fail(r)
  const url = URL.createObjectURL(await r.blob())
  const a = document.createElement('a')
  a.href = url
  a.download = r.headers.get('Content-Disposition')?.match(/filename="([^"]+)"/)?.[1] ?? `openxdr-assets.${format}`
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export interface IntegrationInput {
  name: string; purpose: string; ownerId: string; enabled: boolean; scopes: string[]; groupIds: string[]
  resolutionEnabled?: boolean; allowedResolutions?: string[]; allowMaliciousFalsePositive?: boolean
}
export interface IntegrationRow extends IntegrationInput { id: string; permissionVersion: number; createdAt: string; groupsLocked: boolean; connector?: ConnectorActivity }
// 能写事件的集成近况，列表接口才带
export interface ConnectorActivity { lastUsedAt: string | null; alerts24h: number; lastAlertAt: string | null }
export interface IntegrationTokenRow {
  id: string; prefix: string; scopes: string[]; createdAt: string; expiresAt: string; revoked: boolean
  lastUsedAt: string | null; lastRemoteAddr: string; token?: string
}
export const fetchIntegrations = () => get<IntegrationRow[]>('/api/system-integrations')
export const saveIntegration = (body: IntegrationInput, id?: string) => send(id ? 'PUT' : 'POST', `/api/system-integrations${id ? `/${id}` : ''}`, body)
export const fetchIntegrationTokens = (id: string) => get<IntegrationTokenRow[]>(`/api/system-integrations/${id}/tokens`)
export const issueIntegrationToken = async (id: string, days: number, scopes: string[]): Promise<IntegrationTokenRow> =>
  (await send('POST', `/api/system-integrations/${id}/tokens`, { days, scopes })).json()
export const revokeIntegrationToken = (id: string, tokenId: string) => send('DELETE', `/api/system-integrations/${id}/tokens/${tokenId}`)
export interface OutboundAllow { entries: string[]; locked: boolean }
export const fetchOutboundAllow = () => get<OutboundAllow>('/api/system-integrations/outbound-allow')
export const saveOutboundAllow = async (entries: string[]): Promise<OutboundAllow> =>
  (await send('PUT', '/api/system-integrations/outbound-allow', { entries })).json()

export interface IntegrationSubscription {
  id: string; name: string; url: string; groupIds: string[]; kinds: string[]; enabled: boolean; version: number; keyId: string; secret?: string
}
export type SubscriptionInput = Pick<IntegrationSubscription, 'name' | 'url' | 'groupIds' | 'kinds' | 'enabled'> & { movePending?: boolean }
export interface IntegrationDelivery {
  id: string; subscriptionId: string; eventId: string; status: string; attempts: number; createdAt: string; nextAt: string; lastError: string; targetUrl: string; targetVersion: number; completedAt: string | null
}
const subscriptionPath = (id: string) => `/api/system-integrations/${id}/subscriptions`
export const fetchIntegrationSubscriptions = (id: string) => get<IntegrationSubscription[]>(subscriptionPath(id))
export const saveIntegrationSubscription = async (id: string, body: SubscriptionInput, subscriptionId?: string): Promise<IntegrationSubscription> =>
  (await send(subscriptionId ? 'PUT' : 'POST', `${subscriptionPath(id)}${subscriptionId ? `/${subscriptionId}` : ''}`, body)).json()
export const rotateIntegrationSecret = async (id: string, sid: string): Promise<IntegrationSubscription> => (await send('POST', `${subscriptionPath(id)}/${sid}/rotate`)).json()
export const testIntegrationSubscription = (id: string, sid: string) => send('POST', `${subscriptionPath(id)}/${sid}/test`)
export const deleteIntegrationSubscription = (id: string, sid: string) => send('DELETE', `${subscriptionPath(id)}/${sid}`)
export interface DeliveryFilters { status?: string; subscriptionId?: string; from?: string; to?: string; offset?: string }
export interface DeliveryPage { items: IntegrationDelivery[]; truncated: boolean; total: number; summary: { counts: Record<string, number>; oldestPendingAt: string | null } }
export const fetchIntegrationDeliveries = (id: string, filters: DeliveryFilters = {}) => get<DeliveryPage>(`/api/system-integrations/${id}/deliveries?${new URLSearchParams({ ...filters, limit: '50' })}`)
export interface DeliveryAttempt { startedAt: string; endedAt: string; httpStatus: number; result: string; leaseGeneration: number }
export const fetchIntegrationAttempts = (id: string, did: string) => get<DeliveryAttempt[]>(`/api/system-integrations/${id}/deliveries/${did}/attempts`)
export const retryIntegrationDelivery = (id: string, did: string) => send('POST', `/api/system-integrations/${id}/deliveries/${did}/retry`)
export interface ExternalTicket { id: string; integrationId: string; incidentId: string; externalId: string; title: string; status: string; url: string; updatedAt: string }
export const fetchIncidentTickets = (id: string) => get<ExternalTicket[]>(`/api/incidents/${id}/tickets`)

export const fetchHostedDeceptionStatus = () => get<{ online: boolean; seenAt: string | null }>('/api/deception/hosted-status')

export interface TriageRun {
  heartbeat_valid: boolean
  id: string
  started_at: string
  ready_at?: string
  finished_at?: string
  trigger: 'initial' | 'reopened' | 'urgent' | 'evidence' | 'autonomy_followup' | `capability_upgrade_v${number}`
  status: 'running' | 'succeeded' | 'failed' | 'interrupted'
  model: string
  error_code: string
  duration_ms?: number
  model_ms?: number
  tool_ms?: number
  model_calls?: number
  tool_calls?: number
  tool_errors?: number
  tool_details?: { tool: string; duration_ms: number; failed: boolean; returned?: number; truncated?: boolean; parallel?: boolean; conversation_id?: string; alert_id?: string; view?: string; result?: string; reason?: string }[]
  input_tokens?: number
  output_tokens?: number
  cache_read_tokens?: number
  cache_write_tokens?: number
  reasoning_tokens?: number
  validation_bounces?: number
  delegation_count?: number
}
export const fetchTriageRuns = (id: string, page: number) => get<{ items: TriageRun[]; more: boolean }>(`/api/incidents/${id}/triage-runs?page=${page}`)

// 自主响应：处置决定（执行了的封锁、隔离是租约），见 documentation/05-response/autonomous-response.md
export type ContainmentState = 'pending' | 'active' | 'expired' | 'executed' | 'lifted' | 'held' | 'skipped' | 'failed' | 'proposed' | 'declined'
export interface Containment {
  id: string
  createdAt: string
  assetId: string
  assetHostname: string
  kind: string
  target: string
  pid?: number
  signal: string
  alertId: string
  incidentId: string | null
  // 来源主机在别组时不给名字
  sourceHostname?: string
  role: 'source' | 'victim' | 'host' | 'edge'
  state: ContainmentState
  reason: string
  commandId: string | null
  commandStatus?: string
  commandDetail?: string
  liftStatus?: string
  expiresAt: string | null
  endedAt: string | null
  liftedBy: string | null
  decidedBy: string | null
  liftable: boolean
  // 以下仅 WAF 与网关上定时的封锁有值；unavailable 是不能批准的原因
  executor?: { label: string; enabled: boolean; online: boolean; unavailable?: BlockUnavailable }
  blockHours?: number
  addressOwner?: string
  // 网关封锁生效后回查流量：note 是仍有应答的地址，或查不到的原因码
  verify?: { result: BlockVerify; note?: string; at: string }
}
export type BlockVerify = 'blocked' | 'quiet' | 'answered' | 'elsewhere' | 'unknown'
export type BlockUnavailable = 'off' | 'disabled' | 'offline' | 'removed' | 'no_lease'
export interface ContainmentStatus {
  enabled: boolean
  scope?: 'lab' | 'all'
  ttlHours?: number
  maxPerHour?: number
  executedLastHour: number
  pending?: number
  heldLastHour: number
  active: number
  tripped: boolean
  unavailable?: boolean
  enabledLocked?: boolean
  scopeLocked?: boolean
}
export const fetchContainments = (page: number, pageSize: number, state: string) =>
  get<{ items: Containment[]; total: number }>(`/api/containments?page=${page}&pageSize=${pageSize}${state ? `&state=${state}` : ''}`)
export const fetchContainmentStatus = () => get<ContainmentStatus>('/api/containments/status')
export const saveContainmentConfig = async (enabled: boolean, scope: 'lab' | 'all'): Promise<ContainmentStatus> =>
  (await send('PUT', '/api/containments/config', { enabled, scope })).json()
export const liftContainment = async (id: string, reason: string): Promise<Containment> => (await send('POST', `/api/containments/${id}/lift`, { reason })).json()
export const approveContainment = async (id: string): Promise<Containment> => (await send('POST', `/api/containments/${id}/approve`)).json()
export const declineContainment = (id: string, reason: string) => send('POST', `/api/containments/${id}/decline`, { reason })

// 在 WAF 上封锁来源地址：提出之后仍要在自主响应页批准
export interface BlockOptions {
  executors: { id: string; label: string; online: boolean; candidates: { address: string; from: 'source' | 'destination' | 'forwarded'; owner?: string }[] }[]
  hours: number[]
  defaultHours: number
}
export const fetchBlockOptions = (incidentId: string) => get<BlockOptions>(`/api/containments/block-options?incidentId=${incidentId}`)
export const requestBlock = (body: { incidentId: string; executorId: string; address: string; hours: number }) => send('POST', '/api/containments/block', body)

// 外部执行器（WAF）：每个集成至多一个，保护一台主机
export interface ExecutorRow {
  id: string
  integrationId: string
  groupId: string
  assetId: string
  assetHostname: string
  alertIntegrationId: string | null
  label: string
  enabled: boolean
  // 封锁由 AI 审批，不等人
  aiApprove: boolean
  online: boolean
  lastSeenAt: string | null
}
export const fetchExecutors = () => get<{ enabled: boolean; publicKey: string; items: ExecutorRow[] }>('/api/executors')
export const saveExecutor = (integrationId: string, body: { assetId: string; alertIntegrationId: string | null; label: string; enabled: boolean; aiApprove: boolean }) => send('PUT', `/api/executors/${integrationId}`, body)
export const deleteExecutor = (integrationId: string) => send('DELETE', `/api/executors/${integrationId}`)

// 网关封锁点：装了 agent 的公网入口主机，AI 可以在它上面封锁来源地址
export interface GatewayInput {
  assetId: string
  label: string
  // 流量探针用来报告警的集成
  alertIntegrationIds: string[]
  enabled: boolean
  aiApprove: boolean
  // 网关会用真实连接地址覆盖访客自带的转发头，它转发的请求按它写的访客地址算
  trustForwarded: boolean
}
export interface GatewayRow extends GatewayInput {
  id: string
  groupId: string
  assetHostname: string
  online: boolean
  unavailable?: BlockUnavailable
}
export const fetchGateways = async () => (await get<{ items: GatewayRow[] }>('/api/gateways')).items
export const saveGateway = (id: string | undefined, body: GatewayInput) => id ? send('PUT', `/api/gateways/${id}`, body) : send('POST', '/api/gateways', body)
export const deleteGateway = (id: string) => send('DELETE', `/api/gateways/${id}`)

export interface SyslogStatus {
  address: string
  udpListening: boolean
  tcpListening: boolean
  udpError?: string
  tcpError?: string
  received: number
  published: number
  dropped: number
  failed: number
  unassigned: number
  lastReceived: string | null
}
export const fetchSyslogStatus = () => get<SyslogStatus>('/api/ingestion/syslog')

export interface ThreatBookResult {
  provider: 'threatbook'
  ip: string
  queriedAt: string
  expiresAt: string
  cached: boolean
  judgments: string[]
  data: unknown
}
export const lookupThreatBook = async (ip: string): Promise<ThreatBookResult> =>
  (await send('POST', '/api/intel/threatbook/lookup', { ip })).json()

// VirusTotal 文件查询：按哈希查，不自动写 IOC；404 表示未找到（found=false），503 未配置 Key，429 额度用尽
export interface VTEngine {
  engine: string
  verdict: string
  result: string | null
}
export interface VTFileResult {
  provider: 'virustotal'
  hash: string
  found: boolean
  queriedAt: string
  expiresAt: string
  cached: boolean
  stats: { malicious: number; suspicious: number; undetected: number; harmless: number }
  name?: string | null
  type?: string | null
  size?: number | null
  tlsh?: string | null
  engines?: VTEngine[]
}
export async function lookupVTFile(hash: string): Promise<VTFileResult> {
  const r = await post('/api/intel/vt/lookup', { hash })
  if (r.status === 404) {
    const body = await r.json().catch(() => null) as Partial<VTFileResult> | null
    return {
      provider: 'virustotal', hash, found: false,
      queriedAt: body?.queriedAt ?? new Date().toISOString(), expiresAt: body?.expiresAt ?? new Date().toISOString(),
      cached: !!body?.cached,
      stats: body?.stats ?? { malicious: 0, suspicious: 0, undetected: 0, harmless: 0 },
      engines: body?.engines ?? [],
    }
  }
  if (!r.ok) await fail(r)
  return r.json()
}

// AV 规则：ClamAV / YARA 自定义规则，扫描节点按版本轮询拉取
export interface AVRuleRow {
  id: string
  engine: 'clamav' | 'yara'
  name: string
  version: number
  sha256: string
  content: string
  enabled: boolean
  updatedBy: string | null
  createdAt: string
  updatedAt: string
}
export async function fetchAVRules(): Promise<AVRuleRow[]> {
  const data = await get<AVRuleRow[] | { rules: AVRuleRow[] }>('/api/av/rules')
  return Array.isArray(data) ? data : data.rules ?? []
}
export const createAVRule = async (body: { engine: 'clamav' | 'yara'; name: string; content: string }): Promise<AVRuleRow> =>
  (await send('POST', '/api/av/rules', body)).json()
export const updateAVRule = async (id: string, body: { content?: string; enabled?: boolean }): Promise<AVRuleRow> =>
  (await send('PUT', `/api/av/rules/${encodeURIComponent(id)}`, body)).json()
export const deleteAVRule = async (id: string): Promise<void> => {
  await send('DELETE', `/api/av/rules/${encodeURIComponent(id)}`)
}

export interface ChangeSourceRow {
  id: string
  provider: string
  name: string
  repo: string
  branch: string
  hasToken: boolean
  tokenHint: string
  enabled: boolean
  sinceCursor: string | null
  lastSyncedAt: string | null
  lastAttemptedAt: string | null
  lastError: string
  recordCount: number
  createdBy: string
  createdAt: string
  updatedAt: string
}

export interface ChangeSourceInput {
  provider?: string
  name: string
  repo: string
  branch: string
  token?: string
  clearToken?: boolean
  enabled: boolean
}

export interface ChangeSourcesResponse {
  vaultConfigured: boolean
  items: ChangeSourceRow[]
}

export interface AssetChangeRecordRow {
  id: string
  repo: string
  sha: string
  shortSha: string
  committedAt: string
  author: string
  title: string
  body: string
  fileCount: number
  files: string[]
  clues: string[]
}

export const fetchChangeSources = () => get<ChangeSourcesResponse>('/api/system-integrations/change-sources')
export const saveChangeSource = async (body: ChangeSourceInput, id?: string): Promise<ChangeSourceRow> =>
  (await send(id ? 'PUT' : 'POST', id ? `/api/system-integrations/change-sources/${id}` : '/api/system-integrations/change-sources', body)).json()
export const deleteChangeSource = (id: string) => send('DELETE', `/api/system-integrations/change-sources/${id}`)
export const syncChangeSource = async (id: string): Promise<{ added: number; source: ChangeSourceRow }> =>
  (await send('POST', `/api/system-integrations/change-sources/${id}/sync`)).json()
export type TrafficActivityStatus = '' | 'ok' | 'unsupported' | 'error'

// 流量源：每组最多一条，令牌只写不读
export interface TrafficSourceRow {
  id: string
  name: string
  groupId: string
  groupName: string
  url: string
  tokenHint: string
  hasCa: boolean
  enabled: boolean
  lastSuccessAt: string | null
  lastErrorAt: string | null
  lastError: string
  activityStatus?: TrafficActivityStatus
  activityCheckedAt?: string | null
  activityError?: string
}

// token、ca 省略表示不变，ca 传空串表示清除；所属组建好后不能改
export interface TrafficSourceInput {
  name: string
  groupId?: string
  url: string
  token?: string
  ca?: string
  enabled: boolean
}

export const fetchTrafficSources = () =>
  get<{ vaultConfigured: boolean; lookupEnabled: boolean; items: TrafficSourceRow[] }>('/api/system-integrations/traffic-sources')
export const saveTrafficSource = (body: TrafficSourceInput, id?: string) =>
  send(id ? 'PUT' : 'POST', id ? `/api/system-integrations/traffic-sources/${id}` : '/api/system-integrations/traffic-sources', body)
export const deleteTrafficSource = (id: string) => send('DELETE', `/api/system-integrations/traffic-sources/${id}`)
export const testTrafficSource = async (id: string): Promise<{ ok: boolean; error?: string; activityStatus?: TrafficActivityStatus; activityError?: string }> =>
  (await send('POST', `/api/system-integrations/traffic-sources/${id}/test`)).json()

export interface TrafficEndpoint { ip: string; port?: number }

export interface TrafficSession {
  id: string
  communityId?: string
  transport: string
  protocol?: string
  source: TrafficEndpoint
  destination: TrafficEndpoint
  start: string
  end: string
  bytesToDestination?: number
  bytesToSource?: number
  packetsToDestination?: number
  packetsToSource?: number
  closeReason?: string
}

export interface TrafficRecord {
  id: string
  time: string
  communityId?: string
  protocol: string
  transport?: string
  source: TrafficEndpoint
  destination: TrafficEndpoint
  fields?: Record<string, string | number | boolean | string[]>
}

export interface TrafficQuery { view: 'sessions' | 'records'; peer?: string; protocol?: string; communityId?: string }

export type TrafficAnswer =
  | { status: 'ok'; source: string; address: string; from: string; to: string; clipped: boolean; truncated: boolean; sessions?: TrafficSession[]; records?: TrafficRecord[] }
  | { status: 'unavailable'; reason: string }

export const fetchAlertTraffic = (incidentId: string, alertId: string, query: TrafficQuery, signal: AbortSignal) =>
  get<TrafficAnswer>(`/api/incidents/${incidentId}/alerts/${alertId}/traffic?${new URLSearchParams(Object.entries(query).filter(([, v]) => v))}`, signal)

export const fetchAssetChangeRecords = (assetId: string, limit = 20) =>
  get<AssetChangeRecordRow[]>(`/api/assets/${assetId}/change-records?limit=${limit}`)

export interface DeceptionFeatureConfig {
  enabled: boolean
  locked: boolean
}
export const fetchDeceptionConfig = () => get<DeceptionFeatureConfig>('/api/deception/config')
export const saveDeceptionConfig = async (enabled: boolean): Promise<DeceptionFeatureConfig> =>
  (await send('PUT', '/api/deception/config', { enabled })).json()

// ==================== Phase A: 全局 AI 可观测性与无锁 Trace ====================

export interface TelemetryToolStep {
  id: string
  tool: string
  label: string
  status: 'running' | 'completed' | 'failed'
  schedule?: Record<string, unknown>
}

export interface TelemetryChildRun {
  conversationId: string
  profile: string
  displayName: string
  phase: string
  activeHeadline?: string
  taskBoard?: Record<string, unknown>
  toolProgress?: string
}

export interface TelemetryRun {
  sessionId: string
  kind: string
  stage: string
  stageLabel: string
  entityKind?: string
  entityId?: string
  groupId?: string
  title: string
  model?: string
  phase: string
  activeHeadline?: string
  taskBoard?: Record<string, unknown>
  toolProgress?: string
  compacting?: boolean
  startedAt: number
  updatedAt: number
  inputTokens?: number
  outputTokens?: number
  cacheRead?: number
  cacheHitRate?: number
  steps?: TelemetryToolStep[]
  activeChildren?: TelemetryChildRun[]
}

export interface LiveAgentsSnapshot {
  status: 'idle' | 'active'
  activeCount: number
  telemetryVersion: number
  solarisVersion?: string
  runs: TelemetryRun[]
}

export interface TraceSessionSummary {
  stage: string
  stageLabel: string
  sessionId: string
  nodeId?: string
  model?: string
  status: string
  live: boolean
  unavailable?: boolean
  reason?: string
  updatedAt?: string
  turnCount: number
  metadata?: Record<string, unknown>
}

export interface TraceTaskBoard {
  stage: string
  stageLabel: string
  sessionId: string
  conversationId: string
  agentName: string
  board: {
    items?: Array<{
      id?: string
      title?: string
      activeLabel?: string
      status?: string
      note?: string
    }>
    summary?: {
      total?: number
      done?: number
      inProgress?: number
      pending?: number
      blocked?: number
    }
  }
}

export interface TraceAgent {
  id: string
  stage: string
  sessionId: string
  conversationId: string
  parentId?: string
  profile: string
  name: string
  model?: string
  lifecycle?: string
}

export interface TraceSpan {
  id: string
  agentId: string
  stage: string
  kind: 'turn' | 'tool' | 'gate'
  label: string
  status: string
  startedAt?: string
  finishedAt?: string
  durationMs?: number
}

export interface TraceHandoff {
  fromAgentId: string
  toAgentId: string
  label: string
}

export interface TraceToolCall {
  callRef: string
  stage: string
  stageLabel: string
  sessionId: string
  conversationId: string
  agentName: string
  tool: string
  summary: string
  status: string
  startedAt?: string
  finishedAt?: string
  durationMs?: number
  arguments?: Record<string, unknown>
  error?: string
  artifactRef?: string
  schedule?: Record<string, unknown>
}

export interface TraceContextWindow {
  stage: string
  sessionId: string
  model: string
  inputTokens: number
  outputTokens: number
  cacheReadTokens: number
  cacheWriteTokens: number
  reasoningTokens: number
  cacheHitRate: number
  contextTokens?: number
  estimatedInputTokens?: number
  usageRatio?: number
}

export interface TraceGateAudit {
  stage: string
  status: 'passed' | 'bounced' | 'downgraded' | 'skipped'
  bounces: number
  reason?: string
  findings?: string[]
  at?: string
}

export interface EntityTrace {
  entityKind: string
  entityId: string
  hasTrace: boolean
  live: boolean
  stages: string[]
  sessions: TraceSessionSummary[]
  taskBoards: TraceTaskBoard[]
  timeline: {
    title: string
    agents: TraceAgent[]
    spans: TraceSpan[]
    handoffs: TraceHandoff[]
    totalTokens: number
    inputTokens: number
    outputTokens: number
    cacheReadTokens: number
    cacheHitRate: number
  }
  toolCalls: TraceToolCall[]
  contextWindow?: TraceContextWindow
  gateAudit?: TraceGateAudit
}

export interface ArtifactReadResult {
  sessionId: string
  artifactRef: string
  kind: string
  content: string
  offset: number
  totalBytes: number
  done: boolean
}

export const fetchLiveAgents = () => get<LiveAgentsSnapshot>('/api/ai/live-agents')
export const fetchIncidentTrace = (id: string) => get<EntityTrace>(`/api/incidents/${id}/trace`)
export const fetchTaskRunTrace = (sessionId: string) => get<EntityTrace>(`/api/tasks/runs/${sessionId}/trace`)
export const fetchAISessionArtifact = (sessionId: string, ref: string, offset = 0, limit = 16384) =>
  get<ArtifactReadResult>(
    `/api/ai/sessions/${encodeURIComponent(sessionId)}/artifacts/${encodeURIComponent(ref)}?offset=${offset}&limit=${limit}`,
  )

// ==================== Phase B: 研判演进与悬浮 Copilot ====================

export interface VerdictRevisionRow {
  id: string
  incident_id: string
  revision_no: number
  source: 'triage' | 'retriage' | 'enrichment' | 'copilot_followup'
  actor: string
  solaris_session_id: string
  evidence_key: string
  verdict: string
  confidence: number
  summary: string
  verdict_json: Record<string, unknown>
  change_summary: string
  downgrade_source?: string
  created_at: string
}

export const fetchIncidentRevisions = (id: string) => get<VerdictRevisionRow[]>(`/api/incidents/${id}/revisions`)

export const forkIncidentCopilot = async (
  incidentId: string,
  body: { groupId: string; title?: string; task?: string },
): Promise<{ session: AgentSession; forked: boolean; seedContext: string }> =>
  (await send('POST', `/api/incidents/${incidentId}/fork-copilot`, body)).json()

export const fetchActiveCopilotSession = (groupId: string) =>
  get<{ session: AgentSession | null }>(`/api/copilot/active?groupId=${encodeURIComponent(groupId)}`)

export const resetCopilotSession = async (body: { groupId: string; title?: string; subjects?: string[] }): Promise<AgentSession> =>
  (await send('POST', '/api/copilot/reset', body)).json()

// ==================== Phase D: L1' 防御策略与 L2/L3 Skill 热管理 ====================

export interface AIPolicyRow {
  id: string
  scope_key: string
  group_id?: string | null
  title: string
  content: string
  version: number
  updated_by: string
  created_at: string
  updated_at: string
}

export interface AISkillRow {
  id: string
  skill_id: string
  name: string
  description: string
  when_to_use: string
  markdown: string
  builtin: boolean
  enabled: boolean
  version: number
  updated_by: string
  created_at: string
  updated_at: string
}

export interface AISkillsResponse {
  items: AISkillRow[]
  loadedCount: number
  diagnostics: Array<{ severity?: string; message?: string; skillId?: string }>
}

export const fetchAIPolicies = () => get<AIPolicyRow[]>('/api/ai/policies')
export const saveAIPolicy = async (scopeKey: string, body: { title?: string; content: string }): Promise<AIPolicyRow> =>
  (await send('PUT', `/api/ai/policies/${encodeURIComponent(scopeKey)}`, body)).json()

export const fetchAISkills = () => get<AISkillsResponse>('/api/ai/skills')
export const createAISkill = async (body: {
  skillId: string
  name: string
  description?: string
  whenToUse?: string
  markdown: string
  enabled?: boolean
}): Promise<AISkillRow> => (await send('POST', '/api/ai/skills', body)).json()
export const updateAISkill = async (
  id: string,
  body: { name?: string; description?: string; whenToUse?: string; markdown?: string; enabled?: boolean },
): Promise<AISkillRow> => (await send('PUT', `/api/ai/skills/${id}`, body)).json()
export const deleteAISkill = (id: string) => send('DELETE', `/api/ai/skills/${id}`)
export const resetAISkill = async (id: string): Promise<AISkillRow> =>
  (await send('POST', `/api/ai/skills/${id}/reset`)).json()

export function subscribeGlobalAIEvents(handlers: {
  onAgentsUpdate?: (snap: LiveAgentsSnapshot) => void
  onIncidentUpdated?: (data: Record<string, unknown>) => void
  onVerdictRevised?: (data: Record<string, unknown>) => void
  onQuestionOpened?: (data: Record<string, unknown>) => void
  onStateChange?: (state: 'connecting' | 'live' | 'reconnecting') => void
}): () => void {
  let closed = false
  let es: EventSource | null = null
  let retryTimer: ReturnType<typeof setTimeout> | null = null
  let retryDelay = 3000

  const connect = () => {
    if (closed) return
    handlers.onStateChange?.('connecting')
    es = new EventSource('/api/ai/events')
    es.onopen = () => {
      retryDelay = 3000
      handlers.onStateChange?.('live')
    }
    es.addEventListener('agents.update', (e: MessageEvent) => {
      try {
        handlers.onAgentsUpdate?.(JSON.parse(e.data) as LiveAgentsSnapshot)
      } catch {
        // ignore malformed frame
      }
    })
    es.addEventListener('incident.updated', (e: MessageEvent) => {
      try {
        const parsed = JSON.parse(e.data) as { data?: Record<string, unknown> }
        handlers.onIncidentUpdated?.(parsed.data ?? parsed)
      } catch {
        // ignore
      }
    })
    es.addEventListener('verdict.revised', (e: MessageEvent) => {
      try {
        const parsed = JSON.parse(e.data) as { data?: Record<string, unknown> }
        handlers.onVerdictRevised?.(parsed.data ?? parsed)
      } catch {
        // ignore
      }
    })
    es.addEventListener('question.opened', (e: MessageEvent) => {
      try {
        const parsed = JSON.parse(e.data) as { data?: Record<string, unknown> }
        handlers.onQuestionOpened?.(parsed.data ?? parsed)
      } catch {
        // ignore
      }
    })
    es.onerror = () => {
      es?.close()
      es = null
      if (!closed) {
        handlers.onStateChange?.('reconnecting')
        const wait = retryDelay
        retryDelay = Math.min(30000, retryDelay * 2)
        retryTimer = setTimeout(connect, wait)
      }
    }
  }

  connect()
  return () => {
    closed = true
    if (retryTimer) clearTimeout(retryTimer)
    es?.close()
  }
}

// 匿名使用遥测：默认关闭、整装级配置、仅 admin 可改；salt 与 installId 不在界面上展示，只展示是否可用与最近上传记录
export interface TelemetryTierDef { key: string; name: string; desc: string; sampleCap?: number }
export interface TelemetryUploadRecord {
  batchId: string; windowFrom: string; windowTo: string; tiers: string[]
  bytes: number; status: string; httpStatus: number; error?: string; sentAt: string
}
export interface TelemetryView {
  enabled: boolean; tiers: string[]; endpoint: string; effectiveEndpoint: string
  installId: string; saltVersion: number; consentVersion: number
  grantedAt?: string; grantedBy?: string
  vaultAvailable: boolean; lockedByEnv: boolean
  tierDefs: TelemetryTierDef[]; defaultEndpoint: string
  lastUpload?: TelemetryUploadRecord; uploads?: TelemetryUploadRecord[]
}
export interface TelemetryPreview {
  payload: unknown; bytes: number
  stats: { bytes: number; samplesDropped: { selfScan: number; truncated: number; capped: number } }
}
export const fetchTelemetrySettings = () => get<TelemetryView>('/api/settings/telemetry')
export const saveTelemetrySettings = async (p: { enabled: boolean; tiers: string[]; endpoint: string }): Promise<TelemetryView> =>
  (await send('PUT', '/api/settings/telemetry', p)).json()
export const previewTelemetrySettings = async (p: { tiers: string[] }): Promise<TelemetryPreview> =>
  (await send('POST', '/api/settings/telemetry/preview', p)).json()
export const uploadTelemetryNow = async (): Promise<TelemetryUploadRecord> =>
  (await send('POST', '/api/settings/telemetry/upload-now', {})).json()
export const forgetTelemetry = async (): Promise<TelemetryView> =>
  (await send('POST', '/api/settings/telemetry/forget', {})).json()

// 产品对接。明文接入码只由签发请求返回，不进入查询缓存。
export type LinkProduct = 'waf' | 'ndr'
export type LinkCapability = 'alerts' | 'intel' | 'lookup' | 'actions'
export interface CapabilityStatus {
  name: LinkCapability
  status: 'ok' | 'idle' | 'error' | 'off' | 'pending'
  lastAt?: string
  count24h: number
  expiresAt?: string
  activityStatus?: TrafficActivityStatus
  activityCheckedAt?: string
  activityError?: string
}
export interface LinkRegistration {
  product: LinkProduct
  name: string
  groupId: string
  alertIntegrationId?: string
  executorId?: string
  trafficSourceId?: string
}
export interface ProductLink extends LinkRegistration {
  id: string
  groupName: string
  aiApprove: boolean
  capabilities: CapabilityStatus[]
}
export interface LinkCodeInput extends Pick<LinkRegistration, 'product' | 'name' | 'groupId'> {
  capabilities: LinkCapability[]
  assetId?: string
  linkId?: string
}
export interface PendingCode extends LinkCodeInput { id: string; expiresAt: string }
export interface LinkCode { id: string; code: string; expiresAt: string }
export const fetchLinks = () => get<{ items: ProductLink[]; codes: PendingCode[]; platformUrl: string }>('/api/links')
export const registerLink = (body: LinkRegistration) => send('POST', '/api/links', body)
export const removeLink = (id: string) => send('DELETE', `/api/links/${id}`)
export const issueLinkCode = async (body: LinkCodeInput): Promise<LinkCode> => (await send('POST', '/api/links/codes', body)).json()
export const revokeLinkCode = (id: string) => send('DELETE', `/api/links/codes/${id}`)
export const checkLink = async (id: string): Promise<ProductLink> => (await send('POST', `/api/links/${id}/check`)).json()

export interface AddressDecision {
  id: string
  groupId?: string
  createdAt: string
  point: string
  state: ContainmentState
  reason?: string
  approver?: 'person' | 'ai' | 'auto'
  verify?: BlockVerify
  verifiedAt?: string
  expiresAt?: string
  endedAt?: string
  liftable: boolean
}
export interface AddressEvidence {
  groupId?: string
  source: string
  rule: string
  ruleName?: string
  site?: string
  method?: string
  path?: string
  count: number
  hits?: number
  lastAt: string
  httpStatus?: string
  incidentId?: string
}
export interface AddressDetails {
  address: string
  org: string
  country: string
  owners: string[]
  logins7d: number
  otherCount: number
  total: number
  history: AddressDecision[]
  evidence: AddressEvidence[]
}
export const fetchAddress = (ip: string) => get<AddressDetails>(`/api/containments/addresses/${encodeURIComponent(ip)}`)
