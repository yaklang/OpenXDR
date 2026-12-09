import {
  CaretRightOutlined, CheckCircleFilled, CloseCircleFilled, ExclamationCircleFilled, CodeOutlined, DatabaseOutlined, EditOutlined, EditFilled,
  FileTextOutlined, LoadingOutlined, ReadOutlined, RobotOutlined, SubnodeOutlined, ToolOutlined,
} from '@ant-design/icons'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { App, Avatar, Button, Card, Col, Empty, Flex, Form, Modal, Row, Segmented, Space, Switch, Table, Tag, Tooltip, Typography, theme } from 'antd'
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import {
  fetchAssets, fetchSessionMessages, fetchTaskRuns, fetchTasks, runTask, setTaskGroup, updateTask,
  type SessionMessage, type TaskCategory, type TaskRow, type TaskRunRow, type TelemetryRun,
} from '../api'
import { useCopilotContext } from '../app/copilot'
import { buildTelemetrySegments, shortModel, useLiveAgentsSnapshot, useLiveConnection } from '../app/liveAgents'
import { SessionRecordLink } from '../components/SessionRecordLink'
import { useSession } from '../app/session'
import { Ago } from '../components/Ago'
import { LoadError } from '../components/LoadError'
import { TaskCalendar } from '../components/TaskCalendar'
import { Page } from '../components/Page'
import { ScheduleEditor, describeCron } from '../components/Schedule'
import { SessionStatusTag, errText, fmtTime } from '../components/format'
import { activitiesOf, type Activity } from '../components/workerActivity'
import { useI18n, type MsgKey } from '../i18n'
import styles from './TasksPage.module.css'

const ICON: Record<Activity['kind'], ReactNode> = {
  exec: <CodeOutlined />, query: <DatabaseOutlined />, record: <EditFilled />, report: <FileTextOutlined />,
  read: <ReadOutlined />, sandbox: <ToolOutlined />, think: <EditOutlined />,
}

// 运行失败的原因翻成人话；认不出的原样显示
const ERRORS: [RegExp, MsgKey][] = [
  [/context canceled/, 'workerErrInterrupted'],
  [/deadline exceeded|超时/, 'workerErrTimeout'],
  [/max_turns/, 'workerErrTurns'],
  [/模型用量已到上限/, 'workerErrBudget'],
  [/没有提交报告/, 'workerErrNoReport'],
  [/并发上限/, 'workerErrSkipped'],
]
const errorText = (err: string, t: (k: MsgKey) => string) => {
  const hit = ERRORS.find(([re]) => re.test(err))
  return hit ? t(hit[1]) : err
}

const CATEGORY: Record<Exclude<TaskCategory, ''>, { color: string; key: MsgKey }> = {
  ops: { color: 'blue', key: 'taskCatOps' },
  security: { color: 'red', key: 'taskCatSecurity' },
  report: { color: 'purple', key: 'taskCatReport' },
}

// 任务在某个组上跑不跑：本组单独设置优先，没设置的跟全局默认；没有当前组时看全局默认
const enabledIn = (task: TaskRow, groupId?: string) =>
  groupId && groupId in task.groupEnabled ? task.groupEnabled[groupId] : task.enabled
const anyEnabled = (task: TaskRow) => task.enabled || Object.values(task.groupEnabled).some(Boolean)

function duration(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000))
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60)
  return h ? `${h}h${m}m` : m ? `${m}m${s % 60}s` : `${s}s`
}

// 每秒走一次的时钟，只在有人在岗时开
function useNow(active: boolean) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    if (!active) return
    const id = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(id)
  }, [active])
  return now
}

// 正在跑的会话：按 seq 增量拉消息，按 sessionId 隔离并在并发轮询时按 seq 去重合并；有实时帧时暂停轮询
function useActivities(sessionId: string | null, hosts: Record<string, string>, paused: boolean) {
  const { t } = useI18n()
  const [feed, setFeed] = useState<{ sessionId: string | null; items: SessionMessage[] }>({ sessionId, items: [] })
  const activeSession = useRef(sessionId)
  const lastSeq = useRef(0)
  useEffect(() => {
    activeSession.current = sessionId
    lastSeq.current = 0
    setFeed({ sessionId, items: [] })
  }, [sessionId])
  useQuery({
    queryKey: ['workerFeed', sessionId],
    enabled: !!sessionId && !paused,
    refetchInterval: 3_000,
    queryFn: async () => {
      const targetId = sessionId!
      const after = activeSession.current === targetId ? lastSeq.current : 0
      const rows = await fetchSessionMessages(targetId, after)
      // 响应返回时若已切换会话，直接丢弃避免串会话
      if (activeSession.current !== targetId) return 0
      if (rows.length) {
        const maxSeq = rows[rows.length - 1].seq
        if (maxSeq > lastSeq.current) lastSeq.current = maxSeq
        setFeed(prev => {
          const base = prev.sessionId === targetId ? prev.items : []
          const seen = new Set(base.map(m => m.seq))
          const fresh = rows.filter(m => !seen.has(m.seq))
          if (!fresh.length) return prev.sessionId === targetId ? prev : { sessionId: targetId, items: base }
          return { sessionId: targetId, items: [...base, ...fresh].slice(-200) }
        })
      }
      return rows.length
    },
  })
  return activitiesOf(feed.sessionId === sessionId ? feed.items : [], hosts, t)
}

// 在岗：直接承接实时 Solaris 遥测（分段进度条、任务看板、当前动作、并行子专家与近期工具步骤），无实时帧时降级回放消息流
function OnDuty({ run, liveRun, groupName, hosts, now }: {
  run: TaskRunRow
  liveRun?: TelemetryRun
  groupName: string
  hosts: Record<string, string>
  now: number
}) {
  const { t } = useI18n()
  const { token } = theme.useToken()
  const acts = useActivities(run.sessionId, hosts, !!liveRun)
  const recentActs = acts.slice(-5).reverse()
  const prog = useMemo(() => (liveRun ? buildTelemetrySegments(liveRun) : null), [liveRun])
  const liveSteps = useMemo(() => (liveRun?.steps ?? []).slice(-5), [liveRun?.steps])
  const model = shortModel(liveRun?.model)
  const startedMs = liveRun?.startedAt || Date.parse(run.startedAt)
  const stepCount = Math.max(acts.length, liveRun?.steps?.length ?? 0)
  const shiftSummary = prog?.hasBoard
    ? `${groupName ? `${groupName} · ` : ''}${duration(now - startedMs)} · ${t('workerProgressRatio', { done: prog.done, total: prog.total })}`
    : t('workerShift', { group: groupName, elapsed: duration(now - startedMs), steps: stepCount })

  return (
    <div className={styles.panel}>
      <div className={styles.head}>
        <div className={styles.headLeft}>
          <Tag color="success" variant="filled" icon={<LoadingOutlined />} style={{ marginInlineEnd: 0 }}>{t('workerWorking')}</Tag>
          <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>{shiftSummary}</Typography.Text>
          {liveRun?.compacting && <Tag color="processing" variant="filled" style={{ marginInlineEnd: 0 }}>{t('aiLiveCompacting')}</Tag>}
        </div>
        <div className={styles.headRight}>
          {model && <span className={styles.modelChip}>{model}</span>}
          {run.sessionId && <SessionRecordLink sessionId={run.sessionId}>{t('workerWatch')}</SessionRecordLink>}
        </div>
      </div>

      {prog && (
        <div
          className={styles.segTrack}
          role="progressbar"
          aria-valuemin={0}
          aria-valuemax={prog.total}
          aria-valuenow={prog.done}
          aria-label={t('workerProgressRatio', { done: prog.done, total: prog.total })}
        >
          {prog.segments.map((st, idx) => (
            <span key={idx} className={styles.segBar} data-state={st} />
          ))}
        </div>
      )}

      {liveRun && (liveRun.activeHeadline || liveRun.phase) && (
        <div className={styles.metaRow}>
          <span className={styles.headline}>
            <span className={styles.headlineText} title={liveRun.activeHeadline || liveRun.phase}>
              {liveRun.activeHeadline || liveRun.phase}
            </span>
            <span className="worker-typing" aria-hidden><i /><i /><i /></span>
          </span>
        </div>
      )}

      {liveRun?.toolProgress && (
        <div className={styles.progressNote} title={liveRun.toolProgress}>{liveRun.toolProgress}</div>
      )}

      {!!liveRun?.activeChildren?.length && (
        <div className={styles.subAgentRow}>
          <span className={styles.subAgentChip}>
            <SubnodeOutlined style={{ fontSize: 11 }} />
            <span>{t('aiLiveSubagents', { n: liveRun.activeChildren.length })}</span>
          </span>
          {liveRun.activeChildren.map(ch => (
            <span key={ch.conversationId} className={styles.subAgentChip}>
              {t('aiLiveChildActivity', { name: ch.displayName, activity: ch.activeHeadline || ch.phase })}
            </span>
          ))}
        </div>
      )}

      {prog?.hasBoard && prog.items.length > 0 && (
        <div className={styles.boardList}>
          {prog.items.slice(0, 6).map((item, idx) => {
            const st = item.status === 'done' || item.status === 'skipped'
              ? 'done'
              : item.status === 'in_progress' || item.status === 'blocked'
                ? 'active'
                : 'pending'
            const label = (st === 'active' && item.activeLabel) || item.title || `#${idx + 1}`
            return (
              <div key={item.id ?? idx} className={styles.boardItem} data-state={st}>
                {st === 'done' ? (
                  <CheckCircleFilled style={{ color: token.colorSuccess, fontSize: 11, flex: 'none' }} />
                ) : st === 'active' ? (
                  <LoadingOutlined style={{ color: token.colorPrimary, fontSize: 11, flex: 'none' }} />
                ) : (
                  <span className={styles.boardDot} aria-hidden />
                )}
                <span className={styles.stepLabel} title={label}>{label}</span>
              </div>
            )
          })}
        </div>
      )}

      {liveSteps.length > 0 ? (
        <div className={styles.stepList}>
          {liveSteps.map(st => (
            <div key={st.id} className={styles.stepRow} data-active={st.status === 'running' ? 'true' : 'false'}>
              {st.status === 'running' ? (
                <LoadingOutlined style={{ color: token.colorPrimary, fontSize: 11, flex: 'none' }} />
              ) : st.status === 'failed' ? (
                <CloseCircleFilled style={{ color: token.colorError, fontSize: 11, flex: 'none' }} />
              ) : (
                <CheckCircleFilled style={{ color: token.colorSuccess, fontSize: 11, flex: 'none' }} />
              )}
              <span className={styles.stepLabel} title={st.label}>{st.label}</span>
            </div>
          ))}
        </div>
      ) : recentActs.length === 0 ? (
        !liveRun && <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>{t('workerStarting')}</Typography.Text>
      ) : (
        <div className={styles.stepList}>
          {recentActs.map((a, i) => (
            <div key={`${a.seq}-${a.text}`} className={styles.stepRow} data-active={i === 0 ? 'true' : 'false'} style={{ opacity: i === 0 ? 1 : Math.max(0.45, 0.78 - i * 0.08) }}>
              <span style={{ color: token.colorSuccess, flex: 'none' }}>{ICON[a.kind]}</span>
              <span className={`${styles.stepLabel} ${a.kind === 'exec' || a.kind === 'sandbox' ? 'mono' : ''}`} title={a.text}>{a.text}</span>
              {i === 0 && !liveRun && <span className="worker-typing" aria-hidden><i /><i /><i /></span>}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

// 上一班：几点到几点、做了多少步、交了什么
function LastShift({ run }: { run: TaskRunRow }) {
  const { t } = useI18n()
  const ok = run.status === 'succeeded'
  const interrupted = run.status === 'interrupted'
  const skipped = run.status === 'skipped'
  const partial = ok && run.partial
  const took = run.finishedAt ? duration(Date.parse(run.finishedAt) - Date.parse(run.startedAt)) : '-'
  return (
    <div className="cmd-item" style={{ marginTop: 14 }}>
      <Space wrap size={8}>
        {partial || interrupted || skipped ? <ExclamationCircleFilled style={{ color: 'var(--ant-color-warning)' }} />
          : ok ? <CheckCircleFilled style={{ color: 'var(--ant-color-success)' }} />
            : <CloseCircleFilled style={{ color: 'var(--ant-color-error)' }} />}
        <Typography.Text>{t(partial ? 'workerLastPartial' : ok ? 'workerLastOk' : interrupted ? 'workerLastInterrupted' : skipped ? 'workerLastSkipped' : 'workerLastFailed')}</Typography.Text>
        {!skipped && <Typography.Text type="secondary"><Ago iso={run.finishedAt ?? run.startedAt} /> · {t('workerTook', { took })} · {t('workerSteps', { n: run.steps })}</Typography.Text>}
        {run.reportId && <a href={`/api/agent-reports/${run.reportId}/html`} target="_blank" rel="noreferrer"><FileTextOutlined /> {run.reportTitle}</a>}
        {!ok && !interrupted && !skipped && run.error && <Tooltip title={run.error}><Typography.Text type="danger" ellipsis style={{ maxWidth: 360 }}>{errorText(run.error, t)}</Typography.Text></Tooltip>}
        {run.sessionId && <SessionRecordLink sessionId={run.sessionId} />}
      </Space>
    </div>
  )
}

// 最近几班：一格一班，颜色看成败，悬停看详情
function ShiftStrip({ runs }: { runs: TaskRunRow[] }) {
  const { t } = useI18n()
  const { token } = theme.useToken()
  const color = { succeeded: token.colorSuccess, failed: token.colorError, interrupted: token.colorWarning, skipped: token.colorTextQuaternary, running: token.colorPrimary }
  return (
    <Space size={4} wrap>
      {[...runs].slice(0, 20).reverse().map(r => (
        <Tooltip key={r.id} title={<>{fmtTime(r.startedAt)}<br />{t('workerSteps', { n: r.steps })}{r.partial && <><br />{t('runPartial')}</>}{r.reportTitle && <><br />{r.reportTitle}</>}{r.error && <><br />{errorText(r.error, t)}</>}</>}>
          <span style={{ display: 'inline-block', width: 10, height: 18, borderRadius: 5, background: r.partial ? token.colorWarning : color[r.status], opacity: r.status === 'running' ? 1 : 0.8 }} />
        </Tooltip>
      ))}
    </Space>
  )
}

function Runs({ runs, loading }: { runs: TaskRunRow[]; loading: boolean }) {
  const { t } = useI18n()
  const { groups } = useSession()
  return (
    <Table<TaskRunRow>
      scroll={{ x: 900 }}
      size="small"
      rowKey="id"
      loading={loading}
      dataSource={runs}
      pagination={{ pageSize: 10, hideOnSinglePage: true }}
      locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t('noTaskRuns')} /> }}
      columns={[
        { title: t('thStartedAt'), dataIndex: 'startedAt', render: fmtTime, width: 170 },
        { title: t('thFinishedAt'), dataIndex: 'finishedAt', render: fmtTime, width: 170 },
        { title: t('group'), dataIndex: 'groupId', width: 120, render: v => groups.find(g => g.id === v)?.name ?? v.slice(0, 8) },
        { title: t('thStatus'), dataIndex: 'status', width: 90, render: (v, r) => r.partial ? <Tag color="warning">{t('runPartial')}</Tag> : <SessionStatusTag value={v} /> },
        { title: t('workerStepsTh'), dataIndex: 'steps', width: 70, align: 'right' },
        { title: t('thDetail'), key: 'detail', ellipsis: true, render: (_, r) => (r.reportId ? <a href={`/api/agent-reports/${r.reportId}/html`} target="_blank" rel="noreferrer">{r.reportTitle}</a> : r.error ? errorText(r.error, t) : '-') },
        { title: '', dataIndex: 'sessionId', width: 112, render: v => v && <SessionRecordLink sessionId={v} /> },
      ]}
    />
  )
}

// 一位 AI 员工：头像在岗时会呼吸，下面是此刻在做什么，或者上一班的结果与下一次上班的时间
function Worker({ task, busy, hosts, liveRuns, onToggle, onGroup, onRun, onEdit }: {
  task: TaskRow
  busy: boolean
  hosts: Record<string, string>
  liveRuns: Record<string, TelemetryRun>
  onToggle: (enabled: boolean) => void
  onGroup: (enabled: boolean | null) => void
  onRun: () => void
  onEdit: () => void
}) {
  const { t, locale } = useI18n()
  const { token } = theme.useToken()
  const { isAdmin, groups, group } = useSession()
  // 主开关管当前组：组管理员就能开关本组；平台 admin 另有一个全局默认开关
  const groupId = group?.id
  const canGroup = !!groupId && (isAdmin || group?.role === 'admin')
  const overridden = !!groupId && groupId in task.groupEnabled
  const enabled = enabledIn(task, groupId)
  const name = locale === 'en' && task.nameEn ? task.nameEn : task.name
  const description = locale === 'en' ? task.descriptionEn || task.description : task.description
  const [showRuns, setShowRuns] = useState(false)
  const runsQuery = useQuery({ queryKey: ['taskRuns', task.id], queryFn: () => fetchTaskRuns(task.id), refetchInterval: 10_000 })
  const runs = runsQuery.data ?? []
  const working = runs.filter(r => r.status === 'running')
  const last = runs.find(r => r.status !== 'running')
  const focusSessionId = showRuns ? ((working[0] ?? last)?.sessionId ?? null) : null
  useCopilotContext(focusSessionId ? { kind: 'task_run', id: focusSessionId, label: `任务 · ${name}` } : null)
  const now = useNow(working.length > 0)
  const spec = task.customSchedule ?? task.schedule
  // 各组开跑时间按组错峰；选了组看本组的，没选看最早的
  const nextRun = groupId ? task.nextRuns[groupId] : task.nextRun
  // 职责优先用任务说明；没有说明的旧任务取提示词第一句，截在冒号上的（「……覆盖：」）去掉冒号
  const duty = description || task.prompt.split(/[。\n]/)[0].replace(/[：:]\s*$/, '')
  const state = working.length ? 'working' : enabled ? 'idle' : 'off'
  const ring = { working: token.colorSuccess, idle: token.colorPrimary, off: token.colorTextQuaternary }[state]

  return (
    <Card styles={{ body: { padding: 22 } }} style={{ height: '100%' }}>
      <div style={{ display: 'flex', gap: 16, alignItems: 'flex-start' }}>
        <div className={state === 'working' ? 'worker-pulse' : undefined} style={{ borderRadius: '50%', boxShadow: `0 0 0 3px ${ring}`, flexShrink: 0 }}>
          <Avatar size={48} icon={<RobotOutlined />} style={{ background: state === 'off' ? token.colorFillSecondary : ring }} />
        </div>
        <div style={{ flex: 1, minWidth: 0 }}>
          <Space size={8} wrap>
            <Typography.Text strong style={{ fontSize: 16 }}>{name}</Typography.Text>
            {task.category && <Tag color={CATEGORY[task.category].color}>{t(CATEGORY[task.category].key)}</Tag>}
            {task.targetGroup !== '*' && <Tag>{task.targetGroup}</Tag>}
          </Space>
          <Tooltip title={<pre className="tooltip-pre">{task.prompt}</pre>}>
            <Typography.Paragraph type="secondary" ellipsis={{ rows: 2 }} style={{ margin: '2px 0 0' }}>{duty}</Typography.Paragraph>
          </Tooltip>
          <Space size={6} wrap style={{ marginTop: 6, fontSize: 13 }}>
            <Typography.Text type="secondary">{t('workerRoster')}</Typography.Text>
            <Tooltip title={<span className="mono">{spec}</span>}>{describeCron(spec, t, locale) ?? <code>{spec}</code>}</Tooltip>
            {task.customSchedule && <Tag color="blue">{t('taskCustom')}</Tag>}
            {isAdmin && <Button type="link" size="small" aria-label={t('taskEditSchedule')} disabled={busy} icon={<EditOutlined />} onClick={onEdit} />}
            {state === 'idle' && nextRun && <Typography.Text type="secondary">· {t('workerNext', { time: fmtTime(nextRun) })}</Typography.Text>}
          </Space>
        </div>
        <Space orientation="vertical" align="end" size={6}>
          {groupId ? (
            <Tooltip title={t('taskForGroup', { name: group?.name ?? '' })}>
              <Switch aria-label={t('taskForGroup', { name: group?.name ?? '' })} checked={enabled} disabled={!canGroup || busy} loading={busy} onChange={onGroup} checkedChildren={t('taskEnabled')} unCheckedChildren={t('taskDisabled')} />
            </Tooltip>
          ) : (
            <Switch aria-label={t('taskGlobalDefault')} checked={task.enabled} disabled={!isAdmin || busy} loading={busy} onChange={onToggle} checkedChildren={t('taskEnabled')} unCheckedChildren={t('taskDisabled')} />
          )}
          {groupId && (
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {overridden
                ? <>{t('taskGroupOverride')}{canGroup && <> · <Button type="link" size="small" style={{ padding: 0, height: 'auto', fontSize: 12 }} disabled={busy} onClick={() => onGroup(null)}>{t('taskResetGroup')}</Button></>}</>
                : t('taskFollowDefault')}
            </Typography.Text>
          )}
          {groupId && isAdmin && (
            <Space size={4} style={{ fontSize: 12 }}>
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>{t('taskGlobalDefault')}</Typography.Text>
              <Switch size="small" aria-label={t('taskGlobalDefault')} checked={task.enabled} disabled={busy} onChange={onToggle} />
            </Space>
          )}
          {isAdmin && <Button size="small" icon={<CaretRightOutlined />} disabled={!anyEnabled(task) || busy || working.length > 0} onClick={onRun}>{t('workerRunNow')}</Button>}
        </Space>
      </div>

      {working.map(r => (
        <OnDuty
          key={r.id}
          run={r}
          liveRun={r.sessionId ? (liveRuns[r.sessionId] ?? liveRuns[`chat-${r.sessionId}`]) : undefined}
          hosts={hosts}
          now={now}
          groupName={groups.find(g => g.id === r.groupId)?.name ?? ''}
        />
      ))}
      {!working.length && (last ? <LastShift run={last} /> : <div className="cmd-item" style={{ marginTop: 14 }}><Typography.Text type="secondary">{t('workerNoShift')}</Typography.Text></div>)}

      {runs.length > 0 && (
        <div style={{ marginTop: 14, display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
          <ShiftStrip runs={runs} />
          <Button type="link" size="small" onClick={() => setShowRuns(v => !v)}>{t(showRuns ? 'workerHideRuns' : 'workerAllRuns')}</Button>
        </div>
      )}
      {showRuns && <div className="ev-expand" style={{ marginTop: 12 }}>{runsQuery.isError ? <LoadError error={runsQuery.error} onRetry={() => runsQuery.refetch()} /> : <Runs runs={runs} loading={runsQuery.isPending} />}</div>}
    </Card>
  )
}

// 定时任务即 AI 员工：定义来自仓库 tasks/*.yml，这里看它们在不在岗、正在做什么、交了什么；admin 可启停、改排班、叫它立即上班
export function TasksPage() {
  const { t } = useI18n()
  const { message } = App.useApp()
  const client = useQueryClient()
  const pending = useRef(new Set<string>())
  const [busy, setBusy] = useState<string[]>([])
  const [editing, setEditing] = useState<TaskRow | null>(null)
  const [form] = Form.useForm<{ schedule: string }>()
  const { group } = useSession()
  const [category, setCategory] = useState<TaskCategory | 'all'>('all')
  const [onlyEnabled, setOnlyEnabled] = useState(false)
  const [mode, setMode] = useState<'list' | 'calendar'>(() => (localStorage.getItem('tasksView') === 'calendar' ? 'calendar' : 'list'))
  const switchMode = (v: 'list' | 'calendar') => { localStorage.setItem('tasksView', v); setMode(v) }
  const { data, isPending, isError, error, refetch } = useQuery({ queryKey: ['tasks'], queryFn: fetchTasks, refetchInterval: 60_000 })
  // 在本组启用的排前面；分类与「只看已启用」只是筛选，不改变任务本身
  const tasks = (data ?? [])
    .filter(task => (category === 'all' || task.category === category) && (!onlyEnabled || enabledIn(task, group?.id)))
    .sort((a, b) => Number(enabledIn(b, group?.id)) - Number(enabledIn(a, group?.id)))
  const { data: hosts = {} } = useQuery({ queryKey: ['assets'], queryFn: () => fetchAssets(), select: as => Object.fromEntries(as.map(a => [a.id, a.hostname])) })
  const liveSnap = useLiveAgentsSnapshot()
  const liveConn = useLiveConnection()
  // 实时连接不在线时快照可能已过期，不再当实时帧用，任务卡片退回消息流回放（恢复轮询）
  const liveRuns = useMemo(() => {
    const map: Record<string, TelemetryRun> = {}
    if (liveConn !== 'live') return map
    for (const run of liveSnap.runs) {
      if (run.entityId) map[run.entityId] = run
      if (run.sessionId) map[run.sessionId] = run
    }
    return map
  }, [liveSnap.runs, liveConn])

  const perform = async (id: string, action: () => Promise<void>) => {
    if (pending.current.has(id)) return false
    pending.current.add(id)
    setBusy([...pending.current])
    try { await action(); return true }
    catch (e) { message.error(errText(e, t)); return false }
    finally { pending.current.delete(id); setBusy([...pending.current]) }
  }
  const update = (id: string, body: { enabled?: boolean; customSchedule?: string }) => perform(id, async () => {
    await updateTask(id, body)
    await Promise.all([client.invalidateQueries({ queryKey: ['tasks'] }), client.invalidateQueries({ queryKey: ['taskCalendar'] })])
  })
  const toggleGroup = (id: string, groupId: string, enabled: boolean | null) => perform(id, async () => {
    await setTaskGroup(id, groupId, enabled)
    await Promise.all([client.invalidateQueries({ queryKey: ['tasks'] }), client.invalidateQueries({ queryKey: ['taskCalendar'] })])
  })
  const runNow = (id: string) => perform(id, async () => {
    await runTask(id)
    message.success(t('taskRunQueued'))
    await Promise.all([client.invalidateQueries({ queryKey: ['taskRuns', id] }), client.invalidateQueries({ queryKey: ['taskCalendar'] })])
  })

  // 与 YAML 一致就清掉自定义，免得 YAML 后续改了周期却被旧覆盖值挡住
  const saveSchedule = async ({ schedule }: { schedule: string }) => {
    if (!editing) return
    const v = schedule.trim()
    if (await update(editing.id, { customSchedule: v === editing.schedule ? '' : v })) setEditing(null)
  }

  const saving = !!editing && busy.includes(editing.id)
  return (
    <Page title={t('navTasks')} subtitle={t('tasksSubtitle')}>
      {isError ? <LoadError error={error} onRetry={() => refetch()} />
        : isPending ? <Card loading />
        : !data?.length ? <Card><Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t('noTasks')} /></Card>
        : (
          <>
            <Flex gap={12} wrap align="center" justify="space-between" className="filter-bar" style={{ marginBottom: 20, borderRadius: 18, border: '1px solid var(--ant-color-border-secondary)' }}>
              <Space size={12} wrap>
                <Segmented value={mode} onChange={v => switchMode(v as 'list' | 'calendar')} options={[{ value: 'list', label: t('taskViewList') }, { value: 'calendar', label: t('taskViewCalendar') }]} />
                <Segmented value={category} onChange={v => setCategory(v as TaskCategory | 'all')} options={[
                  { value: 'all', label: t('taskCatAll') },
                  ...(['ops', 'security', 'report'] as const).map(c => ({ value: c, label: t(CATEGORY[c].key) })),
                ]} />
              </Space>
              {mode === 'list' && <Space size={8}>
                <Switch size="small" checked={onlyEnabled} onChange={setOnlyEnabled} aria-label={t('taskOnlyEnabled')} />
                <Typography.Text type="secondary">{t('taskOnlyEnabled')}</Typography.Text>
                <Typography.Text type="secondary">· {t('taskEnabledCount', { n: data.filter(task => enabledIn(task, group?.id)).length, total: data.length })}</Typography.Text>
              </Space>}
            </Flex>
            {mode === 'calendar' ? <TaskCalendar category={category} onRun={runNow} />
            : !tasks.length ? <Card><Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t('noMatch')} /></Card> : (
          <Row gutter={[20, 20]}>
            {tasks.map(task => (
              <Col key={task.id} xs={24} lg={12}>
                <Worker task={task} hosts={hosts} liveRuns={liveRuns} busy={busy.includes(task.id)}
                  onToggle={enabled => update(task.id, { enabled })} onRun={() => runNow(task.id)}
                  onGroup={enabled => group && toggleGroup(task.id, group.id, enabled)}
                  onEdit={() => { form.setFieldsValue({ schedule: task.customSchedule ?? task.schedule }); setEditing(task) }} />
              </Col>
            ))}
          </Row>
            )}
          </>
        )}
      <Modal open={!!editing} title={t('taskEditSchedule')} onCancel={() => { if (!saving) setEditing(null) }} confirmLoading={saving} closable={!saving} maskClosable={!saving} keyboard={!saving} cancelButtonProps={{ disabled: saving }} onOk={() => form.submit()} destroyOnHidden>
        <Form disabled={saving} form={form} layout="vertical" onFinish={saveSchedule}>
          <Form.Item name="schedule" label={editing?.name} rules={[{ required: true, pattern: /^(CRON_TZ=\S+\s+)?\S/, message: t('schedCustomHint') }]}>
            <ScheduleEditor fallback={editing?.schedule ?? ''} />
          </Form.Item>
        </Form>
      </Modal>
    </Page>
  )
}
