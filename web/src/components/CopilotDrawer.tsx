import {
  ArrowLeftOutlined,
  ArrowUpOutlined,
  CloseOutlined,
  DownOutlined,
  EditOutlined,
  FileTextOutlined,
  FullscreenExitOutlined,
  FullscreenOutlined,
  LoadingOutlined,
  PaperClipOutlined,
  ReloadOutlined,
} from '@ant-design/icons'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Alert, App, Flex, Spin } from 'antd'
import { AnimatePresence, motion, useReducedMotion } from 'motion/react'
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ClipboardEvent as ReactClipboardEvent,
} from 'react'
import {
  cancelSession,
  fetchActiveCopilotSession,
  fetchAgentSession,
  fetchApprovals,
  fetchAssets,
  fetchSessionMessages,
  fetchSessionTaskBoard,
  resetCopilotSession,
  sessionEventsUrl,
  startSessionMessage,
  steerSession,
  type AgentSession,
  type Approval,
  type AttachedContext,
  type SessionInteraction,
  type SessionLiveEvent,
  type TaskBoardRecord,
} from '../api'
import { useCopilot } from '../app/copilot'
import { useSession } from '../app/session'
import { useI18n } from '../i18n'
import { ApprovalActions } from './ApprovalActions'
import { ChatConversation, textOf, type ChatRow } from './ChatConversation'
import { SubjectsBar } from './Handoff'
import { InlineInteractionCard } from './InlineInteractionCard'
import { Markdown } from './LazyMarkdown'
import { SessionTaskBoard } from './SessionTaskBoard'
import { errText } from './format'
import styles from './CopilotDrawer.module.css'

const KIND_LABELS: Record<string, string> = {
  incident: '安全事件',
  finding: '运维待办',
  asset: '资产主机',
  question: '总控问题',
  task_run: '定时任务',
}

const PASTE_CHAR_THRESHOLD = 400
const PASTE_LINE_THRESHOLD = 8

interface PastedAttachment {
  id: string
  title: string
  content: string
  lineCount: number
  charCount: number
}

function formatCharCount(n: number): string {
  return n >= 1000 ? `${(n / 1000).toFixed(1)}K 字` : `${n} 字`
}

function summarizePastedTitle(raw: string): string {
  const firstLine = raw.split(/\r?\n/).map(l => l.trim()).find(Boolean) || ''
  if (!firstLine) return '粘贴文本'
  return firstLine.length > 22 ? `${firstLine.slice(0, 22)}…` : firstLine
}

function safeFenceFor(content: string): string {
  const matches = content.match(/`+/g)
  const maxLen = matches ? Math.max(...matches.map(m => m.length)) : 2
  return '`'.repeat(Math.max(3, maxLen + 1))
}

function composeOutgoingMessage(typedText: string, pastes: PastedAttachment[]): string {
  const trimmed = typedText.trim()
  if (pastes.length === 0) return trimmed
  const blocks = pastes.map((p, idx) => {
    const fence = safeFenceFor(p.content)
    return `[粘贴附件 ${idx + 1} · ${p.lineCount} 行 / ${p.charCount} 字符]\n${fence}\n${p.content}\n${fence}`
  })
  return trimmed ? `${trimmed}\n\n${blocks.join('\n\n')}` : blocks.join('\n\n')
}

function shortModelName(model?: string | null): string {
  const raw = (model || '').trim()
  if (!raw) return 'Solaris'
  const parts = raw.split('/').filter(Boolean)
  return parts[parts.length - 1] || raw
}

function formatChipLabel(ctx: AttachedContext): string {
  const raw = (ctx.label || '').trim()
  if (raw.includes(' · ')) return raw
  const kind = KIND_LABELS[ctx.kind] ?? ctx.kind
  const target = raw || ctx.id.slice(0, 8)
  return `${kind} · ${target}`
}

function placeholderForContext(ctx: AttachedContext | null): string {
  if (!ctx) return '向 AI 助手提问，或检索全组安全态势…'
  switch (ctx.kind) {
    case 'incident':
      return '围绕当前事件向 AI 助手提问…'
    case 'asset':
      return '围绕当前资产向 AI 助手提问…'
    case 'finding':
      return '围绕当前待办向 AI 助手提问…'
    case 'question':
      return '围绕当前总控问题向 AI 助手提问…'
    case 'task_run':
      return '围绕当前定时任务向 AI 助手提问…'
    default:
      return '围绕当前对象向 AI 助手提问…'
  }
}

function quickPromptsFor(attached: AttachedContext | null): string[] {
  if (!attached) {
    return [
      '总结本组当前最需要优先处理的未结案高危事件与待办',
      '排查最近 24 小时出现异常外联或反弹 Shell 特征的主机',
      '对照组织防御策略，列出近期高频误报规则并评估是否值得抑制',
    ]
  }
  switch (attached.kind) {
    case 'incident':
      return [
        '请只读追问本事件的原研判会话，说明定性结论背后的关键证据链、排查过哪些进程/日志，以及是否还存在证据缺口。',
        '结合深度增强与已查证据，梳理受影响资产范围及最小副作用处置建议。',
        '帮我核查原研判会话是否存在可补充的线下核验项，需要我确认哪些业务归属信息？',
      ]
    case 'asset':
      return [
        '汇总该主机近 7 天的告警趋势、暴露端口与高风险进程活动。',
        '核查该主机是否存在未闭环的运维待办或历史恶意事件关联。',
      ]
    case 'finding':
      return [
        '分析该运维待办的根因、影响范围，并给出安全的只读验证命令。',
        '评估该待办是否需要提交总控决策或可进入修复流程。',
      ]
    case 'question':
      return [
        '结合关联安全事件与历史事实，帮我分析这个总控问题的最合理答复口径。',
      ]
    default:
      return [
        '总结当前对象的关键风险点与推荐下一步排查方向。',
      ]
  }
}

function FourPointStar({ size = 14 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M12 2.5L14.3 9.7L21.5 12L14.3 14.3L12 21.5L9.7 14.3L2.5 12L9.7 9.7L12 2.5Z" />
    </svg>
  )
}

type OrbState = 'idle' | 'working' | 'done'

function CopilotOrb({
  state,
  reduced,
  onClick,
  title,
  ariaLabel,
  ariaExpanded,
}: {
  state: OrbState
  reduced: boolean
  onClick: () => void
  title: string
  ariaLabel: string
  ariaExpanded: boolean
}) {
  const closed = state === 'done'
  return (
    <button
      type="button"
      className={styles.orbBtn}
      data-state={state}
      title={title}
      aria-label={ariaLabel}
      aria-expanded={ariaExpanded}
      onClick={onClick}
    >
      <svg className={styles.orbRing} viewBox="0 0 30 30" fill="none" aria-hidden="true">
        <circle className={styles.orbTrack} cx="15" cy="15" r="13.25" />
        <g className={styles.orbSpinner}>
          <circle
            className={styles.orbArc}
            cx="15"
            cy="15"
            r="13.25"
            pathLength={100}
            strokeDasharray="28 72"
          />
        </g>
        <motion.circle
          className={styles.orbDone}
          cx="15"
          cy="15"
          r="13.25"
          initial={false}
          animate={{ pathLength: closed ? 1 : 0, opacity: closed ? 1 : 0 }}
          transition={
            reduced
              ? { duration: 0 }
              : {
                  pathLength: { duration: 0.42, ease: [0.16, 1, 0.3, 1] },
                  opacity: { duration: 0.12 },
                }
          }
        />
      </svg>
      <span className={styles.orbStar}>
        <FourPointStar size={14} />
      </span>
    </button>
  )
}

function InlineApprovals({ rows, hosts, onDecided }: { rows: Approval[]; hosts: Record<string, string>; onDecided: () => void }) {
  const { t } = useI18n()
  return (
    <>
      {rows.map(a => (
        <Alert
          key={a.id}
          type="warning"
          showIcon
          title={t('apInline', { host: hosts[a.asset_id] ?? a.asset_id })}
          description={<pre className="chat-code">{a.cmd}</pre>}
          action={<ApprovalActions approval={a} onDecided={onDecided} vertical />}
        />
      ))}
    </>
  )
}

export function CopilotDrawer() {
  const { t } = useI18n()
  const { me, group, groups, setGroupId } = useSession()
  const { message } = App.useApp()
  const client = useQueryClient()
  const copilot = useCopilot()
  const reduced = useReducedMotion() ?? false

  const canChat = group?.role === 'admin' || group?.role === 'analyst'

  // 拉取当前资产组的单线程活跃 Copilot 会话（无独立会话列表）；运行态下保底 5s 同步状态防 SSE 漏帧
  const activeQuery = useQuery({
    queryKey: ['copilot-active', group?.id],
    queryFn: () => fetchActiveCopilotSession(group!.id),
    enabled: !!group?.id && !copilot.viewSessionId,
    refetchInterval: q => (q.state.data?.session?.status === 'running' ? 5000 : false),
  })

  // 若外部链接请求查看某个来源会话（定时任务 / 审批 / 结案建议 / 延续排查），加载该目标会话
  const viewedQuery = useQuery({
    queryKey: ['session', copilot.viewSessionId],
    queryFn: () => fetchAgentSession(copilot.viewSessionId!),
    enabled: !!copilot.viewSessionId,
    refetchInterval: q => (q.state.data?.status === 'running' ? 5000 : false),
  })

  const session: AgentSession | null = copilot.viewSessionId
    ? (viewedQuery.data ?? null)
    : (activeQuery.data?.session ?? null)
  const sessionId = session?.id ?? ''

  const [busy, setBusy] = useState(false)
  const [steering, setSteering] = useState(false)
  const [resetting, setResetting] = useState(false)
  const [pending, setPending] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [streamingText, setStreamingText] = useState('')
  const [activeTools, setActiveTools] = useState<Record<string, { name: string; status: string; summary?: string }>>({})
  const [liveTaskBoard, setLiveTaskBoard] = useState<TaskBoardRecord | null>(null)
  const [pendingInteractions, setPendingInteractions] = useState<SessionInteraction[]>([])
  const [compacting, setCompacting] = useState(false)
  const [activeWorkers, setActiveWorkers] = useState(0)
  const [wrappingUp, setWrappingUp] = useState(false)
  const [liveModel, setLiveModel] = useState<string | null>(null)
  const [donePulse, setDonePulse] = useState(false)
  const [pastedAttachments, setPastedAttachments] = useState<PastedAttachment[]>([])
  const [previewPasteId, setPreviewPasteId] = useState<string | null>(null)

  const pendingAfter = useRef(0)
  const rootRef = useRef<HTMLDivElement | null>(null)
  const logRef = useRef<HTMLDivElement | null>(null)
  const textareaRef = useRef<HTMLTextAreaElement | null>(null)
  const runningSessionRef = useRef('')
  const prevSessionIdRef = useRef('')
  const prevGroupIdRef = useRef(group?.id)

  const isRunning = session?.status === 'running'
  const isOwner = !!session && session.initiator === me.username
  const targetGroupId = session?.group_id ?? group?.id
  const isSessionGroupAdmin = groups.find(g => g.id === targetGroupId)?.role === 'admin'
  // 禁止直接向后台细分任务（triage / task / 只读来源会话）发消息，并在活跃会话加载完成前禁用发送防止误触发 reset 覆盖旧线程
  const activeReady = !!copilot.viewSessionId || (!activeQuery.isPending && !activeQuery.isError)
  const canSend = canChat && !copilot.viewSessionId && activeReady && (!session || (session.kind === 'chat' && isOwner))

  // 若从顶栏 LiveAgentBar 点入的是本人可交互的活跃 chat 会话，自动切回主交互态而非锁死只读模式
  const { clearViewSession: exitViewSession } = copilot
  useEffect(() => {
    if (!copilot.viewSessionId || !viewedQuery.data) return
    const v = viewedQuery.data
    if (v.kind === 'chat' && v.initiator === me.username) {
      if (v.group_id && v.group_id !== group?.id && groups.some(g => g.id === v.group_id)) {
        setGroupId(v.group_id)
      }
      client.setQueryData(['copilot-active', v.group_id], { session: v })
      exitViewSession()
    }
  }, [copilot.viewSessionId, viewedQuery.data, me.username, group?.id, groups, setGroupId, client, exitViewSession])

  // 若当前附着的页面实体归属另一可见资产组，展开 Copilot 时自动对齐资产组，防止后端因跨组静默丢弃上下文
  useEffect(() => {
    const ctxGroupId = copilot.attached?.groupId
    if (!copilot.open || copilot.viewSessionId || !ctxGroupId || ctxGroupId === group?.id) return
    const target = groups.find(g => g.id === ctxGroupId)
    if (target) {
      setGroupId(ctxGroupId)
      message.info(t('copilotGroupAligned', { group: target.name }))
    }
  }, [copilot.open, copilot.viewSessionId, copilot.attached?.groupId, group?.id, groups, setGroupId, message, t])

  // 拉取当前会话消息历史
  const messagesQuery = useQuery({
    queryKey: ['messages', sessionId],
    queryFn: () => fetchSessionMessages(sessionId),
    enabled: !!sessionId && copilot.open,
    refetchInterval: isRunning ? 4000 : false,
  })

  // 任务看板
  const taskBoardQuery = useQuery({
    queryKey: ['session-tasks', sessionId],
    queryFn: () => fetchSessionTaskBoard(sessionId),
    enabled: !!sessionId && copilot.open,
    refetchInterval: isRunning ? 6000 : false,
  })

  // 资产名映射
  const assetsQuery = useQuery({
    queryKey: ['assets', session?.group_id ?? group?.id],
    queryFn: () => fetchAssets(),
    enabled: !!(session?.group_id ?? group?.id) && copilot.open,
  })
  const hosts = useMemo(
    () => Object.fromEntries((assetsQuery.data ?? []).map(a => [a.id, a.hostname])),
    [assetsQuery.data],
  )

  // 待审批命令（按目标会话所属组的 admin 权限判断，避免跨组只读视图误轮询 403 或漏显）
  const approvalsQuery = useQuery({
    queryKey: ['approvals', session?.group_id],
    queryFn: () => fetchApprovals(session!.group_id),
    enabled: !!session?.group_id && isSessionGroupAdmin && isRunning && copilot.open,
    refetchInterval: 3000,
  })

  // SSE 终态可能丢失，轮询发现同一会话结束时也要补齐最后一条消息和看板。
  useEffect(() => {
    const previous = runningSessionRef.current
    runningSessionRef.current = isRunning ? sessionId : ''
    if (!previous || previous !== sessionId || isRunning) {
      setDonePulse(false)
      return
    }
    setPending(null)
    void client.invalidateQueries({ queryKey: ['messages', sessionId] })
    void client.invalidateQueries({ queryKey: ['session-tasks', sessionId] })
    if (copilot.open) return
    setDonePulse(true)
    const timer = window.setTimeout(() => setDonePulse(false), 2400)
    return () => window.clearTimeout(timer)
  }, [sessionId, isRunning, copilot.open, client])

  // 订阅实时 SSE 流（即使收起也在运行期间保活，以便折叠态胶囊显示实时进展）
  useEffect(() => {
    if (!sessionId || !isRunning) {
      setStreamingText('')
      setActiveTools({})
      setPendingInteractions([])
      setCompacting(false)
      setActiveWorkers(0)
      setWrappingUp(false)
      setLiveTaskBoard(null)
      setLiveModel(null)
      return
    }
    const es = new EventSource(sessionEventsUrl(sessionId), { withCredentials: true })
    const parse = (e: MessageEvent): SessionLiveEvent | null => {
      try { return JSON.parse(e.data) as SessionLiveEvent } catch { return null }
    }
    const finishAndSync = () => {
      es.close()
      setPending(null)
      setStreamingText('')
      setActiveTools({})
      setPendingInteractions([])
      setCompacting(false)
      setActiveWorkers(0)
      setWrappingUp(false)
      void client.invalidateQueries({ queryKey: ['session', sessionId] })
      void client.invalidateQueries({ queryKey: ['copilot-active', group?.id] })
    }
    es.addEventListener('snapshot', e => {
      const ev = parse(e as MessageEvent)
      if (!ev?.data) return
      // 若会话在挂载 SSE 前或重连期间已结束，立刻关闭 SSE 并刷新终态，避免无限重连死循环
      if (typeof ev.data.status === 'string' && ev.data.status !== 'running') {
        if (typeof ev.data.error === 'string' && ev.data.error) setError(ev.data.error)
        finishAndSync()
        return
      }
      setStreamingText(typeof ev.data.streaming_text === 'string' ? ev.data.streaming_text : '')
      setLiveModel(typeof ev.data.model === 'string' ? ev.data.model : null)
      setLiveTaskBoard(ev.data.task_board && typeof ev.data.task_board === 'object' ? (ev.data.task_board as TaskBoardRecord) : null)
      setPendingInteractions(Array.isArray(ev.data.pending_interactions) ? (ev.data.pending_interactions as SessionInteraction[]) : [])
      setCompacting(typeof ev.data.compacting === 'boolean' ? ev.data.compacting : false)
      setActiveWorkers(typeof ev.data.active_workers === 'number' ? ev.data.active_workers : 0)
      setWrappingUp(typeof ev.data.wrapping_up === 'boolean' ? ev.data.wrapping_up : false)
      // 后端 snapshot.active_tools 下发数组 []map[string]any，需按 call_ref 归一为 map
      if (Array.isArray(ev.data.active_tools)) {
        const mapped: Record<string, { name: string; status: string; summary?: string }> = {}
        for (const item of ev.data.active_tools) {
          if (!item || typeof item !== 'object') continue
          const rec = item as Record<string, unknown>
          const ref = String(rec.call_ref ?? rec.call_id ?? rec.name ?? '')
          if (!ref) continue
          mapped[ref] = {
            name: String(rec.name ?? ''),
            status: String(rec.status ?? 'running'),
            summary: typeof rec.summary === 'string' ? rec.summary : undefined,
          }
        }
        setActiveTools(mapped)
      } else if (ev.data.active_tools && typeof ev.data.active_tools === 'object') {
        setActiveTools(ev.data.active_tools as Record<string, { name: string; status: string; summary?: string }>)
      } else {
        setActiveTools({})
      }
    })
    // 后端 solaris_live.go 下发 event: delta，data: { kind, text }
    es.addEventListener('delta', e => {
      const d = parse(e as MessageEvent)?.data
      const kind = typeof d?.kind === 'string' ? d.kind : ''
      const text = typeof d?.text === 'string' ? d.text : ''
      if (text && (!kind || kind === 'text')) setStreamingText(prev => prev + text)
    })
    // 模型中途重试时，上一轮已经推送的草稿作废。
    es.addEventListener('delta_reset', () => setStreamingText(''))
    // 后端 solaris_live.go 下发统一 event: tool，data: { call_ref, call_id, name, status, summary }
    es.addEventListener('tool', e => {
      const d = parse(e as MessageEvent)?.data
      // 子巡检员的工具事件带 conversation_id，不进主会话的进行中列表（子对话取消时不一定发结束事件）
      if (typeof d?.conversation_id === 'string' && d.conversation_id) return
      const ref = typeof d?.call_ref === 'string' && d.call_ref
        ? d.call_ref
        : (typeof d?.call_id === 'string' ? d.call_id : '')
      if (!ref) return
      const status = typeof d?.status === 'string' ? d.status : 'running'
      if (status === 'succeeded' || status === 'failed' || status === 'cancelled' || status === 'denied') {
        setActiveTools(prev => {
          if (!(ref in prev)) return prev
          const next = { ...prev }
          delete next[ref]
          return next
        })
        return
      }
      setActiveTools(prev => ({
        ...prev,
        [ref]: {
          name: String(d?.name ?? prev[ref]?.name ?? ''),
          status,
          summary: typeof d?.summary === 'string' ? d.summary : prev[ref]?.summary,
        },
      }))
    })
    // 后端 solaris_live.go 将任务看板字段直接放在 data 根对象上（兼容 data.board 包裹形式）
    es.addEventListener('task_board', e => {
      const d = parse(e as MessageEvent)?.data
      const b = d && typeof d.board === 'object' && d.board ? d.board : d
      if (b && typeof b === 'object') setLiveTaskBoard(b as TaskBoardRecord)
    })
    // 后端 solaris_live.go 下发统一 event: interaction，data: { interaction }
    es.addEventListener('interaction', e => {
      const d = parse(e as MessageEvent)?.data
      const inter = (d?.interaction && typeof d.interaction === 'object' ? d.interaction : d) as unknown as (SessionInteraction & { status?: string }) | undefined
      if (!inter?.interactionId) return
      const st = typeof inter.status === 'string' ? inter.status : ''
      if (!st || st === 'pending') {
        setPendingInteractions(prev => {
          const idx = prev.findIndex(x => x.interactionId === inter.interactionId)
          if (idx >= 0) {
            const next = [...prev]
            next[idx] = inter
            return next
          }
          return [...prev, inter]
        })
      } else {
        setPendingInteractions(prev => prev.filter(x => x.interactionId !== inter.interactionId))
      }
    })
    es.addEventListener('compaction', e => {
      setCompacting(!!parse(e as MessageEvent)?.data?.active)
    })
    es.addEventListener('delegation', e => {
      const w = parse(e as MessageEvent)?.data?.active_workers
      if (typeof w === 'number') setActiveWorkers(w)
    })
    es.addEventListener('wrap_up', () => setWrappingUp(true))
    es.addEventListener('model_switched', e => {
      const m = parse(e as MessageEvent)?.data?.model
      if (typeof m === 'string' && m) {
        setLiveModel(m)
        message.info(t('chatModelSwitched', { model: m }))
      }
    })
    es.addEventListener('message_synced', () => {
      setStreamingText('')
      void client.invalidateQueries({ queryKey: ['messages', sessionId] })
    })
    es.addEventListener('session_state', e => {
      const errMsg = parse(e as MessageEvent)?.data?.error
      if (typeof errMsg === 'string' && errMsg) setError(errMsg)
      finishAndSync()
    })
    return () => es.close()
  }, [sessionId, isRunning, client, group?.id, message, t])

  // 全局 Esc 逐级退回：全屏 → 悬浮窗 → 收起底部胶囊（若上层有 Modal/Drawer 打开则交由上层处理）
  const { open: copilotOpen, fullscreen: copilotFullscreen, setFullscreen, closeCopilot, clearViewSession } = copilot
  useEffect(() => {
    if (!copilotOpen) return
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return
      if (document.querySelector('.ant-modal-wrap:not([style*="display: none"]), .ant-drawer-open')) return
      if (copilotFullscreen) {
        e.preventDefault()
        setFullscreen(false)
      } else {
        e.preventDefault()
        closeCopilot()
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [copilotOpen, copilotFullscreen, setFullscreen, closeCopilot])

  const adjustTextareaHeight = useCallback(() => {
    const el = textareaRef.current
    if (!el) return
    el.style.height = 'auto'
    el.style.height = `${Math.min(el.scrollHeight, 108)}px`
  }, [])

  useEffect(() => {
    adjustTextareaHeight()
  }, [copilot.draft, copilot.open, copilot.fullscreen, adjustTextareaHeight])

  // 切换或重置会话时清空全部残留实时态（首次建会话时保留刚写入的 optimistic pending）
  useEffect(() => {
    const prev = prevSessionIdRef.current
    prevSessionIdRef.current = sessionId
    if (prev !== '') setPending(null)
    setStreamingText('')
    setActiveTools({})
    setPendingInteractions([])
    setLiveTaskBoard(null)
    setCompacting(false)
    setActiveWorkers(0)
    setWrappingUp(false)
    setLiveModel(null)
    setError(null)
  }, [sessionId])

  // 切换资产组时清空旧组粘贴附件与跨组只读会话
  useEffect(() => {
    if (prevGroupIdRef.current && prevGroupIdRef.current !== group?.id) {
      setPastedAttachments([])
      setPreviewPasteId(null)
      clearViewSession()
    }
    prevGroupIdRef.current = group?.id
  }, [group?.id, clearViewSession])

  const history: ChatRow[] = useMemo(
    () => (messagesQuery.data ?? []).map(m => ({ message: m.content, at: m.created_at })),
    [messagesQuery.data],
  )

  useEffect(() => {
    if (!copilot.open) return
    const el = logRef.current
    if (!el) return
    const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 96
    if (nearBottom || !streamingText) {
      el.scrollTop = el.scrollHeight
    }
  }, [history.length, streamingText, copilot.open, copilot.fullscreen])

  const sendMessage = useCallback(async (rawText?: string) => {
    const composed = rawText ? rawText.trim() : composeOutgoingMessage(copilot.draft, pastedAttachments)
    if (!composed || !group || !canSend || busy) return
    if (!copilot.open) copilot.openCopilot()
    setBusy(true)
    setError(null)
    try {
      let targetId = sessionId
      if (!targetId) {
        const created = await resetCopilotSession({ groupId: group.id, title: 'Copilot' })
        targetId = created.id
        client.setQueryData(['copilot-active', group.id], { session: created })
      }
      pendingAfter.current = history.length
      setPending(composed)
      await startSessionMessage(targetId, composed, copilot.attached)
      if (!rawText) {
        copilot.setDraft('')
        setPastedAttachments([])
        setPreviewPasteId(null)
      }
      await client.invalidateQueries({ queryKey: ['session', targetId] })
      await client.invalidateQueries({ queryKey: ['copilot-active', group.id] })
      await client.invalidateQueries({ queryKey: ['messages', targetId] })
    } catch (e) {
      setPending(null)
      setError(errText(e, t))
    } finally {
      setBusy(false)
    }
  }, [busy, canSend, client, copilot, group, history.length, pastedAttachments, sessionId, t])

  const sendSteer = useCallback(async () => {
    const composed = composeOutgoingMessage(copilot.draft, pastedAttachments)
    if (!composed || !sessionId || !isRunning || steering) return
    setSteering(true)
    try {
      await steerSession(sessionId, composed)
      copilot.setDraft('')
      setPastedAttachments([])
      setPreviewPasteId(null)
      message.success(t('steerSent'))
    } catch (e) {
      message.error(errText(e, t))
    } finally {
      setSteering(false)
    }
  }, [copilot, isRunning, message, pastedAttachments, sessionId, steering, t])

  const handleReset = async () => {
    if (!group || !canChat || resetting) return
    setResetting(true)
    try {
      const created = await resetCopilotSession({ groupId: group.id, title: 'Copilot' })
      copilot.clearViewSession()
      client.setQueryData(['copilot-active', group.id], { session: created })
      void client.invalidateQueries({ queryKey: ['messages', created.id] })
      copilot.setDraft('')
      setPastedAttachments([])
      setPreviewPasteId(null)
      setError(null)
    } catch (e) {
      message.error(errText(e, t))
    } finally {
      setResetting(false)
    }
  }

  const handleStop = async () => {
    if (!sessionId) return
    try {
      await cancelSession(sessionId)
      void client.invalidateQueries({ queryKey: ['session', sessionId] })
      void client.invalidateQueries({ queryKey: ['copilot-active', group?.id] })
    } catch (e) {
      message.error(errText(e, t))
    }
  }

  const handlePaste = (e: ReactClipboardEvent<HTMLTextAreaElement>) => {
    if (!canSend || copilot.viewSessionId) return
    const text = e.clipboardData.getData('text/plain')
    if (!text) return
    const lines = text.split(/\r?\n/).length
    if (text.length >= PASTE_CHAR_THRESHOLD || lines >= PASTE_LINE_THRESHOLD) {
      e.preventDefault()
      const att: PastedAttachment = {
        id: `p_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
        title: summarizePastedTitle(text),
        content: text,
        lineCount: lines,
        charCount: text.length,
      }
      setPastedAttachments(prev => [...prev, att])
      if (!copilot.open) copilot.openCopilot()
    }
  }

  // 当外部按钮预填草稿唤起 Copilot 时，自动聚焦输入框并将光标移至末尾，由人工审阅或修改后决定是否发送
  useEffect(() => {
    if (!copilot.open || copilot.viewSessionId || copilot.focusNonce === 0) return
    const timer = window.setTimeout(() => {
      const el = textareaRef.current
      if (!el) return
      el.focus()
      const len = el.value.length
      el.setSelectionRange(len, len)
    }, 40)
    return () => window.clearTimeout(timer)
  }, [copilot.open, copilot.viewSessionId, copilot.focusNonce])

  // 悬浮展开态下点击外部区域自动收起（全屏态由背景遮罩处理，忽略 Antd 抽屉/弹窗/浮层及显式 Copilot 触发器）
  useEffect(() => {
    if (!copilotOpen || copilotFullscreen) return
    const onPointerDown = (ev: PointerEvent) => {
      if (!(ev.target instanceof Element)) return
      if (rootRef.current?.contains(ev.target)) return
      if (ev.target.closest('.ant-drawer, .ant-modal-root, .ant-popover, .ant-dropdown, .ant-select-dropdown, .ant-tooltip, .ant-message, .ant-notification, .ant-image-preview-root, [data-copilot-trigger]')) {
        return
      }
      closeCopilot()
    }
    document.addEventListener('pointerdown', onPointerDown)
    return () => document.removeEventListener('pointerdown', onPointerDown)
  }, [copilotOpen, copilotFullscreen, closeCopilot])

  const showPending = !!pending && (isRunning || busy) && !history.slice(pendingAfter.current).some(r => {
    if (r.message.role !== 'user') return false
    const txt = textOf(r.message.content)
    return txt === pending || txt.endsWith('\n' + pending)
  })
  // 逐字输出和输入框编辑不改变历史，保持引用稳定，避免重绘整段对话。
  const rows = useMemo<ChatRow[]>(() => showPending && pending
    ? [...history, { message: { role: 'user', content: pending } }]
    : history, [history, showPending, pending])

  const activeBoard = liveTaskBoard ?? taskBoardQuery.data ?? null
  const pendingApprovals = (approvalsQuery.data ?? []).filter(a => a.status === 'pending' && a.session_id === sessionId)
  const runningToolList = Object.entries(activeTools)
  const activeModel = shortModelName(liveModel || session?.model)
  const hasComposerInput = !!(copilot.draft.trim() || pastedAttachments.length > 0)

  const liveStatusText = useMemo(() => {
    if (wrappingUp) return t('chatWrappingUp')
    if (compacting) return t('chatCompacting')
    if (runningToolList.length > 0) {
      const latest = runningToolList[runningToolList.length - 1][1]
      return latest.summary || `正在调用 ${latest.name}…`
    }
    if (streamingText) return '正在生成回答…'
    if (activeWorkers > 0) return t('chatActiveWorkers', { n: activeWorkers })
    return t('thinking')
  }, [wrappingUp, compacting, runningToolList, streamingText, activeWorkers, t])

  const orbState: OrbState = isRunning || busy ? 'working' : donePulse ? 'done' : 'idle'
  const showCollapsedLive = !copilot.open && isRunning
  const quickPrompts = useMemo(() => quickPromptsFor(copilot.attached), [copilot.attached])

  const composerPlaceholder = copilot.viewSessionId
    ? '当前为只读执行记录，不能直接发消息；点击「返回主对话」向 Orchestrator 提问'
    : !canSend
      ? '当前角色仅可查看，无对话权限'
      : pastedAttachments.length > 0
        ? (isRunning ? '补充引导说明或回车发送附件…' : '补充说明或直接回车发送粘贴附件…')
        : isRunning
          ? '输入中途引导（Steer）纠偏方向…'
          : placeholderForContext(copilot.attached)

  const handleSubmit = () => {
    if (!canSend) return
    if (isRunning) void sendSteer()
    else void sendMessage()
  }

  return (
    <>
      {/* 二次展开全屏时的柔焦背景遮罩 */}
      <AnimatePresence>
        {copilot.open && copilot.fullscreen && (
          <motion.div
            className={styles.backdrop}
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: reduced ? 0.08 : 0.18 }}
            onClick={() => copilot.setFullscreen(false)}
          />
        )}
      </AnimatePresence>

      {/* 单表面形变悬浮窗（Sentinel 底部胶囊向上展开 + 二次全屏工作台） */}
      <div
        ref={rootRef}
        className={styles.root}
        data-open={copilot.open ? 'true' : 'false'}
        data-fullscreen={copilot.open && copilot.fullscreen ? 'true' : 'false'}
      >
        <div
          className={styles.surface}
          data-open={copilot.open ? 'true' : 'false'}
          role={copilot.open ? 'dialog' : undefined}
          aria-label={t('copilotTitle')}
        >
          {/* 向上生长的对话主面板 */}
          <AnimatePresence initial={false}>
            {copilot.open && (
              <motion.div
                key="copilot-panel"
                className={styles.panelReveal}
                initial={reduced ? { opacity: 0 } : { height: 0, opacity: 0 }}
                animate={{ height: copilot.fullscreen ? '100%' : 'auto', opacity: 1 }}
                exit={reduced ? { opacity: 0 } : { height: 0, opacity: 0 }}
                transition={
                  reduced
                    ? { duration: 0.12 }
                    : {
                        height: { type: 'spring', stiffness: 380, damping: 34, mass: 0.9 },
                        opacity: { duration: 0.16, ease: [0.16, 1, 0.3, 1] },
                      }
                }
              >
                <div className={styles.panelInner}>
                  {/* 紧致顶栏：星标 + 标题 + 模型/流式态 + 极简 28px 操作按钮 */}
                  <header className={styles.panelHeader}>
                    <div className={styles.headerLeft}>
                      <span className={styles.headerOrb} aria-hidden="true">
                        <FourPointStar size={14} />
                      </span>
                      <span className={styles.headerTitle}>{t('copilotTitle')}</span>
                      {isRunning ? (
                        <span className={`${styles.shimmerText} ${styles.headerStatus}`}>
                          {liveStatusText}
                        </span>
                      ) : (
                        <span className={styles.headerBadge} title={`模型：${session?.model || activeModel}`}>
                          {copilot.viewSessionId ? '只读执行记录' : 'Orchestrator'}
                        </span>
                      )}
                    </div>

                    <div className={styles.headerActions}>
                      {copilot.viewSessionId && (
                        <button
                          type="button"
                          className={styles.backPillBtn}
                          onClick={copilot.clearViewSession}
                        >
                          <ArrowLeftOutlined style={{ fontSize: 10 }} />
                          <span>{t('copilotBackToMain')}</span>
                        </button>
                      )}
                      {canChat && !copilot.viewSessionId && rows.length > 0 && (
                        <button
                          type="button"
                          className={styles.iconBtn}
                          title={t('copilotNewThread')}
                          aria-label={t('copilotNewThread')}
                          disabled={isRunning || resetting}
                          onClick={() => void handleReset()}
                        >
                          <ReloadOutlined spin={resetting} style={{ fontSize: 13 }} />
                        </button>
                      )}
                      <button
                        type="button"
                        className={styles.iconBtn}
                        title={copilot.fullscreen ? t('copilotFullscreenExit') : t('copilotFullscreenEnter')}
                        aria-label={copilot.fullscreen ? t('copilotFullscreenExit') : t('copilotFullscreenEnter')}
                        onClick={copilot.toggleFullscreen}
                      >
                        {copilot.fullscreen
                          ? <FullscreenExitOutlined style={{ fontSize: 13.5 }} />
                          : <FullscreenOutlined style={{ fontSize: 13.5 }} />}
                      </button>
                      <button
                        type="button"
                        className={styles.iconBtn}
                        title="收起悬浮窗 (Esc)"
                        aria-label="收起悬浮窗"
                        onClick={() => {
                          if (copilot.fullscreen) copilot.setFullscreen(false)
                          copilot.closeCopilot()
                        }}
                      >
                        <DownOutlined style={{ fontSize: 12.5 }} />
                      </button>
                    </div>
                  </header>

                  {!!session?.subjects?.length && <SubjectsBar subjects={session.subjects} groupId={session.group_id} />}
                  <SessionTaskBoard board={activeBoard} />

                  {/* 消息视口 */}
                  <div ref={logRef} className={styles.messagesViewport}>
                    <div className={styles.messagesInner}>
                      {!group ? (
                        <div className={styles.emptyState}>
                          <div className={styles.emptyHero}>
                            <div className={styles.emptyTitle}>{t('copilotTitle')}</div>
                            <div className={styles.emptySub}>{t('noGroupsHint')}</div>
                          </div>
                        </div>
                      ) : (copilot.viewSessionId && viewedQuery.isPending) ? (
                        <Flex justify="center" align="center" style={{ flex: 1, padding: 40 }}><Spin /></Flex>
                      ) : ((copilot.viewSessionId && viewedQuery.isError) || (!copilot.viewSessionId && activeQuery.isError)) ? (
                        <div className={styles.errorBanner} style={{ margin: '16px 0' }}>
                          <span>{errText(copilot.viewSessionId ? viewedQuery.error : activeQuery.error, t)}</span>
                        </div>
                      ) : rows.length === 0 && !isRunning ? (
                        <div className={styles.emptyState}>
                          <div className={styles.emptyHero}>
                            <div className={styles.emptyTitle}>
                              {copilot.attached
                                ? '已准备就绪，发送提问时自动带入当前页面上下文'
                                : '围绕当前资产组安全态势随时提问'}
                            </div>
                            <div className={styles.emptySub}>
                              {copilot.attached
                                ? '由 Orchestrator 统一理解你的意图并按需调度后台研判/深度增强会话：可只读追问依据、补充线下核验修订结论，或发起延续排查。'
                                : '进入任意安全事件、资产、运维待办或总控问题详情时将自动激活环境上下文，也可直接检索全组告警与主机。'}
                            </div>
                          </div>
                          {canSend && (
                            <div className={styles.quickPrompts}>
                              {quickPrompts.map(q => (
                                <button
                                  key={q}
                                  type="button"
                                  className={styles.quickPromptBtn}
                                  disabled={busy}
                                  title="点击填入输入框，可编辑后再发送"
                                  onClick={() => {
                                    copilot.setDraft(q)
                                    requestAnimationFrame(() => {
                                      const el = textareaRef.current
                                      if (!el) return
                                      el.focus()
                                      el.setSelectionRange(q.length, q.length)
                                    })
                                  }}
                                >
                                  <span>{q}</span>
                                  <EditOutlined className={styles.quickPromptArrow} style={{ fontSize: 11.5 }} />
                                </button>
                              ))}
                            </div>
                          )}
                          {(error || (session?.status === 'failed' && session.error)) && (
                            <div className={styles.errorBanner}>
                              <span>{error || session?.error}</span>
                              {error && (
                                <button
                                  type="button"
                                  className={styles.attachChipRemove}
                                  aria-label={t('copilotDismissError')}
                                  onClick={() => setError(null)}
                                >
                                  <CloseOutlined style={{ fontSize: 10 }} />
                                </button>
                              )}
                            </div>
                          )}
                        </div>
                      ) : (
                        <>
                          <ChatConversation rows={rows} hosts={hosts} sessionId={sessionId} />
                          {isRunning && streamingText && (
                            <div className={styles.streamingWrap}>
                              <Markdown text={streamingText} />
                              <span className={styles.streamCursor} aria-hidden="true" />
                            </div>
                          )}
                          {isRunning && (
                            <div className={styles.liveStatusRow}>
                              <span className={styles.shimmerText}>{liveStatusText}</span>
                              {runningToolList.map(([ref, info]) => (
                                <span key={ref} className={styles.runningToolPill}>
                                  <LoadingOutlined style={{ fontSize: 10 }} />
                                  <span>{info.summary || info.name}</span>
                                </span>
                              ))}
                            </div>
                          )}
                          {pendingInteractions.map(inter => (
                            <InlineInteractionCard
                              key={inter.interactionId}
                              sessionId={sessionId}
                              interaction={inter}
                              canAnswer={canSend || isSessionGroupAdmin}
                              onResolved={id => setPendingInteractions(prev => prev.filter(x => x.interactionId !== id))}
                            />
                          ))}
                          {pendingApprovals.length > 0 && (
                            <InlineApprovals
                              rows={pendingApprovals}
                              hosts={hosts}
                              onDecided={() => void client.invalidateQueries({ queryKey: ['approvals', session?.group_id] })}
                            />
                          )}
                          {(error || (session?.status === 'failed' && session.error)) && (
                            <div className={styles.errorBanner}>
                              <span>{error || session?.error}</span>
                              {error && (
                                <button
                                  type="button"
                                  className={styles.attachChipRemove}
                                  aria-label={t('copilotDismissError')}
                                  onClick={() => setError(null)}
                                >
                                  <CloseOutlined style={{ fontSize: 10 }} />
                                </button>
                              )}
                            </div>
                          )}
                        </>
                      )}
                    </div>
                  </div>
                </div>
              </motion.div>
            )}
          </AnimatePresence>

          {/* 长文本自动折叠粘贴附件托盘 */}
          {canSend && !copilot.viewSessionId && pastedAttachments.length > 0 && (
            <div className={styles.pasteTray}>
              <div className={styles.pasteChipRow}>
                {pastedAttachments.map(att => {
                  const isPreview = previewPasteId === att.id
                  return (
                    <span key={att.id} className={styles.pasteChip} data-active={isPreview ? 'true' : undefined}>
                      <button
                        type="button"
                        className={styles.pasteChipMain}
                        title="点击预览或收起粘贴原文"
                        onClick={() => setPreviewPasteId(prev => (prev === att.id ? null : att.id))}
                      >
                        <FileTextOutlined style={{ fontSize: 11 }} />
                        <span className={styles.pasteChipTitle}>{att.title}</span>
                        <span className={styles.pasteChipMeta}>{att.lineCount}行 · {formatCharCount(att.charCount)}</span>
                      </button>
                      <button
                        type="button"
                        className={styles.attachChipRemove}
                        aria-label={`移除粘贴附件 ${att.title}`}
                        onClick={() => {
                          setPastedAttachments(prev => prev.filter(x => x.id !== att.id))
                          setPreviewPasteId(prev => (prev === att.id ? null : prev))
                        }}
                      >
                        <CloseOutlined style={{ fontSize: 9.5 }} />
                      </button>
                    </span>
                  )
                })}
              </div>
              {previewPasteId && (() => {
                const target = pastedAttachments.find(x => x.id === previewPasteId)
                return target ? <pre className={styles.pastePreviewBox}>{target.content}</pre> : null
              })()}
            </div>
          )}

          {/* 持久化底部胶囊输入栏（收起 / 悬浮展开 / 全屏 始终锚定不抖动） */}
          <div className={styles.composerWrap}>
            <form
              className={styles.composerBar}
              onSubmit={e => {
                e.preventDefault()
                handleSubmit()
              }}
            >
              <CopilotOrb
                state={orbState}
                reduced={reduced}
                title={copilot.open ? '收起 AI Copilot' : isRunning ? '运行中 — 点击展开查看进度' : '展开 AI Copilot'}
                ariaLabel={copilot.open ? '收起 AI Copilot' : 'AI Copilot'}
                ariaExpanded={copilot.open}
                onClick={() => {
                  if (copilot.open) {
                    if (copilot.fullscreen) copilot.setFullscreen(false)
                    copilot.closeCopilot()
                  } else {
                    copilot.openCopilot()
                  }
                }}
              />

              <div className={styles.inputSlot}>
                {showCollapsedLive ? (
                  <button
                    type="button"
                    className={styles.collapsedLiveBtn}
                    title="点击展开查看实时排查进度"
                    onClick={() => copilot.openCopilot()}
                  >
                    <span className={styles.shimmerText}>{liveStatusText}</span>
                  </button>
                ) : (
                  <textarea
                    ref={textareaRef}
                    rows={1}
                    className={styles.composerInput}
                    value={copilot.draft}
                    disabled={!canSend && copilot.open}
                    onClick={() => { if (!copilot.open) copilot.openCopilot() }}
                    onFocus={() => { if (!copilot.open) copilot.openCopilot() }}
                    onPaste={handlePaste}
                    onChange={e => copilot.setDraft(e.target.value)}
                    onKeyDown={e => {
                      if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
                        e.preventDefault()
                        handleSubmit()
                      } else if (e.key === 'Escape' && !copilot.open) {
                        e.currentTarget.blur()
                      }
                    }}
                    placeholder={composerPlaceholder}
                    aria-label={composerPlaceholder}
                  />
                )}
              </div>

              {/* 内联上下文附着胶囊（支持一键取消 / 恢复关联） */}
              <AnimatePresence initial={false}>
                {copilot.attached && !copilot.viewSessionId ? (
                  <motion.span
                    key="attach-chip"
                    className={styles.attachChip}
                    initial={reduced ? { opacity: 0 } : { opacity: 0, scale: 0.94 }}
                    animate={{ opacity: 1, scale: 1 }}
                    exit={reduced ? { opacity: 0 } : { opacity: 0, scale: 0.94 }}
                    transition={{ duration: 0.14 }}
                    title={`当前焦点：${formatChipLabel(copilot.attached)}（首次提问懒注入一次，不重复消耗缓存）`}
                  >
                    <PaperClipOutlined style={{ fontSize: 10.5 }} />
                    <span className={styles.attachChipLabel}>{formatChipLabel(copilot.attached)}</span>
                    <button
                      type="button"
                      className={styles.attachChipRemove}
                      aria-label={t('copilotDetach')}
                      onClick={copilot.detachContext}
                    >
                      <CloseOutlined style={{ fontSize: 9.5 }} />
                    </button>
                  </motion.span>
                ) : copilot.pageContext && !copilot.viewSessionId ? (
                  <motion.button
                    key="reattach"
                    type="button"
                    className={styles.reattachBtn}
                    initial={{ opacity: 0 }}
                    animate={{ opacity: 1 }}
                    exit={{ opacity: 0 }}
                    transition={{ duration: 0.12 }}
                    onClick={copilot.reattachContext}
                  >
                    <PaperClipOutlined style={{ fontSize: 10 }} />
                    <span>关联</span>
                  </motion.button>
                ) : null}
              </AnimatePresence>

              {/* 圆形单色高对比发送 / 停止钮（仅会话发起人可停止，只读观察态严禁误停后台任务） */}
              {isRunning && !hasComposerInput && canSend ? (
                <button
                  type="button"
                  className={`${styles.sendBtn} ${styles.sendBtnStop}`}
                  title={t('stop')}
                  aria-label={t('stop')}
                  onClick={() => void handleStop()}
                >
                  <svg width="11" height="11" viewBox="0 0 12 12" fill="currentColor" aria-hidden="true">
                    <rect x="1.5" y="1.5" width="9" height="9" rx="2" />
                  </svg>
                </button>
              ) : (
                <button
                  type="submit"
                  className={`${styles.sendBtn} ${hasComposerInput && canSend ? styles.sendBtnReady : ''}`}
                  disabled={!hasComposerInput || !canSend || busy || steering}
                  title={isRunning ? t('steerSend') : t('send')}
                  aria-label={isRunning ? t('steerSend') : t('send')}
                >
                  {busy || steering ? <LoadingOutlined style={{ fontSize: 13 }} /> : <ArrowUpOutlined style={{ fontSize: 13.5 }} />}
                </button>
              )}
            </form>
          </div>
        </div>
      </div>
    </>
  )
}
