import {
  CheckCircleFilled,
  CloseCircleFilled,
  LoadingOutlined,
  SubnodeOutlined,
} from '@ant-design/icons'
import { useQueryClient } from '@tanstack/react-query'
import { AnimatePresence, motion, useReducedMotion } from 'motion/react'
import { useEffect, useId, useMemo, useRef, useState } from 'react'
import { useNavigate } from 'react-router'
import {
  fetchLiveAgents,
  subscribeGlobalAIEvents,
  type LiveAgentsSnapshot,
  type TelemetryRun,
} from '../api'
import {
  buildTelemetrySegments,
  formatClock,
  isScheduledTaskRun,
  publishLiveAgentsSnapshot,
  publishLiveConnection,
  resetLiveAgents,
  shortModel,
  useLiveAgentsSnapshot,
  useLiveConnection,
} from '../app/liveAgents'
import { useI18n } from '../i18n'
import styles from './LiveAgentBar.module.css'

function CpuGlyph({ size = 12 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <rect x="6" y="6" width="12" height="12" rx="2" />
      <rect x="9.5" y="9.5" width="5" height="5" rx="0.8" />
      <path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4" />
    </svg>
  )
}

export function LiveAgentBar() {
  const { t } = useI18n()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const reduced = useReducedMotion() ?? false
  const panelId = useId()
  const rootRef = useRef<HTMLDivElement>(null)

  const snap = useLiveAgentsSnapshot()
  const sseState = useLiveConnection()
  const [open, setOpen] = useState(false)
  const [nowMs, setNowMs] = useState(() => Date.now())

  useEffect(() => {
    let active = true
    let sseReceived = false
    const applySnapshot = (next: LiveAgentsSnapshot, fromSSE: boolean) => {
      if (fromSSE) sseReceived = true
      // 仅阻止晚到的首屏 HTTP 快照覆盖已到达的实时 SSE 帧；SSE 重连/服务端重启后的新帧一律权威生效
      if (!fromSSE && sseReceived) return
      publishLiveAgentsSnapshot(next)
    }
    void fetchLiveAgents()
      .then(data => { if (active && data) applySnapshot(data, false) })
      .catch(() => {})

    const stop = subscribeGlobalAIEvents({
      onAgentsUpdate: next => {
        if (active && next) applySnapshot(next, true)
      },
      onIncidentUpdated: data => {
        const id = typeof data.incidentId === 'string' ? data.incidentId : undefined
        void queryClient.invalidateQueries({ queryKey: ['incidents'] })
        void queryClient.invalidateQueries({ queryKey: ['stats'] })
        if (id) {
          void queryClient.invalidateQueries({ queryKey: ['incident', id] })
          void queryClient.invalidateQueries({ queryKey: ['incident-trace', id] })
          void queryClient.invalidateQueries({ queryKey: ['incident-revisions', id] })
        }
      },
      onVerdictRevised: data => {
        const id = typeof data.incidentId === 'string' ? data.incidentId : undefined
        void queryClient.invalidateQueries({ queryKey: ['incidents'] })
        if (id) {
          void queryClient.invalidateQueries({ queryKey: ['incident', id] })
          void queryClient.invalidateQueries({ queryKey: ['incident-trace', id] })
          void queryClient.invalidateQueries({ queryKey: ['incident-revisions', id] })
        }
      },
      onQuestionOpened: () => {
        void queryClient.invalidateQueries({ queryKey: ['questions'] })
      },
      onStateChange: st => { if (active) publishLiveConnection(st) },
    })

    return () => {
      active = false
      stop()
      resetLiveAgents()
    }
  }, [queryClient])

  useEffect(() => {
    if (snap.activeCount === 0) return
    setNowMs(Date.now())
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [snap.activeCount])

  useEffect(() => {
    if (!open) return
    const onPointerDown = (ev: PointerEvent) => {
      if (!rootRef.current?.contains(ev.target as Node)) setOpen(false)
    }
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') {
        ev.stopPropagation()
        setOpen(false)
      }
    }
    document.addEventListener('pointerdown', onPointerDown)
    document.addEventListener('keydown', onKeyDown)
    return () => {
      document.removeEventListener('pointerdown', onPointerDown)
      document.removeEventListener('keydown', onKeyDown)
    }
  }, [open])

  const working = snap.activeCount > 0
  // 定时任务不在顶栏胶囊展开详情（详情展示在「定时任务」页各自卡片中），这里仅汇总运行个数
  const taskRuns = useMemo(() => snap.runs.filter(isScheduledTaskRun), [snap.runs])
  const otherRuns = useMemo(() => snap.runs.filter(r => !isScheduledTaskRun(r)), [snap.runs])
  const primary: TelemetryRun | undefined = otherRuns[0]
  const primaryProg = useMemo(() => (primary ? buildTelemetrySegments(primary) : null), [primary])
  const solarisLabel = snap.solarisVersion ? `Solaris ${snap.solarisVersion}` : 'Solaris'

  const jumpToRun = (run: TelemetryRun) => {
    setOpen(false)
    if (run.entityKind === 'incident' && run.entityId) {
      navigate(`/incidents/${run.entityId}?tab=trace`)
    } else if (run.entityKind === 'session' && run.entityId) {
      window.dispatchEvent(new CustomEvent('openxdr:open-copilot', { detail: { sessionId: run.entityId } }))
    }
  }

  return (
    <div ref={rootRef} className={styles.anchor}>
      <button
        type="button"
        className={styles.pill}
        data-open={open ? 'true' : 'false'}
        data-working={working ? 'true' : 'false'}
        aria-expanded={open}
        aria-controls={panelId}
        title={sseState === 'live' ? t('aiLiveConnected') : t('aiLiveReconnecting')}
        onClick={() => setOpen(o => !o)}
      >
        <span className={styles.orb} data-working={working ? 'true' : 'false'} aria-hidden="true">
          <svg className={styles.orbRing} viewBox="0 0 24 24" fill="none">
            <circle className={styles.orbTrack} cx="12" cy="12" r="10.2" />
            {working && (
              <g className={styles.orbSpinner}>
                <circle className={styles.orbArc} cx="12" cy="12" r="10.2" pathLength={100} strokeDasharray="30 70" />
              </g>
            )}
          </svg>
          <span className={styles.orbGlyph}>
            <CpuGlyph size={12} />
          </span>
        </span>

        {working && primary ? (
          <span className={styles.pillText}>
            <span className={styles.pillLead}>{t('aiLiveActive', { n: snap.activeCount })}</span>
            <span className={styles.pillSep}>·</span>
            <span className={styles.pillFocus}>{primary.activeHeadline || primary.stageLabel || primary.title}</span>
            {primaryProg && <span className={styles.pillRatio}>{primaryProg.done}/{primaryProg.total}</span>}
            <span className={styles.pillTimer}>{formatClock(primary.startedAt, nowMs)}</span>
            {sseState !== 'live' && <span className={styles.connDot} data-state="reconnecting" />}
          </span>
        ) : working && taskRuns.length > 0 ? (
          <span className={styles.pillText}>
            <span className={styles.pillLead}>{t('aiLiveTasksRunning', { n: taskRuns.length })}</span>
            {sseState !== 'live' && <span className={styles.connDot} data-state="reconnecting" />}
          </span>
        ) : (
          <span className={styles.pillIdleWrap}>
            <span className={styles.pillSolaris}>{solarisLabel}</span>
            <span className={styles.pillSep} aria-hidden="true">·</span>
            <span className={styles.pillIdleSub}>{t('aiLiveIdle')}</span>
            <span className={styles.connDot} data-state={sseState === 'live' ? 'live' : 'reconnecting'} />
          </span>
        )}
      </button>

      <AnimatePresence>
        {open && (
          <motion.div
            id={panelId}
            className={styles.popover}
            role="dialog"
            aria-label={t('aiLivePopoverTitle')}
            initial={reduced ? { opacity: 0 } : { opacity: 0, y: -6, scale: 0.98 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={reduced ? { opacity: 0 } : { opacity: 0, y: -4, scale: 0.98 }}
            transition={{ duration: reduced ? 0.08 : 0.16, ease: [0.16, 1, 0.3, 1] }}
          >
            <div className={styles.popHeader}>
              <div className={styles.popTitleGroup}>
                <span className={styles.popTitle}>{t('aiLivePopoverTitle')}</span>
                <span className={styles.popStatusPill} data-active={working ? 'true' : 'false'}>
                  <span className={styles.connDot} data-state={sseState === 'live' ? 'live' : 'reconnecting'} />
                  <span>{working ? t('aiLiveActive', { n: snap.activeCount }) : t('aiLiveIdle')}</span>
                </span>
              </div>
              <span className={styles.popEngineTag}>{solarisLabel}</span>
            </div>

            <div className={styles.popBody}>
              {snap.runs.length === 0 ? (
                <div className={styles.popEmpty}>
                  <span className={styles.popEmptyTitle}>{t('aiLiveEmpty')}</span>
                  <span className={styles.popEmptySub}>{t('aiLiveEmptyHint')}</span>
                </div>
              ) : (
                <>
                  {taskRuns.length > 0 && (
                    <div className={styles.taskSummaryCard}>
                      <div className={styles.taskSummaryLeft}>
                        <span className={styles.stagePill}>{t('aiLiveTaskTag')}</span>
                        <span className={styles.taskSummaryText}>{t('aiLiveTasksRunning', { n: taskRuns.length })}</span>
                      </div>
                      <button
                        type="button"
                        className={styles.jumpBtn}
                        onClick={() => {
                          setOpen(false)
                          navigate('/tasks')
                        }}
                      >
                        <span>{t('aiLiveViewTasks')}</span>
                        <span aria-hidden="true">↗</span>
                      </button>
                    </div>
                  )}

                  {otherRuns.map(run => {
                    const prog = buildTelemetrySegments(run)
                    const lastSteps = (run.steps ?? []).slice(-3)
                    const model = shortModel(run.model)
                    return (
                      <div key={run.sessionId} className={styles.runCard}>
                        <div className={styles.runTop}>
                          <div className={styles.runTopLeft}>
                            <span className={styles.stagePill} data-tone={run.stage === 'enrichment' ? 'enrichment' : 'default'}>
                              {run.stageLabel}
                            </span>
                            <span className={styles.runTitle} title={run.title}>{run.title}</span>
                          </div>
                          <span className={styles.runTimer}>{formatClock(run.startedAt, nowMs)}</span>
                        </div>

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

                        <div className={styles.runMetaRow}>
                          <span className={styles.runActivity}>{run.activeHeadline || run.phase}</span>
                          {model && <span className={styles.modelChip}>{model}</span>}
                        </div>

                        {!!run.activeChildren?.length && (
                          <div className={styles.subAgentRow}>
                            <span className={styles.subAgentChip}>
                              <SubnodeOutlined style={{ fontSize: 11 }} />
                              <span>{t('aiLiveSubagents', { n: run.activeChildren.length })}</span>
                            </span>
                            {run.activeChildren.map(ch => (
                              <span key={ch.conversationId} className={styles.subAgentChip}>
                                {t('aiLiveChildActivity', { name: ch.displayName, activity: ch.activeHeadline || ch.phase })}
                              </span>
                            ))}
                          </div>
                        )}

                        {lastSteps.length > 0 && (
                          <div className={styles.stepList}>
                            {lastSteps.map(st => (
                              <div key={st.id} className={styles.stepRow}>
                                {st.status === 'running' ? (
                                  <LoadingOutlined style={{ color: 'var(--ant-color-primary)', fontSize: 11 }} />
                                ) : st.status === 'failed' ? (
                                  <CloseCircleFilled style={{ color: 'var(--ant-color-error)', fontSize: 11 }} />
                                ) : (
                                  <CheckCircleFilled style={{ color: 'var(--ant-color-success)', fontSize: 11 }} />
                                )}
                                <span className={styles.stepLabel}>{st.label}</span>
                              </div>
                            ))}
                          </div>
                        )}

                        {run.entityId && (run.entityKind === 'incident' || run.entityKind === 'session') && (
                          <div className={styles.runFoot}>
                            <button type="button" data-copilot-trigger className={styles.jumpBtn} onClick={() => jumpToRun(run)}>
                              <span>{run.entityKind === 'incident' ? t('aiLiveJumpTrace') : t('aiLiveViewSession')}</span>
                              <span aria-hidden="true">↗</span>
                            </button>
                          </div>
                        )}
                      </div>
                    )
                  })}
                </>
              )}
            </div>
            <div className={styles.popFooter}>
              <span>
                {working && primary && primaryProg
                  ? `${solarisLabel} · ${t('workerProgressRatio', { done: primaryProg.done, total: primaryProg.total })}`
                  : working && taskRuns.length > 0
                    ? `${solarisLabel} · ${t('aiLiveTasksRunning', { n: taskRuns.length })}`
                    : `${solarisLabel} · ${sseState === 'live' ? t('aiLiveConnected') : t('aiLiveReconnecting')}`}
              </span>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  )
}
