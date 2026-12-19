import {
  CheckCircleFilled,
  CloseCircleFilled,
  DownOutlined,
  ExportOutlined,
  FilePdfOutlined,
  FileTextOutlined,
  LoadingOutlined,
  PaperClipOutlined,
} from '@ant-design/icons'
import { App, Button, Drawer, Space, Typography } from 'antd'
import { memo, useEffect, useState } from 'react'
import { downloadAgentPdf, reportHtmlUrl, type AgentReport, type ContentPart, type PiMessage } from '../api'
import { useI18n } from '../i18n'
import { ArtifactDrawer } from './ArtifactDrawer'
import { Markdown } from './LazyMarkdown'
import { errText, fmtTime } from './format'
import styles from './ChatConversation.module.css'

export interface ChatRow { message: PiMessage; at?: string; seq?: number }

type ToolCallPart = Extract<ContentPart, { type: 'toolCall' }>
type ToolResult = Extract<PiMessage, { role: 'toolResult' }>

export function textOf(c: string | ContentPart[] | null | undefined): string {
  if (!c) return ''
  if (typeof c === 'string') return c
  if (!Array.isArray(c)) return ''
  return c.filter((p): p is Extract<ContentPart, { type: 'text' }> => p?.type === 'text').map(p => p.text).join('\n')
}

function reportIdOf(r?: ToolResult) {
  try {
    return (JSON.parse(textOf(r?.content ?? '')) as { reportId?: string }).reportId
  } catch {
    return undefined
  }
}

function artifactRefOf(result?: ToolResult): string | null {
  if (!result) return null
  const raw = textOf(result.content).trim()
  if (!raw) return null
  try {
    const obj = JSON.parse(raw) as Record<string, unknown>
    for (const k of ['artifact_ref', 'artifactRef', 'output_artifact_ref']) {
      if (typeof obj[k] === 'string' && obj[k]) return obj[k] as string
    }
  } catch { /* 非 JSON 输出忽略 */ }
  const m = raw.match(/\b(art_[a-zA-Z0-9_-]{6,})\b/)
  return m?.[1] ?? null
}

function ReportDrawer({ call, result, onClose }: { call: ToolCallPart | null; result?: ToolResult; onClose: () => void }) {
  const { t } = useI18n()
  const { message } = App.useApp()
  const id = reportIdOf(result)
  const args = call?.arguments ?? {}
  const title = String(args.title ?? '')
  return (
    <Drawer size={760} open={!!call} title={title} onClose={onClose}
      extra={id && (
        <Space>
          <Button icon={<ExportOutlined />} onClick={() => window.open(reportHtmlUrl(id), '_blank', 'noopener')}>HTML</Button>
          <Button icon={<FilePdfOutlined />} onClick={() => downloadAgentPdf({ id, title } as AgentReport).catch(e => message.error(errText(e, t)))}>PDF</Button>
        </Space>
      )}>
      {call && <Markdown text={String(args.markdown ?? '')} />}
    </Drawer>
  )
}

function toolDisplayLabel(c: ToolCallPart, hosts: Record<string, string>, t: ReturnType<typeof useI18n>['t']): string {
  const args = c.arguments ?? {}
  const host = String(args.host ?? '')
  switch (c.name) {
    case 'exec':
      return t('toolExec', { host: hosts[host] ?? host })
    case 'report':
      return t('toolReport', { title: String(args.title ?? '') })
    case 'query':
      return t('toolQuery')
    case 'sandbox_exec':
      return t('toolSandboxExec')
    case 'ask_user':
      return t('toolAskUser')
    case 'task_board':
      return t('toolTaskBoard')
    case 'conversation_spawn':
      return t('toolDelegateSpawn')
    case 'conversation_observe':
      return t('toolDelegateObserve')
    case 'recall_context':
      return t('toolRecallContext')
    case 'search_tools':
      return t('toolSearchTools')
    case 'search_skills':
      return t('toolSearchSkills')
    case 'load_skill':
      return t('toolLoadSkill')
    case 'read_artifact':
      return t('toolReadArtifact')
    case 'ask_controller':
      return t('toolAskController')
    case 'inspect_entity_sessions':
      return t('toolInspectSessions')
    case 'dispatch_entity_session':
      if (args.mode === 'probe') return t('toolProbeSession')
      if (args.mode === 'followup') return t('toolFollowUpSession')
      if (args.mode === 'fork_explore') return t('toolForkSession')
      return t('toolDispatchSession')
    case 'track':
      return t(
        args.status === 'resolved'
          ? 'toolTrackResolved'
          : args.status === 'withdrawn'
            ? 'toolTrackWithdrawn'
            : 'toolTrackOpen',
        { title: String(args.title ?? ''), host: hosts[host] ?? host },
      )
    default:
      return t('toolCall', { name: c.name })
  }
}

function ExecChain({ calls, results, hosts, sessionId, onPreview, onOpenArtifact }: {
  calls: ToolCallPart[]
  results: Map<string, ToolResult>
  hosts: Record<string, string>
  sessionId?: string
  onPreview: (c: ToolCallPart) => void
  onOpenArtifact: (ref: string) => void
}) {
  const { t } = useI18n()
  const done = calls.filter(c => results.has(c.id)).length
  const running = done < calls.length
  const failed = calls.some(c => results.get(c.id)?.isError)
  // 完成后默认自动收起，让文字结论成为主角；运行中或出错时默认展开，仍允许用户手动覆盖
  const [userExpanded, setUserExpanded] = useState<boolean | null>(null)
  const [openStepIds, setOpenStepIds] = useState<Record<string, boolean>>({})
  const [showAll, setShowAll] = useState(false)

  const open = userExpanded ?? (running || failed)
  const FOLD = 6
  const hidden = showAll ? 0 : Math.max(0, calls.length - FOLD)

  const lastActive = calls[calls.length - 1]
  const headline = running && lastActive
    ? toolDisplayLabel(lastActive, hosts, t)
    : t('execChain', { done, n: calls.length })

  return (
    <div className={styles.toolGroup}>
      <button
        type="button"
        className={styles.toolGroupHead}
        aria-expanded={open}
        onClick={() => setUserExpanded(!open)}
      >
        <span className={styles.toolGroupLeft}>
          <span className={`${styles.toolIcon} ${running ? styles.toolIconRunning : failed ? styles.toolIconError : styles.toolIconDone}`}>
            {running ? <LoadingOutlined /> : failed ? <CloseCircleFilled /> : <CheckCircleFilled />}
          </span>
          <span className={styles.toolGroupTitle}>{headline}</span>
        </span>
        <Space size={6} style={{ flexShrink: 0 }}>
          <span className={styles.toolGroupMeta}>{done}/{calls.length}</span>
          <DownOutlined className={styles.toolGroupChevron} data-open={open ? 'true' : undefined} />
        </Space>
      </button>

      {open && (
        <div className={styles.toolList} role="list">
          {hidden > 0 && (
            <button type="button" className={styles.showMoreBtn} onClick={() => setShowAll(true)}>
              {t('showEarlierSteps', { n: hidden })}
            </button>
          )}
          {calls.slice(hidden).map(c => {
            const r = results.get(c.id)
            const artRef = sessionId ? artifactRefOf(r) : null
            const title = toolDisplayLabel(c, hosts, t)
            const stepOpen = openStepIds[c.id] ?? !!r?.isError
            const toggle = () => setOpenStepIds(prev => ({ ...prev, [c.id]: !(prev[c.id] ?? !!r?.isError) }))
            const args = c.arguments ?? {}
            const previewArg = c.name === 'exec' || c.name === 'sandbox_exec'
              ? String(args.cmd ?? args.command ?? '')
              : c.name === 'query'
                ? String(args.sql ?? '')
                : ''
            return (
              <div key={c.id} className={styles.toolItem} role="listitem">
                <button type="button" className={styles.toolItemHead} onClick={toggle} aria-expanded={stepOpen}>
                  <span className={`${styles.toolIcon} ${!r ? styles.toolIconRunning : r.isError ? styles.toolIconError : styles.toolIconDone}`}>
                    {!r ? <LoadingOutlined /> : r.isError ? <CloseCircleFilled /> : <CheckCircleFilled />}
                  </span>
                  <span className={styles.toolNameBadge}>{c.name}</span>
                  <span className={styles.toolSummary}>{title}</span>
                  {!r && <span className={styles.toolStatusText}>{t(c.name === 'exec' ? 'stepWaitingExec' : 'stepRunning')}</span>}
                </button>

                {stepOpen && (
                  <div className={styles.toolDetail}>
                    {previewArg ? (
                      <pre className={styles.toolCode}>{previewArg}</pre>
                    ) : Object.keys(args).length > 0 ? (
                      <pre className={styles.toolCode}>{JSON.stringify(args, null, 2)}</pre>
                    ) : null}

                    {r && c.name !== 'report' && (
                      <pre className={styles.toolCode}>{textOf(r.content) || t('emptyOutput')}</pre>
                    )}

                    {(c.name === 'report' || artRef) && (
                      <div className={styles.toolActions}>
                        {c.name === 'report' && (
                          <Button size="small" icon={<FileTextOutlined />} onClick={() => onPreview(c)}>
                            {t('previewReport')}
                          </Button>
                        )}
                        {artRef && (
                          <Button size="small" icon={<FileTextOutlined />} onClick={() => onOpenArtifact(artRef)}>
                            {t('viewArtifact')}
                          </Button>
                        )}
                      </div>
                    )}
                  </div>
                )}
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}

// 解析 Copilot 懒注入的上下文前缀，前端气泡仅以轻量标签提示，避免原始上下文元数据刷屏
function splitUserPrompt(raw: string, t: ReturnType<typeof useI18n>['t']): { contextLabel?: string; body: string } {
  const ctxMarker = '\n\n【用户问题】\n'
  if (raw.startsWith('[Attached XDR Context · ')) {
    const endHeader = raw.indexOf(']')
    const idx = raw.indexOf(ctxMarker)
    if (endHeader > 0 && idx > endHeader) {
      return {
        contextLabel: raw.slice('[Attached XDR Context · '.length, endHeader).trim(),
        body: raw.slice(idx + ctxMarker.length),
      }
    }
  }
  const forkMarker = '\n\n【延续排查任务】\n'
  if (raw.startsWith('[已继承原研判会话交接摘要')) {
    const idx = raw.indexOf(forkMarker)
    if (idx > 0) {
      return {
        contextLabel: t('copilotInherited'),
        body: raw.slice(idx + forkMarker.length),
      }
    }
  }
  return { body: raw }
}

// Sentinel 风格高密度对话流：右侧克制用户胶囊 + 左侧无边框正文 Markdown + 紧致可折叠工具轨迹
export const ChatConversation = memo(function ChatConversation({ rows, hosts, sessionId }: { rows: ChatRow[]; hosts: Record<string, string>; sessionId?: string }) {
  const { t } = useI18n()
  const [preview, setPreview] = useState<ToolCallPart | null>(null)
  const [artifactRef, setArtifactRef] = useState<string | null>(null)
  useEffect(() => {
    setPreview(null)
    setArtifactRef(null)
  }, [sessionId])
  const results = new Map<string, ToolResult>()
  for (const { message } of rows) if (message.role === 'toolResult') results.set(message.toolCallId, message)

  return (
    <div className={styles.stream}>
      {rows.map(({ message: m, at, seq }) => {
        if (m.role === 'toolResult') return null
        if (m.role === 'user') {
          const rawText = textOf(m.content)
          const parsed = splitUserPrompt(rawText, t)
          return (
            <div key={seq ?? 'pending'} className={styles.userRow}>
              {parsed.contextLabel && (
                <span className={styles.attachTag}>
                  <PaperClipOutlined style={{ fontSize: 10 }} />
                  <span>{t('copilotAttachedLabel')} · {parsed.contextLabel}</span>
                </span>
              )}
              <div className={styles.userBubble}>{parsed.body}</div>
              <div className={`${styles.msgFoot} ${styles.msgFootRight}`}>
                <Typography.Text type="secondary" copyable={{ text: parsed.body, tooltips: [t('copyMessage'), t('copied')] }} />
                {at && <span>{fmtTime(at)}</span>}
              </div>
            </div>
          )
        }
        const parts = Array.isArray(m.content) ? m.content : []
        const texts = parts.filter((p): p is Extract<ContentPart, { type: 'text' }> => p?.type === 'text' && !!p.text)
        const calls = parts.filter((p): p is ToolCallPart => p?.type === 'toolCall')
        if (calls.length === 0 && texts.length === 0 && !m.errorMessage && m.stopReason !== 'length') return null
        const fullText = texts.map(p => p.text).join('\n\n')
        return (
          <div key={seq} className={styles.assistantRow}>
            {calls.length > 0 && (
              <ExecChain
                calls={calls}
                results={results}
                hosts={hosts}
                sessionId={sessionId}
                onPreview={setPreview}
                onOpenArtifact={setArtifactRef}
              />
            )}
            {texts.map((p, j) => (
              <div key={j} className={styles.assistantBody}>
                <Markdown text={p.text} />
              </div>
            ))}
            {m.errorMessage && <div className={styles.noticeBanner}>{m.errorMessage}</div>}
            {m.stopReason === 'length' && <div className={styles.warnBanner}>{t('chatTruncated')}</div>}
            {m.partial && texts.length > 0 && <div className={styles.noticeBanner}>{t('chatAbortedPartial')}</div>}
            {(fullText || at) && (
              <div className={styles.msgFoot}>
                {fullText && <Typography.Text type="secondary" copyable={{ text: fullText, tooltips: [t('copyMessage'), t('copied')] }} />}
                {at && <span>{fmtTime(at)}</span>}
              </div>
            )}
          </div>
        )
      })}
      <ReportDrawer call={preview} result={preview ? results.get(preview.id) : undefined} onClose={() => setPreview(null)} />
      <ArtifactDrawer sessionId={sessionId} artifactRef={artifactRef} onClose={() => setArtifactRef(null)} />
    </div>
  )
})
