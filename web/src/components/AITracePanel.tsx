import {
  CheckCircleOutlined,
  CloseCircleOutlined,
  CodeOutlined,
  FileSearchOutlined,
  LoadingOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
  SubnodeOutlined,
} from '@ant-design/icons'
import { useQuery } from '@tanstack/react-query'
import {
  Alert,
  Badge,
  Button,
  Collapse,
  Empty,
  Modal,
  Progress,
  Skeleton,
  Space,
  Table,
  Tag,
  Typography,
} from 'antd'
import { useRef, useState } from 'react'
import {
  fetchAISessionArtifact,
  fetchIncidentTrace,
  fetchTaskRunTrace,
  type ArtifactReadResult,
  type TraceToolCall,
} from '../api'
import { useI18n } from '../i18n'
import { LoadError } from './LoadError'
import { fmtTime } from './format'
import styles from './AIWorkspaces.module.css'

function fmtDuration(ms?: number): string {
  if (!ms || ms <= 0) return '-'
  if (ms < 1000) return `${ms}ms`
  return `${(ms / 1000).toFixed(1)}s`
}

function fmtTokens(n?: number): string {
  if (!n) return '0'
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`
  return String(n)
}

function statusTag(status: string) {
  switch (status) {
    case 'completed':
    case 'done':
    case 'passed':
      return <Tag color="success" icon={<CheckCircleOutlined />} style={{ margin: 0 }}>{status}</Tag>
    case 'failed':
    case 'blocked':
      return <Tag color="error" icon={<CloseCircleOutlined />} style={{ margin: 0 }}>{status}</Tag>
    case 'running':
    case 'in_progress':
    case 'active':
      return <Tag color="processing" icon={<LoadingOutlined />} style={{ margin: 0 }}>{status}</Tag>
    case 'bounced':
    case 'downgraded':
      return <Tag color="warning" style={{ margin: 0 }}>{status}</Tag>
    default:
      return <Tag style={{ margin: 0 }}>{status}</Tag>
  }
}

export function AITracePanel({ kind, id }: { kind: 'incident' | 'task_run'; id: string }) {
  const { t } = useI18n()
  const [artifactModal, setArtifactModal] = useState<{ open: boolean; loading: boolean; data?: ArtifactReadResult; error?: string }>({
    open: false,
    loading: false,
  })
  const artifactSeq = useRef(0)

  const query = useQuery({
    queryKey: [kind === 'incident' ? 'incident-trace' : 'task-trace', id],
    queryFn: () => (kind === 'incident' ? fetchIncidentTrace(id) : fetchTaskRunTrace(id)),
    refetchInterval: q => (q.state.data?.live ? 3000 : false),
  })

  const openArtifact = async (sessionId: string, ref: string) => {
    const seq = ++artifactSeq.current
    setArtifactModal({ open: true, loading: true })
    try {
      const res = await fetchAISessionArtifact(sessionId, ref, 0, 65536)
      if (seq !== artifactSeq.current) return
      setArtifactModal({ open: true, loading: false, data: res })
    } catch (err) {
      if (seq !== artifactSeq.current) return
      setArtifactModal({ open: true, loading: false, error: err instanceof Error ? err.message : String(err) })
    }
  }

  if (query.isPending) return <Skeleton active paragraph={{ rows: 8 }} />
  if (query.isError) return <LoadError error={query.error} onRetry={() => void query.refetch()} />
  const trace = query.data
  const sessions = trace?.sessions ?? []
  const stages = trace?.stages ?? []
  const taskBoards = trace?.taskBoards ?? []
  const toolCalls = trace?.toolCalls ?? []
  const agents = trace?.timeline?.agents ?? []
  const spans = trace?.timeline?.spans ?? []
  const handoffs = trace?.timeline?.handoffs ?? []

  if (!trace || (!trace.hasTrace && sessions.length === 0)) {
    return (
      <div className={styles.panel}>
        <div className={styles.panelBody}>
          <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t('traceEmpty')} />
        </div>
      </div>
    )
  }

  const cachePct = Math.round((trace.timeline?.cacheHitRate ?? 0) * 100)
  const maxSpanDur = Math.max(1, ...spans.map(s => s.durationMs ?? 0))

  return (
    <div className={styles.stack}>
      {/* 统一遥测条 + 会话溯源 */}
      <div className={styles.panel}>
        <div className={styles.panelHead}>
          <div className={styles.panelHeadLeft}>
            <FileSearchOutlined style={{ color: 'var(--ant-color-text-secondary)' }} />
            <span className={styles.panelTitle}>{t('traceSessionsTitle')}</span>
            {trace.live && <Badge status="processing" text={t('traceLiveBadge')} />}
            {stages.map(st => <span key={st} className={styles.monoPill}>{st}</span>)}
          </div>
          <Button size="small" icon={<ReloadOutlined />} loading={query.isFetching} onClick={() => void query.refetch()}>
            {t('refresh')}
          </Button>
        </div>

        <div className={styles.metricStrip}>
          <div className={styles.metricCell}>
            <span className={styles.metricLabel}>{t('traceTokensTotal')}</span>
            <span className={styles.metricValue}>{fmtTokens(trace.timeline?.totalTokens ?? 0)}</span>
            <span className={styles.metricSub}>
              IN {fmtTokens(trace.timeline?.inputTokens ?? 0)} · OUT {fmtTokens(trace.timeline?.outputTokens ?? 0)}
            </span>
          </div>
          <div className={styles.metricCell}>
            <span className={styles.metricLabel}>{t('traceCacheHit')}</span>
            <span className={styles.metricValue}>{cachePct}%</span>
            <div className={styles.microBarTrack}>
              <div className={styles.microBarFill} style={{ width: `${Math.min(100, cachePct)}%` }} />
            </div>
          </div>
          <div className={styles.metricCell}>
            <span className={styles.metricLabel}>{t('traceAgents')}</span>
            <span className={styles.metricValue}>{agents.length}</span>
            <span className={styles.metricSub}>{t('traceSaved', { n: sessions.length })}</span>
          </div>
          <div className={styles.metricCell}>
            <span className={styles.metricLabel}>{t('traceToolCount')}</span>
            <span className={styles.metricValue}>{toolCalls.length}</span>
            <span className={styles.metricSub}>
              {trace.contextWindow ? `${trace.contextWindow.model || '-'}` : '-'}
            </span>
          </div>
        </div>

        <div className={styles.provenanceBar}>
          {sessions.map(s => (
            <span key={s.sessionId} className={styles.monoPill}>
              <span>{s.stageLabel}</span>
              <span>·</span>
              <span>{s.model || '-'}</span>
              <span>·</span>
              <span>{t('traceTurns', { n: s.turnCount })}</span>
              {s.nodeId && <span>· @{s.nodeId}</span>}
              {s.unavailable && s.reason && <span>({s.reason})</span>}
            </span>
          ))}
        </div>
      </div>

      {/* CompletionGate 出厂证据门控 */}
      {trace.gateAudit && (
        <div
          className={styles.callout}
          data-tone={trace.gateAudit.status === 'passed' ? 'pass' : trace.gateAudit.status === 'downgraded' ? 'warn' : 'info'}
        >
          <div className={styles.calloutHead}>
            <span className={styles.calloutTitle}>
              <SafetyCertificateOutlined />
              <span>{t('traceGateTitle')}</span>
              {statusTag(trace.gateAudit.status)}
              {trace.gateAudit.bounces > 0 && <span className={styles.monoPill}>{t('traceBounce', { n: trace.gateAudit.bounces })}</span>}
            </span>
            {trace.gateAudit.at && <span className={styles.revMeta}>{fmtTime(trace.gateAudit.at)}</span>}
          </div>
          {trace.gateAudit.reason && <div className={styles.calloutBody}>{trace.gateAudit.reason}</div>}
          {!!trace.gateAudit.findings?.length && (
            <ul className={styles.calloutList}>
              {trace.gateAudit.findings.map((f, i) => <li key={i}>{f}</li>)}
            </ul>
          )}
        </div>
      )}

      {/* TaskBoard 检查清单 */}
      {taskBoards.length > 0 && (
        <div className={styles.panel}>
          <div className={styles.panelHead}>
            <span className={styles.panelTitle}>{t('traceTaskBoardTitle')}</span>
          </div>
          <div className={styles.panelBody}>
            <Space orientation="vertical" size={14} style={{ width: '100%' }}>
              {taskBoards.map(tb => {
                const items = tb.board?.items ?? []
                const done = items.filter(i => i.status === 'done' || i.status === 'skipped').length
                const pct = items.length > 0 ? Math.round((done / items.length) * 100) : 0
                return (
                  <div key={`${tb.sessionId}:${tb.conversationId}`}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                      <Typography.Text strong>{tb.agentName}</Typography.Text>
                      <span className={styles.monoPill}>{done} / {items.length}</span>
                    </div>
                    <Progress percent={pct} size="small" />
                    <div style={{ marginTop: 8, display: 'flex', flexDirection: 'column', gap: 5 }}>
                      {items.map((it, idx) => (
                        <div key={it.id || idx} style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12.5 }}>
                          {statusTag(it.status || 'pending')}
                          <span>{it.title || it.activeLabel}</span>
                          {it.note && <Typography.Text type="secondary" style={{ fontSize: 12 }}>— {it.note}</Typography.Text>}
                        </div>
                      ))}
                    </div>
                  </div>
                )
              })}
            </Space>
          </div>
        </div>
      )}

      {/* 多 Agent 协同时间轴与 Handoffs */}
      {agents.length > 0 && (
        <div className={styles.panel}>
          <div className={styles.panelHead}>
            <span className={styles.panelTitle}>{t('traceTimelineTitle')}</span>
            <span className={styles.monoPill}>{spans.length} spans</span>
          </div>
          <div className={styles.panelBody}>
            <div className={styles.agentStrip}>
              {agents.map(a => (
                <span key={a.id} className={styles.agentPill}>
                  {a.parentId && <SubnodeOutlined style={{ color: 'var(--ant-color-text-tertiary)' }} />}
                  <span>{a.name}</span>
                  {a.lifecycle && <span className={styles.revMeta}>({a.lifecycle})</span>}
                </span>
              ))}
            </div>

            {handoffs.length > 0 && (
              <div className={styles.handoffStrip}>
                <Typography.Text type="secondary" style={{ fontSize: 11.5 }}>{t('traceHandoffs')}:</Typography.Text>
                {handoffs.map((h, i) => {
                  const from = agents.find(a => a.id === h.fromAgentId)?.name ?? h.fromAgentId
                  const to = agents.find(a => a.id === h.toAgentId)?.name ?? h.toAgentId
                  return (
                    <span key={i} className={styles.monoPill}>
                      {from} → {to} · {h.label}
                    </span>
                  )
                })}
              </div>
            )}

            <div className={styles.spanList}>
              {spans.map(sp => {
                const agent = agents.find(a => a.id === sp.agentId)
                const widthPct = sp.durationMs && sp.durationMs > 0
                  ? Math.max(8, Math.round((sp.durationMs / maxSpanDur) * 100))
                  : 10
                return (
                  <div key={sp.id} className={styles.spanRow} data-kind={sp.kind}>
                    <span className={styles.spanKind}>{sp.kind}</span>
                    <span className={styles.spanAgent} title={agent?.name ?? sp.agentId}>{agent?.name ?? sp.agentId}</span>
                    <span className={styles.spanLabel} title={sp.label}>{sp.label}</span>
                    <div className={styles.spanBarCell}>
                      <div className={styles.spanBarTrack}>
                        <div className={styles.spanBarFill} data-status={sp.status} style={{ width: `${widthPct}%` }} />
                      </div>
                    </div>
                    <span className={styles.spanDur}>{fmtDuration(sp.durationMs)}</span>
                  </div>
                )
              })}
            </div>
          </div>
        </div>
      )}

      {/* 工具调用审计台账 */}
      <div className={styles.panel}>
        <div className={styles.panelHead}>
          <span className={styles.panelTitle}>{t('traceToolCallsTitle')}</span>
          <span className={styles.monoPill}>{t('traceCalls', { n: toolCalls.length })}</span>
        </div>
        <div style={{ padding: '4px 12px 14px' }}>
          {toolCalls.length === 0 ? (
            <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t('traceNoTools')} />
          ) : (
            <Table<TraceToolCall>
              size="small"
              rowKey={r => `${r.sessionId}:${r.callRef}`}
              dataSource={toolCalls}
              pagination={{ pageSize: 15, hideOnSinglePage: true }}
              expandable={{
                expandedRowRender: r => (
                  <Space orientation="vertical" size={8} style={{ width: '100%' }}>
                    {r.error && <Alert type="error" showIcon title={r.error} />}
                    {r.arguments && (
                      <Collapse
                        size="small"
                        items={[{
                          key: 'args',
                          label: <Space size={6}><CodeOutlined /><span>{t('traceInputs')}</span></Space>,
                          children: <pre className="json-block" style={{ margin: 0 }}>{JSON.stringify(r.arguments, null, 2)}</pre>,
                        }]}
                      />
                    )}
                  </Space>
                ),
              }}
              columns={[
                { title: 'Agent', dataIndex: 'agentName', width: 170, ellipsis: true },
                { title: t('traceTool'), dataIndex: 'tool', width: 160, render: v => <Typography.Text code>{v}</Typography.Text> },
                { title: t('thSummary'), dataIndex: 'summary', ellipsis: true },
                { title: t('thStatus'), dataIndex: 'status', width: 110, render: v => statusTag(v) },
                { title: t('traceElapsed'), dataIndex: 'durationMs', width: 80, align: 'right', render: v => fmtDuration(v) },
                { title: t('thTime'), dataIndex: 'startedAt', width: 140, render: v => (v ? fmtTime(v) : '-') },
                {
                  title: '',
                  width: 96,
                  render: (_, r) => r.artifactRef && (
                    <Button type="link" size="small" onClick={() => void openArtifact(r.sessionId, r.artifactRef!)}>
                      {t('traceViewArtifact')}
                    </Button>
                  ),
                },
              ]}
            />
          )}
        </div>
      </div>

      {/* Artifact 懒加载弹窗 */}
      <Modal
        open={artifactModal.open}
        title={artifactModal.data ? `${t('traceArtifactTitle')} · ${artifactModal.data.artifactRef}` : t('traceArtifactTitle')}
        width={820}
        footer={null}
        onCancel={() => {
          artifactSeq.current++
          setArtifactModal({ open: false, loading: false })
        }}
      >
        {artifactModal.loading ? (
          <Skeleton active paragraph={{ rows: 8 }} />
        ) : artifactModal.error ? (
          <Alert type="error" showIcon title={artifactModal.error} />
        ) : artifactModal.data ? (
          <Space orientation="vertical" size={10} style={{ width: '100%' }}>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {artifactModal.data.kind} · {t('traceBytes', { n: artifactModal.data.totalBytes })}
              {!artifactModal.data.done && t('traceFirstSlice')}
            </Typography.Text>
            <pre className="json-block" style={{ maxHeight: 520, margin: 0 }}>{artifactModal.data.content}</pre>
          </Space>
        ) : null}
      </Modal>
    </div>
  )
}
