import { CheckCircleFilled, ExclamationCircleFilled, WarningFilled } from '@ant-design/icons'
import { Alert, Card, Collapse, Empty, Flex, Space, Table, Tag, Timeline, Typography, theme } from 'antd'
import type { ReactNode } from 'react'
import type { QueryEvidence, RecordEvidence, SpecialistFinding, Verdict } from '../api'
import { useI18n, type MsgKey } from '../i18n'
import { RefTag, RefText } from './ControlRefs'
import { fmtTime } from './format'
import { GeminiSparkle } from './Logo'
import wsStyles from './AIWorkspaces.module.css'

const ACTION_CODE_LABELS: Record<string, { zh: string; en: string; color: string }> = {
  verify_source: { zh: '核实来源与授权', en: 'Verify source & auth', color: 'gold' },
  collect_original_records: { zh: '补取原始记录', en: 'Collect raw records', color: 'default' },
  trace_process: { zh: '追查进程血缘', en: 'Trace process lineage', color: 'processing' },
  inspect_history: { zh: '核对告警历史', en: 'Inspect alert history', color: 'processing' },
  inspect_baseline: { zh: '核对 UEBA 基线', en: 'Check UEBA baseline', color: 'processing' },
  monitor: { zh: '持续监测', en: 'Monitor activity', color: 'cyan' },
  preserve_evidence: { zh: '保留现场证据', en: 'Preserve evidence', color: 'purple' },
  review_closure: { zh: '复核后良性结案', en: 'Review benign closure', color: 'success' },
  review_response: { zh: '审核隔离/阻断响应', en: 'Review containment', color: 'error' },
  hunt_related: { zh: '按指标横向排查', en: 'Hunt related IOCs', color: 'volcano' },
  confirm_activity_source: { zh: '核实活动来源', en: 'Confirm source', color: 'gold' },
  supplement_process_context: { zh: '补充进程血缘', en: 'Check process lineage', color: 'processing' },
  supplement_network_context: { zh: '补充网络日志', en: 'Check network logs', color: 'processing' },
  collect_missing_telemetry: { zh: '补齐缺失遥测', en: 'Collect telemetry', color: 'default' },
  monitor_recurring_activity: { zh: '持续观察复发', en: 'Monitor recurrence', color: 'cyan' },
  close_benign_after_review: { zh: '复核后良性结案', en: 'Close as benign', color: 'success' },
  contain_confirmed_compromise: { zh: '隔离失陷主机', en: 'Contain host', color: 'error' },
}

export function normalizeVerdictText(summary?: string): string {
  const raw = (summary ?? '').trim()
  if (!raw) return ''
  // 仅当文本本身不含真实换行且明显为二次转义段落时还原 \r\n 与 \n，
  // 避免误伤 Windows 路径（如 C:\Windows\ntds\ntds.dit、\\node01\netlogon）中的 \n。
  let text = raw
  if (!text.includes('\n')) {
    text = text
      .replace(/\\r\\n/g, '\n')
      .replace(/(^|[^A-Za-z0-9_:\\/])\\n(?=[\u4e00-\u9fff\-*\d【\s\\]|$)/g, '$1\n')
      .replace(/\\n(?=\\n)/g, '\n')
  }
  return text.replace(/\\"/g, '"').trim()
}

function splitVerdictSummary(summary?: string): { headline: string; detail: string } {
  const raw = normalizeVerdictText(summary)
  if (!raw) return { headline: '', detail: '' }
  const nl = raw.indexOf('\n')
  if (nl > 0) {
    return { headline: raw.slice(0, nl).trim(), detail: raw.slice(nl + 1).trim() }
  }
  // 兼容旧格式长段落：取第一句作为首屏核心结论，其余收进折叠区
  const m = raw.match(/^(.{12,110}?[。！？；])(.*)$/s)
  if (m && m[2].trim().length > 20) {
    return { headline: m[1].trim(), detail: m[2].trim() }
  }
  return { headline: raw, detail: '' }
}

// 研判结论放在详情页最上面：首屏看一句话核心结论、AI 自治取证进度与动作标签，详细依据与证据边界按需展开
// 研判调查工具的显示名：工具标识是给模型用的，界面上展示人能看懂的名字
const TOOL_LABELS: Record<string, MsgKey> = {
  query_event_raw: 'toolEventRaw',
  query_event_context: 'toolEventContext',
  query_events: 'toolQueryEvents',
  process_lineage: 'toolProcessLineage',
  process_baseline: 'toolProcessBaseline',
  host_alerts: 'toolHostAlerts',
  collect_endpoint_evidence: 'toolEndpointEvidence',
  ask_controller: 'toolAskController',
  query_traffic: 'toolQueryTraffic',
}

export function VerdictCard({ verdict }: { verdict: Verdict | null }) {
  const { t, locale } = useI18n()
  const { token } = theme.useToken()
  const META: Record<string, { key: MsgKey; color: string; bg: string; icon: ReactNode }> = {
    malicious: { key: 'verdictMalicious', color: token.colorError, bg: token.colorErrorBg, icon: <ExclamationCircleFilled /> },
    suspicious: { key: 'verdictSuspicious', color: token.colorWarning, bg: token.colorWarningBg, icon: <WarningFilled /> },
    benign: { key: 'verdictBenign', color: token.colorSuccess, bg: token.colorSuccessBg, icon: <CheckCircleFilled /> },
  }
  if (!verdict) return <Card title={<Space size={8}><GeminiSparkle size={16} />{t('aiVerdict')}</Space>}><Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t('waitingVerdict')} /></Card>
  if (verdict.error) return <Card title={<Space size={8}><GeminiSparkle size={16} />{t('aiVerdict')}</Space>}><Alert type="warning" showIcon title={t('unparsableVerdict', { e: verdict.raw ?? verdict.error })} /></Card>
  const meta = META[verdict.verdict ?? '']
  const chain = verdict.kill_chain ?? []
  const actions = verdict.actions ?? []
  const actionCodes = verdict.action_codes ?? []
  const queries = verdict.query_evidence ?? []
  const controllerQuestions = verdict.controller_questions ?? []
  const specialists = verdict.specialist_findings ?? []
  const totalRecords = queries.reduce((acc, q) => acc + (q.facts.returned ?? (q.records?.length ?? 0)), 0)
  const toolCounts: Record<string, number> = {}
  for (const q of queries) {
    if (q.tool) toolCounts[q.tool] = (toolCounts[q.tool] ?? 0) + 1
  }
  const { headline, detail } = splitVerdictSummary(verdict.summary)
  const enrichment = (verdict as Verdict & {
    enrichment?: {
      blast_radius?: string[]
      persistence_findings?: string[]
      counter_evidence?: string[]
    }
  }).enrichment
  const hasEnrichment = Boolean(
    enrichment && (enrichment.blast_radius?.length || enrichment.persistence_findings?.length || enrichment.counter_evidence?.length),
  )
  const hasFoldContent = !!(detail || actions.length || verdict.evidence_observations?.length || queries.length || specialists.length)

  return (
    <Card styles={{ body: { padding: 0 } }}>
      <Flex align="center" gap={16} className="verdict-band" style={{ background: meta?.bg ?? token.colorFillQuaternary }}>
        <span style={{ fontSize: 28, color: meta?.color, lineHeight: 1 }}>{meta?.icon ?? <GeminiSparkle size={26} />}</span>
        <div style={{ flex: 1, minWidth: 0 }}>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}><Space size={4}><GeminiSparkle size={13} />{t('aiVerdict')}</Space></Typography.Text>
          <div style={{ fontSize: 19, fontWeight: 600, color: meta?.color }}>{meta ? t(meta.key) : verdict.verdict}</div>
        </div>
        {verdict.confidence != null && (
          <div style={{ textAlign: 'right' }}>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>{t('confidence')}</Typography.Text>
            <div style={{ fontSize: 22, fontWeight: 600, fontVariantNumeric: 'tabular-nums' }}>{verdict.confidence}%</div>
          </div>
        )}
      </Flex>
      <div style={{ padding: '18px 24px 16px' }}>
        {headline && (
          <div style={{ marginBottom: 12 }}>
            <Typography.Text type="secondary" style={{ fontSize: 12, display: 'block', marginBottom: 4 }}>{t('triageCoreConclusion').replace(/^📌\s*/, '')}</Typography.Text>
            <Typography.Paragraph strong style={{ fontSize: 14.5, lineHeight: 1.65, marginBottom: 0 }}><RefText text={headline} /></Typography.Paragraph>
          </div>
        )}
        {(queries.length > 0 || actionCodes.length > 0 || specialists.length > 0 || controllerQuestions.length > 0) && (
          <Flex wrap gap={8} align="center" style={{ marginBottom: 14 }}>
            {queries.length > 0 && (
              <Tag color="blue" style={{ margin: 0, padding: '2px 10px', fontSize: 12 }}>
                {t('triageAutonomyBadge', { n: queries.length, r: totalRecords }).replace(/^🤖\s*/, '')}
                {Object.keys(toolCounts).length > 0 && ` · ${Object.entries(toolCounts).map(([k, c]) => `${TOOL_LABELS[k] ? t(TOOL_LABELS[k]) : k}×${c}`).join(' / ')}`}
              </Tag>
            )}
            {specialists.length > 0 && (
              <Tag color="purple" style={{ margin: 0, padding: '2px 10px', fontSize: 12 }}>
                {t('triageSpecialistBadge', { n: specialists.length })}
              </Tag>
            )}
            {controllerQuestions.length > 0 && (
              <Space size={4} wrap>
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>{t('triagePendingQuestions')}</Typography.Text>
                {controllerQuestions.map(q => <RefTag key={q.ref || q.id} value={q.ref} />)}
              </Space>
            )}
            {actionCodes.map(code => {
              const info = ACTION_CODE_LABELS[code]
              return (
                <Tag key={code} color={info?.color ?? 'default'} style={{ margin: 0, padding: '2px 10px', fontSize: 12 }}>
                  {info ? (locale === 'en' ? info.en : info.zh) : code}
                </Tag>
              )
            })}
          </Flex>
        )}
        {hasEnrichment && enrichment && (
          <div className={wsStyles.enrichGrid} style={{ marginBottom: 14 }}>
            {!!enrichment.blast_radius?.length && (
              <div className={wsStyles.enrichTile}>
                <span className={wsStyles.enrichTileHead}>{t('enrichSpread')}</span>
                <ul className={wsStyles.enrichTileList}>
                  {enrichment.blast_radius.map((line, idx) => <li key={idx}><RefText text={line} /></li>)}
                </ul>
              </div>
            )}
            {!!enrichment.persistence_findings?.length && (
              <div className={wsStyles.enrichTile}>
                <span className={wsStyles.enrichTileHead}>{t('enrichPersistence')}</span>
                <ul className={wsStyles.enrichTileList}>
                  {enrichment.persistence_findings.map((line, idx) => <li key={idx}><RefText text={line} /></li>)}
                </ul>
              </div>
            )}
            {!!enrichment.counter_evidence?.length && (
              <div className={wsStyles.enrichTile}>
                <span className={wsStyles.enrichTileHead}>{t('enrichCounter')}</span>
                <ul className={wsStyles.enrichTileList}>
                  {enrichment.counter_evidence.map((line, idx) => <li key={idx}><RefText text={line} /></li>)}
                </ul>
              </div>
            )}
          </div>
        )}
        {!!chain.length && (
          <div style={{ marginBottom: 12 }}>
            <Typography.Title level={5} style={{ marginTop: 4, marginBottom: 10 }}>{t('triageModelChain')}</Typography.Title>
            <Timeline items={chain.map(s => ({ color: meta?.color ?? token.colorPrimary, content: <RefText text={s} /> }))} />
          </div>
        )}
        {!actionCodes.length && !!actions.length && (
          <div style={{ marginBottom: 12 }}>
            <Typography.Title level={5} style={{ marginTop: 4 }}>{t('suggestedActions')}</Typography.Title>
            <ol className="action-list">{actions.map((s, i) => <li key={i}><RefText text={s} /></li>)}</ol>
          </div>
        )}
        {hasFoldContent && (
          <Collapse size="small" items={[{
            key: 'details',
            label: t('triageFoldLabel').replace(/^🔍\s*/, ''),
            children: (
              <Space orientation="vertical" size={12} style={{ width: '100%' }}>
                {detail && (
                  <div>
                    <Typography.Text type="secondary">{t('triageModelSummary')}</Typography.Text>
                    <Typography.Paragraph style={{ lineHeight: 1.75, marginBottom: 0, marginTop: 4 }}><RefText text={detail} /></Typography.Paragraph>
                  </div>
                )}
                {!!actionCodes.length && !!actions.length && (
                  <div>
                    <Typography.Text type="secondary">{t('suggestedActions')}</Typography.Text>
                    <ol className="action-list" style={{ marginTop: 4, marginBottom: 0 }}>{actions.map((s, i) => <li key={i}><RefText text={s} /></li>)}</ol>
                  </div>
                )}
                {!!specialists.length && <SpecialistFindingsList items={specialists} />}
                {!!verdict.evidence_observations?.length && <EvidenceObservations observations={verdict.evidence_observations} />}
                {!!queries.length && (
                  <div>
                    <Typography.Text strong>{t('triageQueryEvidence')}</Typography.Text>
                    <Typography.Paragraph type="secondary" style={{ marginBottom: 8 }}>{t('triageQueryEvidenceHint')}</Typography.Paragraph>
                    <ul style={{ paddingInlineStart: 20, marginBottom: 0 }}>{queries.map(e => <li key={e.id}>
                      <Typography.Text code>{e.id} · {e.tool}</Typography.Text>{' '}
                      {e.facts.status === 'ok' ? t('triageQueryOK') : t('triageQueryUnknown')}
                      {e.facts.returned != null && ` · ${t('triageQueryReturned', { n: e.facts.returned })}`}
                      {` · ${e.facts.truncated === true ? t('triageQueryTruncated') : e.facts.truncated === false ? t('triageQueryNotTruncated') : t('triageQueryTruncationUnknown')}`}
                      {(e.facts.raw_truncated_records ?? 0) > 0 && ` · ${t('triageQueryRawTruncated', { n: e.facts.raw_truncated_records! })}`}
                      {(e.facts.dns_omitted_records ?? 0) > 0 && ` · ${t('triageQueryDNSOmitted', { n: e.facts.dns_omitted_records! })}`}
                      {e.facts.missing_ancestor === true && ` · ${t('triageQueryMissingAncestor')}`}
                      {e.facts.baseline_status && <div style={{ marginBlock: 8 }}>
                        <Typography.Text strong>{t('triageBaseline')}</Typography.Text>{' '}
                        {e.facts.baseline_first_recorded_at || t('triageRecordUnknown')}
                        <div><Typography.Text code>{e.facts.baseline_path || e.facts.exe_path}</Typography.Text></div>
                        {e.facts.baseline_id && <Typography.Text type="secondary">ID: {e.facts.baseline_id}</Typography.Text>}
                        <Typography.Paragraph type="secondary">{t('triageBaselineScope')}</Typography.Paragraph>
                      </div>}
                      {e.facts.collection_status && <div style={{ marginBlock: 8 }}>
                        <Typography.Text strong>{t('triageCollectionSnapshot')}</Typography.Text>{' '}
                        {e.facts.collection_received_at || t('triageRecordUnknown')}
                        <Typography.Paragraph type="secondary">{t('triageCollectionScope')}</Typography.Paragraph>
                        {Object.entries(e.facts.collection_states ?? {}).map(([name, state]) => <div key={name}>
                          <Typography.Text code>{name}</Typography.Text>: {state}
                        </div>)}
                      </div>}
                      {e.tool === 'query_traffic'
                        ? <TrafficEvidence query={e} />
                        : !!e.records?.length && <EvidenceRecords records={e.records as RecordEvidence[]} />}
                    </li>)}</ul>
                  </div>
                )}
              </Space>
            ),
          }]} />
        )}
      </div>
    </Card>
  )
}

function SpecialistFindingsList({ items }: { items: SpecialistFinding[] }) {
  const { t } = useI18n()
  const { token } = theme.useToken()
  const riskColor = (signal?: string) =>
    signal === 'malicious' ? 'error' : signal === 'suspicious' ? 'warning' : signal === 'benign' ? 'success' : 'default'
  const riskLabel = (signal?: string) =>
    signal === 'malicious'
      ? t('verdictMalicious')
      : signal === 'suspicious'
        ? t('verdictSuspicious')
        : signal === 'benign'
          ? t('verdictBenign')
          : t('triageSpecialistInconclusive')

  return (
    <section aria-label={t('triageSpecialistSection')}>
      <Typography.Text strong>{t('triageSpecialistSection')}</Typography.Text>
      <Typography.Paragraph type="secondary" style={{ marginBottom: 8, marginTop: 2 }}>
        {t('triageSpecialistHint')}
      </Typography.Paragraph>
      <Space orientation="vertical" size={8} style={{ width: '100%' }}>
        {items.map((item, idx) => (
          <div
            key={item.conversation_id ?? `${item.scope}-${idx}`}
            style={{
              background: token.colorFillQuaternary,
              borderRadius: token.borderRadiusLG,
              padding: '10px 14px',
            }}
          >
            <Flex align="center" justify="space-between" gap={8} wrap style={{ marginBottom: 4 }}>
              <Typography.Text strong>{item.scope}</Typography.Text>
              <Tag color={riskColor(item.risk_signal)} style={{ margin: 0 }}>{riskLabel(item.risk_signal)}</Tag>
            </Flex>
            <Typography.Paragraph style={{ marginBottom: item.evidence_ids?.length || item.gaps ? 6 : 0, lineHeight: 1.65 }}>
              <RefText text={item.summary} />
            </Typography.Paragraph>
            {!!item.evidence_ids?.length && (
              <Flex wrap gap={4} style={{ marginBottom: item.gaps ? 4 : 0 }}>
                {item.evidence_ids.map(eid => (
                  <Tag key={eid} className="mono" style={{ margin: 0, fontSize: 11.5 }}>{eid}</Tag>
                ))}
              </Flex>
            )}
            {item.gaps && (
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                {t('incidentWorkGap')}：{item.gaps}
              </Typography.Text>
            )}
          </div>
        ))}
      </Space>
    </section>
  )
}

function EvidenceRecords({ records }: { records: RecordEvidence[] }) {
  const { t } = useI18n()
  const text = (value?: string) => <Typography.Text style={{ overflowWrap: 'anywhere' }}>{value || t('triageRecordUnknown')}</Typography.Text>
  return <details style={{ marginBlock: 8 }}>
    <summary style={{ cursor: 'pointer' }}>{t('triageRecordDetails', { n: records.length })}</summary>
    <Table<RecordEvidence> size="small" rowKey="id" pagination={false} dataSource={records} scroll={{ x: 900 }} columns={[
      { title: t('triageRecordReference'), width: 170, render: (_, r) => text(r.id) },
      { title: t('triageRecordEvent'), width: 240, render: (_, r) => <>{text(r.facts.event_id)}<br />{text(r.facts.ts)}</> },
      { title: t('triageRecordAsset'), width: 220, render: (_, r) => text(r.facts.asset_id) },
      { title: 'Process GUID', width: 220, render: (_, r) => text(r.facts.process_guid) },
      { title: 'Parent GUID', width: 220, render: (_, r) => text(r.facts.parent_process_guid) },
    ]} />
  </details>
}

// 流量源自报的内容：先说查了哪里、结果算什么，再列进了台账的记录
function TrafficEvidence({ query }: { query: QueryEvidence }) {
  const { t } = useI18n()
  const f = query.facts as Record<string, unknown>
  const str = (v: unknown) => v == null ? '' : String(v)
  const results: Record<string, MsgKey> = { empty: 'trafficEvidenceEmpty', incomplete: 'trafficEvidenceIncomplete', error: 'trafficEvidenceError' }
  const result = results[str(f.result)]
  const unlisted = Object.entries((f.unlisted_protocols ?? {}) as Record<string, number>)
  const shown = new Set(['time', 'start', 'end', 'source_ip', 'source_port', 'destination_ip', 'destination_port', 'protocol', 'transport', 'record_id', 'session_id'])
  const end = (r: Record<string, unknown>, side: string) => str(r[`${side}_ip`]) + (r[`${side}_port`] == null ? '' : ` : ${str(r[`${side}_port`])}`)
  return <div style={{ marginBlock: 8, overflowWrap: 'anywhere' }}>
    <Typography.Text type="secondary">{t('trafficEvidenceSource')}</Typography.Text>
    {!!f.address && <div>{str(f.source)} · {str(f.address)} · {fmtTime(str(f.from))} – {fmtTime(str(f.to))}</div>}
    {result && <div>{t(result)}{!!f.reason && <> <Typography.Text code>{str(f.reason)}</Typography.Text></>}</div>}
    {unlisted.length > 0 && <div>{t('trafficEvidenceUnlisted', { n: unlisted.reduce((sum, [, n]) => sum + n, 0), list: unlisted.map(([k, n]) => `${k} ${n}`).join(' · ') })}</div>}
    {!!f.not_shown && <div>{t('trafficEvidenceNotShown', { n: str(f.not_shown) })}</div>}
    {!!f.ledger_dropped && <div>{t('trafficEvidenceDropped', { n: str(f.ledger_dropped) })}</div>}
    {!!query.records?.length && <details>
      <summary style={{ cursor: 'pointer' }}>{t('trafficEvidenceRecords', { n: query.records.length })}</summary>
      <Table size="small" rowKey="id" pagination={false} dataSource={query.records as { id: string; facts: Record<string, unknown> }[]} columns={[
        { title: t('triageRecordReference'), width: 180, render: (_, r) => <>{r.id}<br /><Typography.Text type="secondary">{fmtTime(str(r.facts.time ?? r.facts.start))}</Typography.Text></> },
        { title: t('trafficContent'), render: (_, r) => <>
          {str(r.facts.protocol ?? r.facts.transport)} · {end(r.facts, 'source')} → {end(r.facts, 'destination')}
          <br /><Typography.Text type="secondary">{Object.entries(r.facts).filter(([k]) => !shown.has(k)).map(([k, v]) => `${k}=${str(v)}`).join(' · ')}</Typography.Text>
        </> },
      ]} />
    </details>}
  </div>
}

function EvidenceObservations({ observations }: { observations: NonNullable<Verdict['evidence_observations']> }) {
  const { t } = useI18n()
  const list = (items: typeof observations) => <ul style={{ paddingInlineStart: 20, overflowWrap: 'anywhere' }}>
    {items.map(o => <li key={`${o.evidence_id}/${o.field}`}>
      <Typography.Text code>{o.evidence_id} · {o.field}</Typography.Text>
      <Typography.Paragraph ellipsis={{ rows: 3, expandable: 'collapsible', symbol: expanded => t(expanded ? 'triageExcerptCollapse' : 'triageExcerptExpand') }} style={{ marginBottom: 8 }}>
        {o.text}
      </Typography.Paragraph>
    </li>)}
  </ul>
  return <section aria-label={t('triageEvidenceObservations')} style={{ marginBottom: 16 }}>
    <Typography.Title level={5} style={{ marginTop: 0 }}>{t('triageEvidenceObservations')}</Typography.Title>
    <Typography.Paragraph type="secondary">{t('triageEvidenceObservationsHint')}</Typography.Paragraph>
    {list(observations.slice(0, 3))}
    {observations.length > 3 && <details>
      <summary style={{ cursor: 'pointer' }}>{t('triageExcerptMore', { n: observations.length - 3 })}</summary>
      {list(observations.slice(3))}
    </details>}
  </section>
}
