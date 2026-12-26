import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Button, Card, Flex, Space, Table, Tag, Typography, theme } from 'antd'
import { fetchTriageRuns, type TriageRun } from '../api'
import { useI18n, type MsgKey } from '../i18n'
import { fmtTime } from './format'
import { LoadError } from './LoadError'

const TOOL_LABEL_KEYS: Record<string, MsgKey> = {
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

function cacheHitPercent(input = 0, cacheRead = 0): number {
  const denom = Math.max(input, cacheRead)
  return denom > 0 && cacheRead > 0 ? Math.round((cacheRead / denom) * 100) : 0
}

export function TriageHistory({ id }: { id: string }) {
  const { t } = useI18n()
  const { token } = theme.useToken()
  const [open, setOpen] = useState(false)
  const [page, setPage] = useState(1)
  const query = useQuery({ queryKey: ['triage-runs', id, page], queryFn: () => fetchTriageRuns(id, page), enabled: open, refetchInterval: open ? 10000 : false })
  const seconds = (ms = 0) => `${(ms / 1000).toFixed(1)} s`
  const statuses = { running: 'triageRunRunning', succeeded: 'triageRunSucceeded', failed: 'triageRunFailed', interrupted: 'triageRunInterrupted' } as const
  const triggers = { initial: 'triageRunInitial', reopened: 'triageRunReopened', urgent: 'triageRunUrgent', evidence: 'triageRunEvidence', autonomy_followup: 'triageRunAutonomy' } as const
  return <Card title={t('triageRunHistory')} extra={<Button type="link" onClick={() => setOpen(!open)}>{t(open ? 'triageRunHide' : 'triageRunShow')}</Button>}>
    <Typography.Text type="secondary">{t('triageRunHint')}</Typography.Text>
    {open && <div style={{ marginTop: 14 }}>
      {query.isError && <LoadError error={query.error} onRetry={() => query.refetch()} />}
      <Table<TriageRun> size="small" rowKey="id" loading={query.isPending} dataSource={query.data?.items ?? []} pagination={false} scroll={{ x: 1060 }} columns={[
        { title: t('thTime'), width: 170, render: (_, row) => fmtTime(row.started_at) },
        // 推理没在超时内跑完不是研判失败：推理慢，稍后原样重试
        { title: t('thStatus'), width: 130, render: (_, row) => <Tag color={row.status === 'failed' ? 'error' : row.status === 'succeeded' ? 'success' : 'default'}>{row.status === 'running' && !row.heartbeat_valid ? t('triageRunUnknown') : row.error_code === 'inference_timeout' ? t('triageRunSlow') : t(statuses[row.status])}</Tag> },
        { title: t('triageRunTrigger'), width: 120, render: (_, row) => t(row.trigger.startsWith('capability_upgrade_v') ? 'triageRunCapability' : triggers[row.trigger as keyof typeof triggers] ?? 'triageRunUnknown') },
        { title: t('triageRunWait'), width: 95, render: (_, row) => row.ready_at ? seconds(Math.max(0, Date.parse(row.started_at) - Date.parse(row.ready_at))) : '—' },
        { title: t('triageRunDuration'), width: 105, render: (_, row) => row.status === 'running' ? '—' : row.error_code === 'lease_replaced' ? t('triageRunUnknown') : seconds(row.duration_ms) },
        { title: t('triageRunModel'), width: 190, render: (_, row) => `${row.model || '—'} · ${row.model_calls ?? 0} / ${seconds(row.model_ms)}` },
        { title: t('triageRunTools'), width: 150, render: (_, row) => `${row.tool_calls ?? 0} / ${seconds(row.tool_ms)} (${row.tool_errors ?? 0})` },
        {
          title: 'Token',
          width: 155,
          render: (_, row) => {
            const total = (row.input_tokens ?? 0) + (row.output_tokens ?? 0)
            const cacheRead = row.cache_read_tokens ?? 0
            const pct = cacheHitPercent(row.input_tokens ?? 0, cacheRead)
            return (
              <Space size={6} wrap>
                <span style={{ fontVariantNumeric: 'tabular-nums' }}>{total.toLocaleString()}</span>
                {cacheRead > 0 && <Tag color="success" style={{ margin: 0, fontSize: 11 }}>{t('triageRunCacheHit', { pct })}</Tag>}
              </Space>
            )
          },
        },
      ]} expandable={{ expandedRowRender: row => {
        const cacheRead = row.cache_read_tokens ?? 0
        const cacheWrite = row.cache_write_tokens ?? 0
        const reasoning = row.reasoning_tokens ?? 0
        const bounces = row.validation_bounces ?? 0
        const delegations = row.delegation_count ?? 0
        const hasMetrics = (row.input_tokens ?? 0) > 0 || (row.output_tokens ?? 0) > 0 || cacheRead > 0 || cacheWrite > 0 || reasoning > 0 || bounces > 0 || delegations > 0
        return (
          <Space orientation="vertical" size={8} style={{ width: '100%' }}>
            <Typography.Text>{t('triageRunError')}: {row.error_code === 'inference_timeout' ? t('triageRunSlowDetail') : row.error_code || '—'}</Typography.Text>
            {hasMetrics && (
              <Flex wrap gap={8} align="center" style={{ background: token.colorFillQuaternary, borderRadius: token.borderRadius, padding: '6px 10px', fontSize: 12 }}>
                <Typography.Text type="secondary">
                  {t('usageInput')} {(row.input_tokens ?? 0).toLocaleString()} · {t('usageOutput')} {(row.output_tokens ?? 0).toLocaleString()}
                  {cacheRead > 0 && ` · ${t('usageCacheRead')} ${cacheRead.toLocaleString()}`}
                  {cacheWrite > 0 && ` · ${t('usageCacheWrite')} ${cacheWrite.toLocaleString()}`}
                  {reasoning > 0 && ` · ${t('usageReasoning')} ${reasoning.toLocaleString()}`}
                </Typography.Text>
                {bounces > 0 && <Tag color="warning" style={{ margin: 0 }}>{t('triageRunBounces', { n: bounces })}</Tag>}
                {delegations > 0 && <Tag color="purple" style={{ margin: 0 }}>{t('triageRunDelegations', { n: delegations })}</Tag>}
              </Flex>
            )}
            {(row.tool_details ?? []).map((tool, index) => (
              <Flex key={index} gap={6} align="center" wrap>
                <Typography.Text>
                  {index + 1}. {TOOL_LABEL_KEYS[tool.tool] ? t(TOOL_LABEL_KEYS[tool.tool]) : tool.tool} ({tool.tool}) · {seconds(tool.duration_ms)} · {t(tool.failed ? 'triageRunFailed' : 'triageRunSucceeded')}
                  {tool.returned != null && ` · ${t('triageToolReturned')}: ${tool.returned}`}
                  {tool.truncated && ` · ${t('triageToolTruncated')}`}
                  {tool.result && ` · ${[tool.view, tool.result, tool.reason].filter(Boolean).join(' / ')}`}
                  {tool.alert_id && ` · ${t('trafficEvidenceAlert')} ${tool.alert_id}`}
                </Typography.Text>
                {tool.parallel && <Tag color="cyan" style={{ margin: 0, fontSize: 11 }}>{t('triageToolParallel')}</Tag>}
                {tool.conversation_id && <Tag color="purple" style={{ margin: 0, fontSize: 11 }}>{t('triageToolSpecialist')}</Tag>}
              </Flex>
            ))}
          </Space>
        )
      } }} />
      <Space style={{ marginTop: 12 }}>
        <Button size="small" disabled={page === 1} onClick={() => setPage(page - 1)}>{t('triageRunPrevious')}</Button>
        <span>{page}</span>
        <Button size="small" disabled={!query.data?.more} onClick={() => setPage(page + 1)}>{t('triageRunNext')}</Button>
      </Space>
    </div>}
  </Card>
}
