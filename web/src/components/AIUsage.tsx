import { TableCard } from './Page'
import { useQuery } from '@tanstack/react-query'
import { Card, Col, Empty, Flex, Row, Segmented, Skeleton, Table, Tag, Typography } from 'antd'
import { useState } from 'react'
import { SessionRecordLink } from './SessionRecordLink'
import { fetchAIUsage, type AIUsageRow, type AIUsageTop } from '../api'
import { useI18n, type MsgKey } from '../i18n'
import { Ago } from './Ago'
import { BarList, StackedColumnChart, compact, useCategorical } from './charts'
import { LoadError } from './LoadError'

// 用途固定顺序，颜色跟着用途走，不随筛选重排；独立审计类用途归并至 review，避免图表过密或漏统
type UsageBucket = 'chat' | 'task' | 'triage' | 'review' | 'annotate' | 'explain' | 'enrichment'

const FEATURES: { key: UsageBucket; label: MsgKey }[] = [
  { key: 'chat', label: 'usageChat' },
  { key: 'task', label: 'usageTask' },
  { key: 'triage', label: 'usageTriage' },
  { key: 'review', label: 'usageReview' },
  { key: 'annotate', label: 'usageAnnotate' },
  { key: 'explain', label: 'usageExplain' },
  { key: 'enrichment', label: 'usageEnrichment' },
]

function featureBucket(feature: string): UsageBucket {
  switch (feature) {
    case 'chat':
    case 'task':
    case 'triage':
    case 'annotate':
    case 'explain':
    case 'enrichment':
      return feature
    case 'enrichment_seed':
      return 'enrichment'
    case 'review':
    case 'finding_review':
    case 'closure_review':
    case 'containment':
      return 'review'
    case 'host_import':
      return 'annotate'
    default:
      return 'review'
  }
}

const tokens = (r: { input: number; output: number }) => r.input + r.output
const hitRate = (r: { input: number; cacheRead: number }) => {
  const denom = Math.max(r.input, r.cacheRead)
  return denom > 0 && r.cacheRead > 0 ? Math.round((r.cacheRead / denom) * 100) : 0
}

interface Sum { input: number; output: number; cacheRead: number; cacheWrite: number; reasoning: number; calls: number }
const toSum = (r: AIUsageRow): Sum => ({
  input: r.input,
  output: r.output,
  cacheRead: r.cacheRead ?? 0,
  cacheWrite: r.cacheWrite ?? 0,
  reasoning: r.reasoning ?? 0,
  calls: r.calls,
})
const add = (a: Sum, r: Sum): Sum => ({
  input: a.input + r.input,
  output: a.output + r.output,
  cacheRead: a.cacheRead + r.cacheRead,
  cacheWrite: a.cacheWrite + r.cacheWrite,
  reasoning: a.reasoning + r.reasoning,
  calls: a.calls + r.calls,
})
const zero: Sum = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, reasoning: 0, calls: 0 }

// 最近 n 天的日期列表（本地时区），没有用量的日子也占一根柱子
function lastDays(n: number) {
  const out: string[] = []
  const d = new Date()
  for (let i = n - 1; i >= 0; i--) {
    const x = new Date(d.getFullYear(), d.getMonth(), d.getDate() - i)
    out.push(`${x.getFullYear()}-${String(x.getMonth() + 1).padStart(2, '0')}-${String(x.getDate()).padStart(2, '0')}`)
  }
  return out
}

// AI 用量概览：先回答「一共用了多少、花在哪」，再看每天的走势和最费 token 的会话
export function AIUsageOverview() {
  const { t } = useI18n()
  const colors = useCategorical()
  const [days, setDays] = useState(30)
  const [view, setView] = useState<'chart' | 'table'>('chart')
  const query = useQuery({ queryKey: ['ai-usage', days], queryFn: () => fetchAIUsage(days), refetchInterval: 60_000 })

  if (query.isError) return <LoadError error={query.error} onRetry={() => query.refetch()} />
  const rows = query.data?.rows ?? []
  const total = rows.reduce((acc, r) => add(acc, toSum(r)), zero)
  const byFeature = FEATURES.map(f => ({ ...f, sum: rows.filter(r => featureBucket(r.feature) === f.key).reduce((acc, r) => add(acc, toSum(r)), zero) }))
  const models = Object.values(rows.reduce<Record<string, Sum & { model: string }>>((m, r) => {
    m[r.model] = { model: r.model, ...add(m[r.model] ?? zero, toSum(r)) }
    return m
  }, {})).sort((a, b) => tokens(b) - tokens(a))
  const dayKeys = lastDays(days)
  const daily = dayKeys.map(day => ({ key: day, values: FEATURES.map(f => rows.filter(r => r.day === day && featureBucket(r.feature) === f.key).reduce((s, r) => s + tokens(r), 0)) }))
  const series = FEATURES.map((f, i) => ({ name: t(f.label), color: colors[i % colors.length] }))
  const step = Math.max(1, Math.ceil(days / 8))

  const cachePct = hitRate(total)
  const tiles = [
    { label: t('usageTotal'), value: compact(tokens(total)), sub: `${t('usageCalls')} ${compact(total.calls)}` },
    { label: t('usageInput'), value: compact(total.input), sub: total.cacheRead > 0 ? `${t('usageCacheRead')} ${compact(total.cacheRead)} (${cachePct}%)` : undefined },
    { label: t('usageOutput'), value: compact(total.output), sub: total.reasoning > 0 ? `${t('usageReasoning')} ${compact(total.reasoning)}` : undefined },
    { label: t('usageCacheHitRate'), value: total.cacheRead > 0 ? `${cachePct}%` : '—', sub: total.cacheWrite > 0 ? `${t('usageCacheWrite')} ${compact(total.cacheWrite)}` : undefined },
  ]

  return (
    <Flex vertical gap={20}>
      <Flex justify="space-between" align="center" wrap gap={8}>
        <Typography.Text type="secondary">{t('usageHint')}</Typography.Text>
        <Segmented value={days} onChange={v => setDays(v as number)} options={[7, 30, 90].map(n => ({ value: n, label: t('lastDays', { n }) }))} />
      </Flex>
      {!query.data ? <Card><Skeleton active /></Card> : (
        <>
          <Row gutter={[20, 20]}>
            {tiles.map(x => (
              <Col key={x.label} xs={12} lg={6}>
                <Card styles={{ body: { padding: '18px 22px' } }}>
                  <Typography.Text type="secondary">{x.label}</Typography.Text>
                  <div className="usage-value">{x.value}</div>
                  {x.sub && <Typography.Text type="secondary" style={{ fontSize: 12, fontVariantNumeric: 'tabular-nums' }}>{x.sub}</Typography.Text>}
                </Card>
              </Col>
            ))}
          </Row>
          <Row gutter={[20, 20]}>
            <Col xs={24} xl={16}>
              <Card title={t('usageDaily')} style={{ height: '100%' }}
                extra={<Segmented size="small" value={view} onChange={v => setView(v as 'chart' | 'table')} options={[{ value: 'chart', label: t('viewChart') }, { value: 'table', label: t('viewTable') }]} />}>
                {total.calls === 0 ? <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t('usageEmpty')} /> : view === 'chart' ? (
                  <StackedColumnChart data={daily} series={series}
                    xLabel={i => (i % step === 0 ? dayKeys[i].slice(5) : null)}
                    tip={i => (
                      <div>
                        <div>{dayKeys[i]}</div>
                        {FEATURES.map((f, j) => daily[i].values[j] > 0 && <div key={f.key}>{t(f.label)}：{daily[i].values[j].toLocaleString()}</div>)}
                      </div>
                    )} />
                ) : (
                  <Table size="small" rowKey="key" pagination={false} scroll={{ x: 640, y: 260 }}
                    dataSource={daily.filter(d => d.values.some(v => v > 0)).reverse()}
                    columns={[
                      { title: t('thDate'), dataIndex: 'key' },
                      ...FEATURES.map((f, j) => ({ title: t(f.label), align: 'right' as const, render: (_: unknown, d: { values: number[] }) => d.values[j].toLocaleString() })),
                    ]} />
                )}
              </Card>
            </Col>
            <Col xs={24} xl={8}>
              <Card title={t('usageByFeature')} style={{ height: '100%' }}>
                <BarList labelWidth="88px" items={byFeature.map((f, i) => ({ key: f.key, label: t(f.label), value: tokens(f.sum), color: colors[i] }))} />
                <Typography.Paragraph type="secondary" style={{ fontSize: 12, margin: '16px 0 0' }}>{t('usageFeatureHint')}</Typography.Paragraph>
              </Card>
            </Col>
            <Col xs={24} xxl={12}>
              <TableCard title={t('usageByModel')} style={{ height: '100%' }}>
                <Table size="small" scroll={{ x: 680 }} rowKey="model" pagination={false} dataSource={models}
                  locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} /> }}
                  columns={[
                    { title: t('thModel'), dataIndex: 'model', ellipsis: true, render: v => <span className="mono">{v || '-'}</span> },
                    { title: t('usageCalls'), dataIndex: 'calls', width: 76, align: 'right', render: (v: number) => v.toLocaleString() },
                    { title: t('usageInput'), dataIndex: 'input', width: 76, align: 'right', render: (v: number) => compact(v) },
                    { title: t('usageOutput'), dataIndex: 'output', width: 76, align: 'right', render: (v: number) => compact(v) },
                    { title: t('usageCacheRead'), dataIndex: 'cacheRead', width: 108, align: 'right', render: (v: number, row: Sum) => (v ? `${compact(v)} (${hitRate(row)}%)` : '-') },
                    { title: t('usageCacheWrite'), dataIndex: 'cacheWrite', width: 82, align: 'right', render: (v: number) => (v ? compact(v) : '-') },
                    { title: t('usageReasoning'), dataIndex: 'reasoning', width: 92, align: 'right', render: (v: number) => (v ? compact(v) : '-') },
                  ]} />
              </TableCard>
            </Col>
            <Col xs={24} xxl={12}>
              <TableCard title={t('usageTopSessions')} style={{ height: '100%' }}>
                <Table<AIUsageTop> size="small" scroll={{ x: 520 }} rowKey="id" pagination={false} dataSource={query.data.top}
                  locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} /> }}
                  columns={[
                    {
                      title: t('chatSession'), ellipsis: true,
                      render: (_, s) => <><SessionRecordLink sessionId={s.id}>{s.title || t(s.kind === 'task' ? 'taskSession' : 'chatSession')}</SessionRecordLink>{s.kind === 'task' && <Tag style={{ marginLeft: 6 }}>{t('taskSession')}</Tag>}</>,
                    },
                    { title: t('group'), dataIndex: 'group', width: 110, ellipsis: true },
                    { title: t('usageTotal'), dataIndex: 'tokens', width: 90, align: 'right', render: (v: number) => compact(v) },
                    { title: t('thLastActive'), dataIndex: 'lastAt', width: 100, render: v => <Ago iso={v} /> },
                  ]} />
              </TableCard>
            </Col>
          </Row>
        </>
      )}
    </Flex>
  )
}
