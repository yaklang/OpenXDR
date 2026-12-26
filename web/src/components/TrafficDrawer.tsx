import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Alert, Button, Descriptions, Drawer, Empty, Flex, Input, Result, Space, Table, Tabs, Tag, Typography } from 'antd'
import { useState } from 'react'
import { fetchAlertTraffic, type AlertRow, type TrafficAnswer, type TrafficEndpoint, type TrafficQuery, type TrafficRecord, type TrafficSession } from '../api'
import { useI18n, type MsgKey } from '../i18n'
import { Refreshed } from './Ago'
import { LoadError } from './LoadError'
import { useWideTable } from './Page'
import { fmtTime } from './format'
import { fmtBytes } from './HostResources'

// retry：过一会儿或收窄后可能就查得到；其余是这条告警本身或配置决定的，重试没用
const REASONS: Record<string, { key: MsgKey; retry?: boolean }> = {
  disabled: { key: 'trafficReason_disabled' },
  no_source: { key: 'trafficReason_no_source' },
  multi_group: { key: 'trafficReason_multi_group' },
  no_asset: { key: 'trafficReason_no_asset' },
  no_address: { key: 'trafficReason_no_address' },
  asset_moved: { key: 'trafficReason_asset_moved' },
  not_connector: { key: 'trafficReason_not_connector' },
  busy: { key: 'trafficReason_busy', retry: true },
  circuit_open: { key: 'trafficReason_circuit_open', retry: true },
  timeout: { key: 'trafficReason_timeout', retry: true },
  source_error: { key: 'trafficReason_source_error', retry: true },
  invalid_answer: { key: 'trafficReason_invalid_answer', retry: true },
}

// 合同（traffic-query-v1）里各协议的字段，按阅读顺序
const FIELDS = [
  'method', 'host', 'path', 'query', 'type', 'answers', 'rcode', 'serverName', 'version', 'operation', 'share', 'fileName',
  'messageType', 'user', 'domain', 'client', 'service', 'workstation', 'targetName', 'status', 'error', 'userAgent', 'requestBytes', 'responseBytes',
  'clientVersion', 'serverVersion', 'hostKeyFingerprint', 'certificateSubject', 'certificateIssuer', 'ja3', 'ja4', 'ja3s',
] as const

const endpoint = (e: TrafficEndpoint) => e.port === undefined ? e.ip : `${e.ip.includes(':') ? `[${e.ip}]` : e.ip}:${e.port}`
const protocols = (r: { transport?: string; protocol?: string }) => [...new Set([r.transport, r.protocol].filter(Boolean))].join(' / ')

// 告警自己那条会话的 Community ID，探测类产品多半会带；WAF 之类没有。超过 64 字符的接口不收
const alertSession = (a: AlertRow) =>
  (a.event as { evidences?: { connection_info?: { community_uid?: string } }[] } | null)?.evidences
    ?.map(e => e.connection_info?.community_uid).find(id => id && id.length <= 64)

export function TrafficDrawer({ incidentId, alert, onClose }: { incidentId: string; alert?: AlertRow; onClose: () => void }) {
  const { t } = useI18n()
  return (
    <Drawer open={!!alert} onClose={onClose} size={useWideTable() ? 960 : '100%'} title={t('trafficTitle')} destroyOnHidden>
      {alert && <AlertTraffic key={alert.id} incidentId={incidentId} alert={alert} />}
    </Drawer>
  )
}

function AlertTraffic({ incidentId, alert }: { incidentId: string; alert: AlertRow }) {
  const { t } = useI18n()
  const [view, setView] = useState<TrafficQuery['view']>('sessions')
  const [filter, setFilter] = useState({ peer: '', protocol: '' })
  // 默认只看告警那条会话：忙的主机上最近 50 条早把它淹了。按 Community ID 查时不再叠加对端与协议
  const own = alertSession(alert)
  const [communityId, setCommunityId] = useState(own)
  const params: TrafficQuery = communityId ? { view, communityId } : { view, ...filter }
  // 每次查询都打到外部产品并记审计：查到的不自动重取，失败也不自动重试
  const query = useQuery({
    queryKey: ['alertTraffic', incidentId, alert.id, params],
    queryFn: ({ signal }) => fetchAlertTraffic(incidentId, alert.id, params, signal),
    staleTime: q => q.state.data?.status === 'ok' ? Infinity : 0,
    placeholderData: keepPreviousData,
    retry: false,
    refetchOnReconnect: false,
  })
  // 换条件时先留着上次的查询范围，结果区等新数据
  const answer = query.isPlaceholderData ? undefined : query.data
  const loading = query.isPending || query.isPlaceholderData
  const fixed = answer?.status === 'unavailable' && REASONS[answer.reason] && !REASONS[answer.reason].retry

  return (
    <Space orientation="vertical" size={12} style={{ width: '100%' }}>
      <Typography.Text strong>{alert.ruleTitle ?? alert.ruleId}</Typography.Text>
      <Alert type="info" showIcon title={t('trafficNotice')} />
      {fixed ? <Unavailable reason={answer.reason} /> : <>
        {query.data?.status === 'ok' && <Scope answer={query.data} />}
        <Tabs activeKey={view} onChange={k => setView(k as TrafficQuery['view'])} tabBarStyle={{ marginBottom: 0 }}
          tabBarExtraContent={<Refreshed at={query.dataUpdatedAt} fetching={query.isFetching} onRefresh={() => query.refetch()} />}
          items={[{ key: 'sessions', label: t('trafficSessions') }, { key: 'records', label: t('trafficRecords') }]} />
        {params.communityId
          ? <div><Tag closable color="blue" className="mono" style={{ whiteSpace: 'normal', overflowWrap: 'anywhere' }} onClose={() => setCommunityId(undefined)}>{params.communityId === own ? t('trafficAlertSession') : t('trafficOneSession', { id: params.communityId })}</Tag></div>
          : <TrafficFilter value={filter} busy={query.isFetching} onApply={setFilter} onOwn={own ? () => setCommunityId(own) : undefined} />}
        {query.isError ? <LoadError error={query.error} onRetry={() => query.refetch()} />
          : answer?.status === 'unavailable' ? <Unavailable reason={answer.reason} busy={query.isFetching} onRetry={() => query.refetch()} />
            : <>
              {answer?.truncated && <Alert type="warning" showIcon title={t('trafficTruncated', { n: (answer.sessions ?? answer.records ?? []).length })} style={{ marginBottom: 12 }} />}
              {view === 'sessions'
                ? <Sessions rows={answer?.sessions} loading={loading} onRecords={id => { setCommunityId(id); setView('records') }} />
                : <Records rows={answer?.records} loading={loading} />}
            </>}
      </>}
    </Space>
  )
}

function Unavailable({ reason, busy, onRetry }: { reason: string; busy?: boolean; onRetry?: () => void }) {
  const { t } = useI18n()
  const known = REASONS[reason]
  return (
    <Result status="info" title={t('trafficUnavailable')} subTitle={known ? t(known.key) : t('trafficReasonUnknown', { reason })}
      extra={onRetry && <Button loading={busy} onClick={onRetry}>{t('retry')}</Button>} />
  )
}

function TrafficFilter({ value, busy, onApply, onOwn }: { value: { peer: string; protocol: string }; busy: boolean; onApply: (v: { peer: string; protocol: string }) => void; onOwn?: () => void }) {
  const { t } = useI18n()
  const [draft, setDraft] = useState(value)
  const apply = (v: typeof draft) => {
    const next = { peer: v.peer.trim(), protocol: v.protocol.trim().toLowerCase() }
    setDraft(next)
    onApply(next)
  }
  return (
    <Flex gap={8} wrap>
      <Input aria-label={t('trafficPeer')} placeholder={t('trafficPeer')} className="mono" style={{ flex: '1 1 180px', maxWidth: 280 }}
        value={draft.peer} onChange={e => setDraft({ ...draft, peer: e.target.value })} onPressEnter={() => apply(draft)} />
      <Input aria-label={t('trafficProtocol')} placeholder={t('trafficProtocol')} maxLength={32} className="mono" style={{ flex: '1 1 120px', maxWidth: 180 }}
        value={draft.protocol} onChange={e => setDraft({ ...draft, protocol: e.target.value })} onPressEnter={() => apply(draft)} />
      <Button loading={busy} onClick={() => apply(draft)}>{t('trafficApply')}</Button>
      {(value.peer || value.protocol) && <Button type="text" onClick={() => apply({ peer: '', protocol: '' })}>{t('resetFilters')}</Button>}
      {onOwn && <Button type="link" onClick={onOwn}>{t('trafficAlertSession')}</Button>}
    </Flex>
  )
}

// 查的是谁、哪段时间、来自哪个源，以及时间有没有裁剪
function Scope({ answer }: { answer: Extract<TrafficAnswer, { status: 'ok' }> }) {
  const { t } = useI18n()
  return <>
    <Descriptions size="small" column={{ xs: 1, md: 3 }} items={[
      { key: 'address', label: t('trafficAddress'), children: <span className="mono">{answer.address}</span> },
      { key: 'range', label: t('trafficRange'), children: `${fmtTime(answer.from)} → ${fmtTime(answer.to)}` },
      { key: 'source', label: t('trafficSource'), children: answer.source },
    ]} />
    {answer.clipped && <Alert type="warning" showIcon title={t('trafficClipped')} style={{ marginTop: 12 }} />}
  </>
}

function Endpoints({ row }: { row: TrafficSession | TrafficRecord }) {
  return <span className="mono" style={{ fontSize: 12, overflowWrap: 'anywhere' }}>{endpoint(row.source)}<br />→{'\u00a0'}{endpoint(row.destination)}</span>
}

function Sessions({ rows, loading, onRecords }: { rows?: TrafficSession[]; loading: boolean; onRecords: (communityId: string) => void }) {
  const { t } = useI18n()
  const both = (toDestination: number | undefined, toSource: number | undefined, format: (n: number) => string) => (
    <span style={{ whiteSpace: 'nowrap', fontSize: 12 }}>
      {t('trafficToDestination')} {toDestination === undefined ? '-' : format(toDestination)}<br />
      {t('trafficToSource')} {toSource === undefined ? '-' : format(toSource)}
    </span>
  )
  return (
    <Table<TrafficSession> size="small" rowKey="id" dataSource={rows} loading={loading} pagination={false} scroll={{ x: 920 }}
      locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={loading ? '' : t('trafficNoSessions')} /> }}
      columns={[
        { title: t('trafficTime'), width: 165, render: (_, r) => <span style={{ fontSize: 12 }}>{fmtTime(r.start)}<br />→ {fmtTime(r.end)}</span> },
        { title: t('trafficEndpoints'), render: (_, r) => <Endpoints row={r} /> },
        { title: t('trafficProtocolCol'), width: 100, render: (_, r) => protocols(r) },
        { title: t('trafficBytes'), width: 150, render: (_, r) => both(r.bytesToDestination, r.bytesToSource, fmtBytes) },
        { title: t('trafficPackets'), width: 130, render: (_, r) => both(r.packetsToDestination, r.packetsToSource, n => n.toLocaleString()) },
        { title: t('trafficClose'), width: 100, render: (_, r) => r.closeReason || '-' },
        { title: '', width: 90, render: (_, r) => r.communityId && <Button type="link" size="small" style={{ paddingInline: 0 }} onClick={() => onRecords(r.communityId!)}>{t('trafficSessionRecords')}</Button> },
      ]} />
  )
}

function Records({ rows, loading }: { rows?: TrafficRecord[]; loading: boolean }) {
  const { t } = useI18n()
  return (
    <Table<TrafficRecord> size="small" rowKey="id" dataSource={rows} loading={loading} pagination={false} scroll={{ x: 760 }}
      locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={loading ? '' : t('trafficNoRecords')} /> }}
      columns={[
        { title: t('trafficTime'), width: 155, render: (_, r) => <span style={{ fontSize: 12 }}>{fmtTime(r.time)}</span> },
        { title: t('trafficProtocolCol'), width: 100, render: (_, r) => protocols(r) },
        { title: t('trafficEndpoints'), width: 210, render: (_, r) => <Endpoints row={r} /> },
        { title: t('trafficContent'), render: (_, r) => <RecordFields fields={r.fields} /> },
      ]} />
  )
}

// 外部文本只当纯文本显示，不识别链接
function RecordFields({ fields = {} }: { fields?: TrafficRecord['fields'] }) {
  const { t } = useI18n()
  const shown = FIELDS.filter(k => fields[k] !== undefined && fields[k] !== '')
  if (shown.length === 0) return <Typography.Text type="secondary">{t('trafficNoFields')}</Typography.Text>
  return shown.map(k => {
    const v = fields[k]
    return (
      <div key={k} style={{ fontSize: 12, overflowWrap: 'anywhere' }}>
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>{t(`trafficField_${k}`)}</Typography.Text>{' '}
        <span className="mono">{Array.isArray(v) ? v.join(', ') : String(v)}</span>
      </div>
    )
  })
}
