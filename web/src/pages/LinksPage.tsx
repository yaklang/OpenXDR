import { ApiOutlined, GatewayOutlined, PlusOutlined, RadarChartOutlined, RightOutlined, SafetyOutlined } from '@ant-design/icons'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { App, Badge, Button, Card, Col, Collapse, Flex, Modal, Popconfirm, Row, Skeleton, Space, Table, Tag, Typography } from 'antd'
import { useRef, useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import { checkLink, fetchContainments, fetchGateways, fetchLinks, removeLink, revokeLinkCode, type CapabilityStatus, type Containment, type PendingCode, type ProductLink } from '../api'
import { useSession } from '../app/session'
import { DecisionTag, UnblockButton } from '../components/AddressControls'
import { Ago } from '../components/Ago'
import { Clamp } from '../components/Clamp'
import { CAPABILITY_NAMES, LinkDialog } from '../components/LinkDialog'
import { LoadError } from '../components/LoadError'
import { Page, TableCard } from '../components/Page'
import { TrafficSourcesCard } from '../components/TrafficSourcesCard'
import { errText, fmtTime } from '../components/format'
import { useI18n, type MsgKey } from '../i18n'
import { IntegrationsPage } from './IntegrationsPage'

const statuses: Record<CapabilityStatus['status'], { key: MsgKey; color: 'success' | 'default' | 'warning' | 'error' }> = {
  ok: { key: 'linkHealthy', color: 'success' },
  off: { key: 'linkOff', color: 'default' },
  error: { key: 'linkError', color: 'error' },
  idle: { key: 'linkIdle', color: 'default' },
  pending: { key: 'linkPending', color: 'warning' },
}

const activityStates: Record<'ok' | 'unsupported' | 'error', { key: MsgKey; color: 'success' | 'warning' | 'error' }> = {
  ok: { key: 'trafficActivityOk', color: 'success' },
  unsupported: { key: 'trafficActivityUnsupported', color: 'warning' },
  error: { key: 'trafficActivityError', color: 'error' },
}

function CardLine({ label, children }: { label: string; children: ReactNode }) {
  return <Flex align="center" justify="space-between" gap={8} wrap style={{ borderBottom: '1px solid var(--ant-color-border-secondary)', padding: '10px 0' }}>
    <Typography.Text>{label}</Typography.Text>{children}
  </Flex>
}

function CapabilityLine({ cap, ai }: { cap: CapabilityStatus; ai: boolean }) {
  const { t } = useI18n()
  const state = statuses[cap.status]
  const activity = cap.name === 'lookup' && cap.activityStatus ? activityStates[cap.activityStatus] : undefined
  const activityText = activity
    ? (cap.activityStatus === 'error' && cap.activityError
      ? `${t('trafficActivityLabel', { state: t(activity.key) })} (${cap.activityError})`
      : t('trafficActivityLabel', { state: t(activity.key) }))
    : undefined
  return <Flex align="center" justify="space-between" gap={8} wrap style={{ borderBottom: '1px solid var(--ant-color-border-secondary)', padding: '9px 0' }}>
    <Space orientation="vertical" size={1}>
      <Typography.Text>{t(CAPABILITY_NAMES[cap.name] ?? 'linkUnknown')}</Typography.Text>
      <Badge status={state?.color ?? 'default'} text={t(state?.key ?? 'linkUnknown')} />
      {activity && activityText && <Badge status={activity.color} text={<Typography.Text type="secondary" style={{ fontSize: 12 }}>{activityText}</Typography.Text>} />}
    </Space>
    <Space orientation="vertical" align="end" size={1}>
      <Typography.Text type="secondary">{cap.lastAt ? <Ago iso={cap.lastAt} /> : t('linkNever')}</Typography.Text>
      <Space size={6}>
        {cap.name === 'actions' && <Tag>{t(ai ? 'linkAi' : 'linkPerson')}</Tag>}
        {cap.name !== 'intel' && <Typography.Text>{t(cap.name === 'alerts' ? 'linkCountAlerts' : 'linkCount', { n: cap.count24h })}</Typography.Text>}
      </Space>
    </Space>
  </Flex>
}

function Expiry({ link }: { link: ProductLink }) {
  const { t } = useI18n()
  const first = link.capabilities.flatMap(c => c.expiresAt ? [c.expiresAt] : []).sort()[0]
  if (!first) return null
  const days = (Date.parse(first) - Date.now()) / 86400000
  return <Typography.Text type={days <= 0 ? 'danger' : days < 30 ? 'warning' : 'secondary'} style={{ fontSize: 12 }}>
    {days <= 0 ? t('linkExpired') : t('linkExpires', { time: fmtTime(first).slice(0, 10) })}
  </Typography.Text>
}

function RecentBlocks() {
  const { t } = useI18n()
  const q = useQuery({ queryKey: ['containments', 1, 100, ''], queryFn: () => fetchContainments(1, 100, ''), refetchInterval: 30_000 })
  const rows = q.data?.items.filter(c => c.target && (c.kind === 'block_network' || c.kind === 'block_address')).slice(0, 10)
  return <TableCard title={t('linkRecent')} extra={<Link to="/containment">{t('linkAll')} <RightOutlined /></Link>}>
    {q.isError ? <LoadError error={q.error} onRetry={() => q.refetch()} /> :
      <Table<Containment> rowKey="id" pagination={false} dataSource={rows} loading={q.isPending} scroll={{ x: 880 }}
        locale={{ emptyText: t('linkEmptyActions') }} columns={[
          { title: t('linkSource'), width: 160, render: (_, c) => <Link className="mono" to={`/containment/addresses/${encodeURIComponent(c.target)}`}>{c.target}</Link> },
          { title: t('thTime'), width: 115, render: (_, c) => <Ago iso={c.createdAt} /> },
          { title: t('thStatus'), width: 116, render: (_, c) => <DecisionTag state={c.state} row={c} /> },
          { title: t('reason'), render: (_, c) => <Clamp text={c.reason} /> },
          { title: t('linkPoint'), width: 135, render: (_, c) => c.executor?.label || c.assetHostname || '—' },
          { title: t('linkEnd'), width: 178, render: (_, c) => fmtTime(c.expiresAt) },
          { title: '', width: 86, align: 'right', render: (_, c) => c.liftable && c.state === 'active' && !c.liftStatus &&
            <UnblockButton id={c.id} ip={c.target} point={c.executor?.label || c.assetHostname} /> },
        ]} />}
  </TableCard>
}

export function LinksPage() {
  const { t } = useI18n()
  const { groups } = useSession()
  const { message } = App.useApp()
  const client = useQueryClient()
  const [dialog, setDialog] = useState<ProductLink | 'new' | 'manual'>()
  const [review, setReview] = useState<ProductLink>()
  const [busy, setBusy] = useState<string>()
  const lock = useRef(false)
  const links = useQuery({ queryKey: ['links'], queryFn: fetchLinks, refetchInterval: q => q.state.data?.codes.length ? 5000 : 30_000 })
  const gateways = useQuery({ queryKey: ['gateways'], queryFn: fetchGateways, refetchInterval: 30_000 })
  const groupName = (id: string) => groups.find(g => g.id === id)?.name ?? '—'
  const run = async (id: string, action: () => Promise<unknown>) => {
    if (lock.current) return
    lock.current = true
    setBusy(id)
    try {
      await action()
      await client.invalidateQueries({ queryKey: ['links'] })
    } catch (e) { message.error(errText(e, t)) }
    finally { lock.current = false; setBusy(undefined) }
  }
  const check = (link: ProductLink) => run(link.id, async () => {
    const result = await checkLink(link.id)
    const failed = result.capabilities.filter(c => c.status === 'error').map(c => t(CAPABILITY_NAMES[c.name]))
    if (failed.length) message.warning([t('linkError'), ...failed].join(' · '))
    else message.success(t('linkChecked'))
  })
  return <Page title={t('navIntegrations')} subtitle={t('linkSubtitle')}
    extra={<Flex gap={8} wrap>
      <Button disabled={!links.data} onClick={() => setDialog('manual')}>{t('linkExisting')}</Button>
      <Button type="primary" icon={<PlusOutlined />} disabled={!links.data} onClick={() => setDialog('new')}>{t('linkAdd')}</Button>
    </Flex>}>
    <Flex vertical gap={16}>
      {links.isError && <LoadError error={links.error} onRetry={() => links.refetch()} />}
      {gateways.isError && <LoadError error={gateways.error} onRetry={() => gateways.refetch()} />}
      {links.isPending && <Card><Skeleton active /></Card>}
      {links.data && !!links.data.codes.length && <TableCard title={t('linkWaiting')}>
        <Table<PendingCode> rowKey="id" dataSource={links.data.codes} size="small" pagination={false} scroll={{ x: 660 }} columns={[
          { title: t('linkInstance'), render: (_, row) => <Space>{row.name}<Tag>{row.product === 'ndr' ? t('linkProbe') : row.product.toUpperCase()}</Tag></Space> },
          { title: t('group'), render: (_, row) => groupName(row.groupId) },
          { title: t('linkPick'), render: (_, row) => row.capabilities.map(c => t(CAPABILITY_NAMES[c] ?? 'linkUnknown')).join(' · ') },
          { title: t('linkEnd'), render: (_, row) => fmtTime(row.expiresAt) },
          { title: '', align: 'right', render: (_, row) => <Popconfirm title={t('linkRevokeTitle', { name: row.name })}
            okText={t('linkRevoke')} onConfirm={() => run(row.id, () => revokeLinkCode(row.id))}>
            <Button danger size="small" disabled={!!busy}>{t('linkRevoke')}</Button>
          </Popconfirm> },
        ]} />
      </TableCard>}
      {links.data && !links.data.items.length && !gateways.data?.length && <Card><Typography.Text type="secondary">{t('linkEmpty')}</Typography.Text></Card>}
      <Row gutter={[16, 16]}>
        {links.data?.items.map(link => <Col xs={24} lg={12} xl={8} key={link.id}>
          <Card size="small" style={{ height: '100%' }} styles={{ body: { paddingTop: 0 } }} title={<Space>
            {link.product === 'waf' ? <SafetyOutlined /> : <RadarChartOutlined />}{link.name}
            <Tag>{link.product === 'waf' ? 'WAF' : link.product === 'ndr' ? t('linkProbe') : t('linkUnknown')}</Tag>
          </Space>} extra={<Typography.Text type="secondary">{link.groupName}</Typography.Text>}>
            {link.capabilities.map(cap => <CapabilityLine key={cap.name} cap={cap} ai={link.aiApprove} />)}
            <Flex vertical gap={8} style={{ paddingTop: 10 }}>
              <Expiry link={link} />
              <Flex gap={8} wrap align="center">
                <Button size="small" disabled={!!busy} loading={busy === link.id} onClick={() => check(link)}>{t('linkCheck')}</Button>
                {link.capabilities.some(c => c.status === 'pending') && <Button size="small" onClick={() => setReview(link)}>{t('linkReview')}</Button>}
                <Button size="small" disabled={link.product !== 'waf' && link.product !== 'ndr'} onClick={() => setDialog(link)}>{t('linkReconnect')}</Button>
                <Popconfirm title={t('linkRemoveTitle', { name: link.name })} description={t('linkRemoveHint')}
                  okText={t('remove')} onConfirm={() => run(link.id, () => removeLink(link.id))}>
                  <Button type="text" size="small" danger disabled={!!busy}>{t('remove')}</Button>
                </Popconfirm>
              </Flex>
            </Flex>
          </Card>
        </Col>)}
        {gateways.data?.map(g => <Col xs={24} lg={12} xl={8} key={g.id}>
          <Card size="small" style={{ height: '100%' }} styles={{ body: { paddingTop: 0 } }} title={<Space><GatewayOutlined />{g.label}<Tag>{t('linkGateway')}</Tag></Space>} extra={groupName(g.groupId)}>
            <CardLine label={t('gatewayHost')}>
              <Link to={`/assets/${g.assetId}`}>{g.assetHostname}</Link>
            </CardLine>
            <CardLine label={t('thStatus')}>
              <Badge status={!g.enabled ? 'default' : g.unavailable || !g.online ? 'warning' : 'success'}
                text={t(!g.enabled ? 'linkOff' : g.unavailable === 'no_lease' ? 'cmtGatewayNoLease' : g.unavailable === 'off' ? 'cmtExecutorOff' : g.unavailable || !g.online ? 'cmtGatewayOffline' : 'linkHealthy')} />
            </CardLine>
            <CardLine label={t('gatewaySources')}>
              <Space wrap>{g.alertIntegrationIds.map(id =>
                <Tag key={id}>{links.data?.items.find(l => l.alertIntegrationId === id)?.name ?? id.slice(0, 8)}</Tag>)}
                {!g.alertIntegrationIds.length && t('linkNone')}
              </Space>
            </CardLine>
            <CardLine label={t('linkActions')}><Tag>{t(g.aiApprove ? 'linkAi' : 'linkPerson')}</Tag></CardLine>
          </Card>
        </Col>)}
      </Row>
      <RecentBlocks />
      <Collapse destroyOnHidden items={[{
        key: 'settings', label: <Space wrap><ApiOutlined />{t('linkAdvanced')}<Typography.Text type="secondary">{t('linkAdvancedHint')}</Typography.Text></Space>,
        children: <IntegrationsPage />,
      }]} />
    </Flex>
    {review?.trafficSourceId && <Modal open width={1160} title={`${t('linkReview')} · ${review.name}`} onCancel={() => setReview(undefined)} footer={null}>
      <TrafficSourcesCard reviewId={review.trafficSourceId} />
    </Modal>}
    {dialog && links.data && <LinkDialog manual={dialog === 'manual'} current={typeof dialog === 'string' ? undefined : dialog} links={links.data.items} origin={links.data.platformUrl} close={() => setDialog(undefined)} />}
  </Page>
}
