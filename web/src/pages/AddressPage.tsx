import { useQuery } from '@tanstack/react-query'
import { Alert, Card, Col, Descriptions, Flex, Row, Skeleton, Space, Table, Timeline, Typography } from 'antd'
import { Link, useParams } from 'react-router'
import { fetchAddress, type AddressDecision, type AddressEvidence } from '../api'
import { useSession } from '../app/session'
import { DecisionTag, UnblockButton, VerificationTag } from '../components/AddressControls'
import { Clamp } from '../components/Clamp'
import { LoadError } from '../components/LoadError'
import { Page, TableCard } from '../components/Page'
import { fmtTime } from '../components/format'
import { useI18n } from '../i18n'

export function AddressPage() {
  const { ip = '' } = useParams()
  const { t } = useI18n()
  const { groups } = useSession()
  const q = useQuery({ queryKey: ['address', ip], queryFn: () => fetchAddress(ip), refetchInterval: 30_000 })
  const data = q.data
  const active = data?.history.filter(c => c.state === 'active') ?? []
  const truncated = data && data.total > data.history.length
  const groupName = (id?: string) => groups.find(g => g.id === id)?.name ?? '—'
  const approver = (c: AddressDecision) => c.approver ? t(({ ai: 'linkAi', person: 'linkPerson', auto: 'linkAuto' } as const)[c.approver] ?? 'linkUnknown') : '—'
  const timeline = data?.history.flatMap(c => [
    { time: c.createdAt, content: <Space wrap>{t('linkRecorded')} · {c.point}{c.approver && <> · {approver(c)}</>}</Space> },
    ...(c.verify && c.verifiedAt ? [{ time: c.verifiedAt, content: <Space><VerificationTag result={c.verify} />{c.point}</Space> }] : []),
    ...(c.endedAt ? [{ time: c.endedAt, content: <Space wrap><DecisionTag state={c.state} />{c.point}</Space> }] : []),
  ]).sort((a, b) => Date.parse(b.time) - Date.parse(a.time)).slice(0, 6)
  const codes = [...new Set(data?.evidence.flatMap(a => a.httpStatus ? [a.httpStatus] : []))]
  return <Page title={<span className="mono">{ip}</span>} crumb={ip}
    subtitle={truncated ? t('linkLast100', { n: data.total }) : data && t('linkBlocked', { n: active.length })} extra={<Link to="/containment">{t('linkAll')}</Link>}>
    {q.isError && <LoadError error={q.error} onRetry={() => q.refetch()} />}
    {q.isPending && <Card><Skeleton active /></Card>}
    {data && <Flex vertical gap={16}>
      {data.otherCount > 0 && <Alert showIcon type="info" title={t('linkOther', { n: data.otherCount })} />}
      <Card size="small">
        <Descriptions size="small" column={{ xs: 1, md: 2, xl: 4 }} items={[
          { label: t('linkOrg'), children: [data.country, data.org].filter(Boolean).join(' · ') || t('linkUnknown') },
          { label: t('linkOwners'), children: data.owners.join(' · ') || t('linkNone') },
          { label: t('linkLogins'), children: data.logins7d },
          { label: t('linkHistory'), children: data.total },
        ]} />
      </Card>
      {active.map(c => <Card size="small" key={c.id}>
        <Flex align="center" justify="space-between" wrap gap={10}>
          <Space wrap>
            <DecisionTag state={c.state} />
            <Typography.Text strong>{c.point}</Typography.Text>
            <Typography.Text type="secondary">{groupName(c.groupId)} · {approver(c)}</Typography.Text>
            {c.verify && <VerificationTag result={c.verify} />}
          </Space>
          <Space wrap>
            {c.expiresAt && <Typography.Text>{t('linkEnd')} · {fmtTime(c.expiresAt)}</Typography.Text>}
            {c.liftable && <UnblockButton id={c.id} ip={ip} point={c.point} />}
          </Space>
        </Flex>
        {c.reason && <div style={{ marginTop: 8 }}><Clamp text={c.reason} /></div>}
      </Card>)}
      <Row gutter={[16, 16]}>
        <Col xs={24} xl={7} xxl={8}>
          <Card title={t('linkTimeline')} size="small">
            {timeline?.length ? <Timeline items={timeline.map(event => ({
              content: <Flex vertical gap={4}><Typography.Text type="secondary" className="mono">{fmtTime(event.time)}</Typography.Text>{event.content}</Flex>,
            }))} /> : <Typography.Text type="secondary">{t('linkNoHistory')}</Typography.Text>}
          </Card>
        </Col>
        <Col xs={24} xl={17} xxl={16}>
          <Flex vertical gap={16}>
            <TableCard title={t('linkEvidence')}>
              <Table<AddressEvidence & { key: number }> dataSource={data.evidence.map((a, key) => ({ ...a, key }))} size="small"
                pagination={{ pageSize: 6, hideOnSinglePage: true, showSizeChanger: false }} scroll={{ x: 640 }} locale={{ emptyText: t('linkNoAlerts') }}
                columns={[
                  { title: t('thSource'), width: 120, render: (_, a) => <><div>{a.source}</div><Typography.Text type="secondary">{groupName(a.groupId)}</Typography.Text></> },
                  { title: t('thRule'), render: (_, a) => <>
                    <Clamp text={a.ruleName || a.rule.replace(/^ext:[a-f0-9-]{36}:/i, '')} />
                    {a.path && <Typography.Text type="secondary" className="mono" style={{ fontSize: 12 }}>{[a.method, a.path].filter(Boolean).join(' ')}</Typography.Text>}
                  </> },
                  { title: t('linkWebsite'), width: 120, render: (_, a) => a.site || '—' },
                  { title: 'HTTP', width: 70, render: (_, a) => a.httpStatus || '—' },
                  { title: t('thCount'), width: 70, align: 'right', render: (_, a) => a.hits ? <>{a.count}<Typography.Text type="secondary" style={{ fontSize: 12 }}> ({a.hits})</Typography.Text></> : a.count },
                  { title: t('thLast'), width: 175, render: (_, a) => <><div className="mono">{fmtTime(a.lastAt)}</div>{a.incidentId && <Link to={`/incidents/${a.incidentId}`}>{t('linkOpenIncident')}</Link>}</> },
                ]} />
            </TableCard>
            <Card size="small" title={t('linkResult')}>
              {codes.length ? <span className="mono">HTTP {codes.join(' · ')}</span> : <Typography.Text type="secondary">{t('linkNoResult')}</Typography.Text>}
            </Card>
          </Flex>
        </Col>
      </Row>
      <TableCard title={t('linkHistory')} extra={truncated && t('linkLast100', { n: data.total })}>
        <Table<AddressDecision> rowKey="id" size="small" dataSource={data.history} scroll={{ x: 980 }}
          pagination={{ pageSize: 10, hideOnSinglePage: true, showSizeChanger: false }} locale={{ emptyText: t('linkNoHistory') }} columns={[
            { title: t('thTime'), width: 165, render: (_, c) => fmtTime(c.createdAt) },
            { title: t('linkPoint'), width: 150, render: (_, c) => <><div>{c.point}</div><Typography.Text type="secondary">{groupName(c.groupId)}</Typography.Text></> },
            { title: t('thStatus'), width: 120, render: (_, c) => <DecisionTag state={c.state} /> },
            { title: t('linkReviewBy'), width: 115, render: (_, c) => approver(c) },
            { title: t('reason'), render: (_, c) => <Clamp text={c.reason || '—'} /> },
            { title: t('linkVerify'), width: 145, render: (_, c) => c.verify ? <VerificationTag result={c.verify} /> : '—' },
            { title: t('linkEnd'), width: 165, render: (_, c) => fmtTime(c.expiresAt) },
          ]} />
      </TableCard>
    </Flex>}
  </Page>
}
