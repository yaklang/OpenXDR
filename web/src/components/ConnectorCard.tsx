import { useQuery } from '@tanstack/react-query'
import { Alert, Space, Table, Tag, Typography } from 'antd'
import { Link } from 'react-router'
import { fetchRunParams, type IntegrationRow } from '../api'
import { useSession } from '../app/session'
import { useI18n } from '../i18n'
import { Ago } from './Ago'
import { LoadError } from './LoadError'
import { TableCard } from './Page'

const ENDPOINT = '/api/integration/v1/events'

// 通用连接器：入口开没开、怎么接、已接入的各自近况。rows 是集成列表，能写事件的才有 connector
export function ConnectorCard({ rows }: { rows: IntegrationRow[] }) {
  const { t } = useI18n()
  const { groups } = useSession()
  const params = useQuery({ queryKey: ['runparams'], queryFn: fetchRunParams })
  const on = params.data?.find(p => p.key === 'CONNECTOR_INGEST_ENABLED')?.value === 'true'
  const connectors = rows.filter(r => r.connector)
  const settings = <Link to="/settings?tab=params">{t('connectorSettings')}</Link>
  return <TableCard>
    <Space style={{ marginBottom: 12 }} wrap>
      <Typography.Title level={4} style={{ margin: 0 }}>{t('connectorTitle')}</Typography.Title>
      {params.data && <Tag color={on ? 'green' : 'default'}>{t(on ? 'connectorOn' : 'connectorOff')}</Tag>}
      {on && settings}
    </Space>
    <Typography.Paragraph type="secondary">{t('connectorHint')}</Typography.Paragraph>
    {params.isError && <LoadError error={params.error} onRetry={() => params.refetch()} />}
    {params.data && !on && <Alert type="info" showIcon title={t('connectorOffHint')} action={settings} style={{ marginBottom: 12 }} />}
    <Typography.Paragraph>
      <ol style={{ margin: 0, paddingInlineStart: 20 }}>
        <li>{t('connectorStepCreate')}</li>
        <li>{t('connectorStepToken')}</li>
        <li>{t('connectorStepSend')} <Typography.Text code copyable={{ text: `${location.origin}${ENDPOINT}` }}>POST {ENDPOINT}</Typography.Text></li>
      </ol>
    </Typography.Paragraph>
    <Typography.Paragraph type="secondary">{t('connectorGuide')} <Typography.Text code>documentation/07-platform/connector-guide.md</Typography.Text></Typography.Paragraph>
    {connectors.length > 0 && <Table<IntegrationRow> rowKey="id" size="small" dataSource={connectors} pagination={false} scroll={{ x: 640 }} columns={[
      { title: t('integrationName'), dataIndex: 'name', render: (v, r) => <Space size={4}>{v}{!r.enabled && <Tag>{t('integrationOff')}</Tag>}</Space> },
      { title: t('group'), render: (_, r) => r.groupIds.map(id => groups.find(g => g.id === id)?.name ?? id).join(', ') || '—' },
      { title: t('connectorTokenUsed'), render: (_, r) => <Ago iso={r.connector!.lastUsedAt} /> },
      { title: t('connectorAlerts24h'), align: 'right', render: (_, r) => r.connector!.alerts24h },
      { title: t('connectorLastAlert'), render: (_, r) => <Ago iso={r.connector!.lastAlertAt} /> },
    ]} />}
  </TableCard>
}
