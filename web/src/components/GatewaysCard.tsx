import { CloudServerOutlined } from '@ant-design/icons'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { App, Button, Empty, Form, Input, Modal, Popconfirm, Select, Space, Switch, Table, Tag, Typography } from 'antd'
import { useRef, useState } from 'react'
import { deleteGateway, fetchAssets, fetchGateways, saveGateway, type GatewayInput, type GatewayRow, type IntegrationRow } from '../api'
import { useSession } from '../app/session'
import { useI18n } from '../i18n'
import { ExecutorTags } from './ExecutorTags'
import { LoadError } from './LoadError'
import { TableCard } from './Page'
import { TableActions } from './TableActions'
import { errText } from './format'

const reports = (i: IntegrationRow) => i.enabled && i.scopes.includes('events:write')

// 网关封锁点：流量探针的证据经 AI 判断后，在公网入口主机上封锁来源
export function GatewaysCard({ integrations }: { integrations: IntegrationRow[] }) {
  const { t } = useI18n()
  const { message } = App.useApp()
  const { groups } = useSession()
  const client = useQueryClient()
  const lock = useRef(false)
  const [busy, setBusy] = useState(false)
  const [editing, setEditing] = useState<GatewayRow | 'new' | null>(null)
  const [form] = Form.useForm<GatewayInput>()
  const query = useQuery({ queryKey: ['gateways'], queryFn: fetchGateways, refetchInterval: 15_000 })
  const assets = useQuery({ queryKey: ['assets'], queryFn: () => fetchAssets(), enabled: !!editing })
  const assetId = Form.useWatch('assetId', form)
  const current = editing === 'new' ? undefined : editing ?? undefined
  const groupId = assets.data?.find(a => a.id === assetId)?.groupId

  const run = async (fn: () => Promise<unknown>) => {
    if (lock.current) return
    lock.current = true
    setBusy(true)
    try {
      await fn()
      setEditing(null)
      message.success(t('executorSaved'))
    } catch (e) {
      message.error(errText(e, t))
    } finally {
      await client.invalidateQueries({ queryKey: ['gateways'] })
      lock.current = false
      setBusy(false)
    }
  }
  const openEdit = (row: GatewayRow | 'new') => {
    const g = row === 'new' ? undefined : row
    form.resetFields()
    form.setFieldsValue({ assetId: g?.assetId, label: g?.label ?? '', alertIntegrationIds: g?.alertIntegrationIds ?? [], enabled: g?.enabled ?? true, aiApprove: g?.aiApprove ?? false, trustForwarded: g?.trustForwarded ?? false })
    setEditing(row)
  }
  const sourceName = (i: IntegrationRow) => reports(i) ? i.name : `${i.name} (${t('executorAlertSourceLost')})`

  return (
    <TableCard>
      <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap', marginBottom: 8 }}>
        <Space wrap>
          <CloudServerOutlined style={{ fontSize: 18 }} />
          <Typography.Title level={4} style={{ margin: 0 }}>{t('gatewaysTitle')}</Typography.Title>
        </Space>
        <Button onClick={() => openEdit('new')}>{t('gatewayAdd')}</Button>
      </div>
      <Typography.Paragraph type="secondary">{t('gatewaysHint')}</Typography.Paragraph>
      {query.isError ? <LoadError error={query.error} onRetry={() => query.refetch()} /> : (
        <Table<GatewayRow> rowKey="id" dataSource={query.data} loading={query.isPending} pagination={false} scroll={{ x: 800 }}
          locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t('gatewayEmpty')} /> }}
          columns={[
            { title: t('gatewayLabel'), dataIndex: 'label' },
            { title: t('group'), render: (_, g) => groups.find(x => x.id === g.groupId)?.name ?? g.groupId },
            { title: t('gatewayHost'), render: (_, g) => g.assetHostname || g.assetId },
            { title: t('gatewaySources'), render: (_, g) => g.alertIntegrationIds.map(id => { const i = integrations.find(x => x.id === id); return i ? sourceName(i) : id }).join(', ') || '—' },
            {
              title: t('executorState'), render: (_, g) => (
                <Space size={4} wrap>
                  <ExecutorTags enabled={g.enabled} online={g.online} />
                  {g.unavailable === 'no_lease' && <Tag color="warning">{t('gatewayNoLease')}</Tag>}
                  {g.aiApprove && <Tag color="purple">{t('executorAITag')}</Tag>}
                </Space>
              ),
            },
            {
              title: t('actions'), render: (_, g) => (
                <TableActions>
                  <Button size="small" onClick={() => openEdit(g)}>{t('executorConfigure')}</Button>
                  <Popconfirm title={t('gatewayDeleteConfirm')} onConfirm={() => run(() => deleteGateway(g.id))}>
                    <Button size="small" danger disabled={busy}>{t('executorDelete')}</Button>
                  </Popconfirm>
                </TableActions>
              ),
            },
          ]} />
      )}
      <Modal title={current?.label ?? t('gatewayAdd')} open={!!editing} onCancel={() => setEditing(null)} confirmLoading={busy} okText={t('save')} onOk={() => form.submit()}>
        <Form form={form} layout="vertical" onFinish={v => run(() => saveGateway(current?.id, { ...v, label: v.label.trim() }))}>
          <Form.Item name="label" label={t('gatewayLabel')} extra={t('executorLabelHint')} rules={[{ required: true, whitespace: true, max: 100 }]}><Input maxLength={100} /></Form.Item>
          <Form.Item name="assetId" label={t('gatewayHost')} rules={[{ required: true }]}>
            <Select showSearch={{ optionFilterProp: 'label' }} loading={assets.isPending} onChange={() => form.setFieldsValue({ alertIntegrationIds: [], trustForwarded: false })}
              options={(assets.data ?? []).filter(a => a.groupId).map(a => ({ value: a.id, label: a.hostname }))} />
          </Form.Item>
          {assets.isError && <LoadError error={assets.error} onRetry={() => assets.refetch()} />}
          <Form.Item name="alertIntegrationIds" label={t('gatewaySources')} extra={t('gatewaySourcesHint')}>
            <Select mode="multiple" maxCount={10} disabled={!groupId} showSearch={{ optionFilterProp: 'label' }}
              options={integrations.filter(i => current?.alertIntegrationIds.includes(i.id) || i.scopes.includes('events:write') && i.groupIds[0] === groupId).map(i => ({ value: i.id, label: sourceName(i) }))} />
          </Form.Item>
          <Form.Item name="enabled" label={t('executorEnabled')} extra={t('gatewayEnabledHint')} valuePropName="checked"><Switch /></Form.Item>
          <Form.Item name="aiApprove" label={t('executorAIApprove')} extra={t('gatewayAIApproveHint')} valuePropName="checked"><Switch /></Form.Item>
          <Form.Item name="trustForwarded" label={t('gatewayTrustForwarded')} extra={t('gatewayTrustForwardedHint')} valuePropName="checked"><Switch /></Form.Item>
        </Form>
      </Modal>
    </TableCard>
  )
}
