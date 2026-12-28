import { SafetyOutlined } from '@ant-design/icons'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Alert, App, Button, Empty, Form, Input, Modal, Popconfirm, Select, Space, Switch, Table, Tag, Typography } from 'antd'
import { useRef, useState } from 'react'
import { deleteExecutor, fetchAssets, fetchExecutors, saveExecutor, type ExecutorRow, type IntegrationRow } from '../api'
import { useSession } from '../app/session'
import { useI18n } from '../i18n'
import { Ago } from './Ago'
import { ExecutorTags } from './ExecutorTags'
import { LoadError } from './LoadError'
import { TableCard } from './Page'
import { TableActions } from './TableActions'
import { errText } from './format'

interface FormValues { assetId: string; alertIntegrationId?: string; label: string; enabled: boolean; aiApprove: boolean }
// 集成还能不能报告警：停用或被收回 events:write 就收不到了
const reports = (i: IntegrationRow) => i.enabled && i.scopes.includes('events:write')
interface Row { integration: IntegrationRow; executor?: ExecutorRow }

// 外部执行器：把一个授权了 actions:execute 的集成对应到它保护的主机
export function ExecutorsCard({ integrations }: { integrations: IntegrationRow[] }) {
  const { t } = useI18n()
  const { message } = App.useApp()
  const { groups } = useSession()
  const client = useQueryClient()
  const lock = useRef(false)
  const [busy, setBusy] = useState(false)
  const [editing, setEditing] = useState<Row | null>(null)
  const [form] = Form.useForm<FormValues>()
  const query = useQuery({ queryKey: ['executors'], queryFn: fetchExecutors, refetchInterval: 15_000 })
  const assets = useQuery({ queryKey: ['assets'], queryFn: () => fetchAssets(), enabled: !!editing })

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
      await client.invalidateQueries({ queryKey: ['executors'] })
      lock.current = false
      setBusy(false)
    }
  }
  const openEdit = (row: Row) => {
    form.resetFields()
    form.setFieldsValue({ assetId: row.executor?.assetId, alertIntegrationId: row.executor?.alertIntegrationId ?? undefined, label: row.executor?.label ?? '', enabled: row.executor?.enabled ?? true, aiApprove: row.executor?.aiApprove ?? false })
    setEditing(row)
  }

  const items = query.data?.items ?? []
  const rows: Row[] = integrations
    .map(integration => ({ integration, executor: items.find(x => x.integrationId === integration.id) }))
    .filter(r => r.executor || r.integration.scopes.includes('actions:execute'))
  const groupId = editing?.integration.groupIds[0]

  return (
    <TableCard>
      <Space wrap style={{ marginBottom: 8 }}>
        <SafetyOutlined style={{ fontSize: 18 }} />
        <Typography.Title level={4} style={{ margin: 0 }}>{t('executorsTitle')}</Typography.Title>
      </Space>
      <Typography.Paragraph type="secondary">{t('executorsHint')}</Typography.Paragraph>
      {query.isError ? <LoadError error={query.error} onRetry={() => query.refetch()} /> : <>
        {query.data && !query.data.enabled && <Alert type="info" showIcon title={t('executorsSwitchOff')} style={{ marginBottom: 12 }} />}
        {query.data && (
          <Typography.Paragraph>
            {t('executorPublicKey')}：{query.data.publicKey
              ? <Typography.Text code copyable style={{ overflowWrap: 'anywhere' }}>{query.data.publicKey}</Typography.Text>
              : t('executorNoKey')}
            {query.data.publicKey && <div><Typography.Text type="secondary" style={{ fontSize: 12 }}>{t('executorPublicKeyHint')}</Typography.Text></div>}
          </Typography.Paragraph>
        )}
        <Table<Row> rowKey={r => r.integration.id} dataSource={rows} loading={query.isPending} pagination={false} scroll={{ x: 800 }}
          locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t('executorEmpty')} /> }}
          columns={[
            { title: t('executorIntegration'), render: (_, r) => r.integration.name },
            { title: t('group'), render: (_, r) => r.integration.groupIds.map(id => groups.find(g => g.id === id)?.name ?? id).join(', ') || '—' },
            { title: t('executorLabel'), render: (_, r) => r.executor?.label ?? '—' },
            { title: t('executorHost'), render: (_, r) => r.executor ? r.executor.assetHostname || r.executor.assetId : '—' },
            {
              title: t('executorAlertSource'), render: (_, r) => {
                const source = integrations.find(i => i.id === r.executor?.alertIntegrationId)
                return source ? <Space size={4} wrap>{source.name}{!reports(source) && <Tag color="warning">{t('executorAlertSourceLost')}</Tag>}</Space> : '—'
              },
            },
            {
              title: t('executorState'), render: (_, { executor: x }) =>
                x ? <Space size={4} wrap><ExecutorTags enabled={x.enabled} online={x.online} />{x.aiApprove && <Tag color="purple">{t('executorAITag')}</Tag>}</Space> : <Tag>{t('executorUnset')}</Tag>,
            },
            { title: t('executorLastSeen'), render: (_, r) => r.executor?.lastSeenAt ? <Ago iso={r.executor.lastSeenAt} /> : '—' },
            {
              title: t('actions'), render: (_, r) => (
                <TableActions>
                  <Button size="small" onClick={() => openEdit(r)}>{t('executorConfigure')}</Button>
                  {r.executor && (
                    <Popconfirm title={t('executorDeleteConfirm')} onConfirm={() => run(() => deleteExecutor(r.integration.id))}>
                      <Button size="small" danger disabled={busy}>{t('executorDelete')}</Button>
                    </Popconfirm>
                  )}
                </TableActions>
              ),
            },
          ]} />
      </>}
      <Modal title={`${editing?.integration.name ?? ''} · ${t('executorsTitle')}`} open={!!editing} onCancel={() => setEditing(null)} confirmLoading={busy} okText={t('save')} onOk={() => form.submit()}>
        <Form form={form} layout="vertical" onFinish={v => run(() => saveExecutor(editing!.integration.id, { ...v, alertIntegrationId: v.alertIntegrationId ?? null, label: v.label.trim() }))}>
          <Form.Item name="assetId" label={t('executorHost')} rules={[{ required: true }]}>
            <Select showSearch={{ optionFilterProp: 'label' }} loading={assets.isPending} options={(assets.data ?? []).filter(a => a.groupId === groupId).map(a => ({ value: a.id, label: a.hostname }))} />
          </Form.Item>
          <Form.Item name="alertIntegrationId" label={t('executorAlertSource')} extra={t('executorAlertSourceHint')}>
            <Select allowClear showSearch={{ optionFilterProp: 'label' }} options={integrations.filter(i => i.id === editing?.executor?.alertIntegrationId || i.scopes.includes('events:write') && i.groupIds[0] === groupId).map(i => ({ value: i.id, label: reports(i) ? i.name : `${i.name} (${t('executorAlertSourceLost')})` }))} />
          </Form.Item>
          {assets.isError && <LoadError error={assets.error} onRetry={() => assets.refetch()} />}
          <Form.Item name="label" label={t('executorLabel')} extra={t('executorLabelHint')} rules={[{ required: true, whitespace: true, max: 100 }]}><Input maxLength={100} /></Form.Item>
          <Form.Item name="enabled" label={t('executorEnabled')} extra={t('executorEnabledHint')} valuePropName="checked"><Switch /></Form.Item>
          <Form.Item name="aiApprove" label={t('executorAIApprove')} extra={t('executorAIApproveHint')} valuePropName="checked"><Switch /></Form.Item>
        </Form>
      </Modal>
    </TableCard>
  )
}
