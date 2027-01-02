import { PartitionOutlined, PlusOutlined } from '@ant-design/icons'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Alert, App, Button, Checkbox, Empty, Form, Input, Modal, Popconfirm, Select, Space, Switch, Table, Tag, Typography } from 'antd'
import { useRef, useState } from 'react'
import { Link } from 'react-router'
import { deleteTrafficSource, fetchTrafficSources, saveTrafficSource, testTrafficSource, type TrafficSourceRow } from '../api'
import { useSession } from '../app/session'
import { useI18n } from '../i18n'
import { Ago, Refreshed } from './Ago'
import { LoadError } from './LoadError'
import { TableCard } from './Page'
import { TableActions } from './TableActions'
import { errText } from './format'

interface FormValues { name: string; groupId: string; url: string; token: string; ca: string; clearCa: boolean; enabled: boolean }

// 成功与失败各记一个时刻，只有失败更晚才算当前有问题
const failing = (row: TrafficSourceRow) => !!row.lastErrorAt && (!row.lastSuccessAt || Date.parse(row.lastErrorAt) > Date.parse(row.lastSuccessAt))

export function TrafficSourcesCard({ reviewId }: { reviewId?: string }) {
  const { t } = useI18n()
  const { message } = App.useApp()
  const { groups } = useSession()
  const client = useQueryClient()
  const lock = useRef(false)
  const [busy, setBusy] = useState(false)
  const [testingId, setTestingId] = useState<string | null>(null)
  const [editing, setEditing] = useState<TrafficSourceRow | 'new' | null>(null)
  const [form] = Form.useForm<FormValues>()
  const url = Form.useWatch('url', form)
  const query = useQuery({ queryKey: ['trafficSources'], queryFn: fetchTrafficSources })

  const run = async (fn: () => Promise<void>) => {
    if (lock.current) return
    lock.current = true
    setBusy(true)
    try {
      await fn()
    } catch (e) {
      message.error(errText(e, t))
    } finally {
      await Promise.all(['trafficSources', 'links'].map(key => client.invalidateQueries({ queryKey: [key] })))
      lock.current = false
      setBusy(false)
      setTestingId(null)
    }
  }

  const openEdit = (row?: TrafficSourceRow) => {
    form.resetFields()
    form.setFieldsValue({ name: row?.name ?? '', groupId: row?.groupId, url: row?.url ?? '', token: '', ca: '', clearCa: false, enabled: row?.enabled ?? true })
    setEditing(row ?? 'new')
  }

  const test = (row: TrafficSourceRow) => run(async () => {
    setTestingId(row.id)
    const res = await testTrafficSource(row.id)
    if (res.ok) message.success(t('trafficSourceTestOk'))
    else message.error(t('trafficSourceTestFailed', { error: res.error ?? '-' }))
  })

  const vaultConfigured = query.data?.vaultConfigured ?? true
  const items = query.data?.items ?? []
  const saved = editing && editing !== 'new' ? editing : undefined
  const urlChanged = !!saved && !!url && url.trim() !== saved.url
  const settings = <Link to="/settings?tab=params">{t('connectorSettings')}</Link>

  const submit = (v: FormValues) => run(async () => {
    await saveTrafficSource({
      name: v.name.trim(),
      ...(saved ? {} : { groupId: v.groupId }),
      url: v.url.trim(),
      ...(v.token ? { token: v.token } : {}),
      ...(v.clearCa ? { ca: '' } : v.ca.trim() ? { ca: v.ca } : {}),
      enabled: v.enabled,
    }, saved?.id)
    setEditing(null)
  })

  return (
    <TableCard>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12, marginBottom: 8 }}>
        <Space wrap>
          <PartitionOutlined style={{ fontSize: 18 }} />
          <Typography.Title level={4} style={{ margin: 0 }}>{t('trafficSourcesTitle')}</Typography.Title>
          {query.data && <Tag color={query.data.lookupEnabled ? 'green' : 'default'}>{t(query.data.lookupEnabled ? 'trafficLookupOn' : 'trafficLookupOff')}</Tag>}
          <Refreshed at={query.dataUpdatedAt} fetching={query.isFetching} onRefresh={() => query.refetch()} />
        </Space>
        {!reviewId && <Button icon={<PlusOutlined />} disabled={!query.data?.vaultConfigured} onClick={() => openEdit()}>{t('trafficSourceAdd')}</Button>}
      </div>
      <Typography.Paragraph type="secondary" style={{ marginBottom: 12 }}>{t('trafficSourcesHint')}</Typography.Paragraph>
      {!vaultConfigured && <Alert type="warning" showIcon title={t('trafficNoVault')} style={{ marginBottom: 12 }} />}
      {query.data && !query.data.lookupEnabled && <Alert type="info" showIcon title={t('trafficLookupOffHint')} action={settings} style={{ marginBottom: 12 }} />}
      {query.isError ? (
        <LoadError error={query.error} onRetry={() => query.refetch()} />
      ) : (
        <Table<TrafficSourceRow>
          size="small"
          rowKey="id"
          loading={query.isPending}
          dataSource={reviewId ? items.filter(i => i.id === reviewId) : items}
          pagination={false}
          scroll={{ x: 1110 }}
          locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t('trafficSourceEmpty')} /> }}
          columns={[
            {
              title: t('integrationName'),
              render: (_, row) => (
                <Space orientation="vertical" size={0}>
                  <Typography.Text strong>{row.name}</Typography.Text>
                  <Typography.Text type="secondary" className="mono" style={{ fontSize: 12, overflowWrap: 'anywhere' }}>{row.url}</Typography.Text>
                </Space>
              ),
            },
            { title: t('group'), dataIndex: 'groupName', width: 120 },
            {
              title: t('trafficSourceToken'),
              width: 150,
              render: (_, row) => <Tag color="blue">{t('changeSourceTokenConfigured', { hint: row.tokenHint })}</Tag>,
            },
            {
              title: t('trafficSourceEnabled'),
              width: 90,
              render: (_, row) => <Tag color={row.enabled ? 'green' : 'default'}>{t(row.enabled ? 'integrationOn' : 'integrationOff')}</Tag>,
            },
            {
              title: t('trafficSourceState'),
              width: 180,
              render: (_, row) => failing(row) ? (
                <Space orientation="vertical" size={2}>
                  <span>{t('trafficSourceFailure')} · <Ago iso={row.lastErrorAt} /></span>
                  <Typography.Text type="danger" style={{ fontSize: 12, overflowWrap: 'anywhere' }}>{row.lastError}</Typography.Text>
                </Space>
              ) : row.lastSuccessAt
                ? <>{t('trafficSourceSuccess')} · <Ago iso={row.lastSuccessAt} /></>
                : <Typography.Text type="secondary">{t('trafficSourceNever')}</Typography.Text>,
            },
            {
              title: t('trafficActivityTitle'),
              width: 170,
              render: (_, row) => row.activityStatus === 'ok' ? (
                <Space size={4} wrap>
                  <Tag color="green" style={{ marginInlineEnd: 0 }}>{t('trafficActivityOk')}</Tag>
                  {row.activityCheckedAt && <Ago iso={row.activityCheckedAt} />}
                </Space>
              ) : row.activityStatus === 'unsupported' ? (
                <Space size={4} wrap>
                  <Tag color="orange" style={{ marginInlineEnd: 0 }}>{t('trafficActivityUnsupported')}</Tag>
                  {row.activityCheckedAt && <Ago iso={row.activityCheckedAt} />}
                </Space>
              ) : row.activityStatus === 'error' ? (
                <Space orientation="vertical" size={2}>
                  <Space size={4} wrap>
                    <Tag color="red" style={{ marginInlineEnd: 0 }}>{t('trafficActivityError')}</Tag>
                    {row.activityCheckedAt && <Ago iso={row.activityCheckedAt} />}
                  </Space>
                  {row.activityError && <Typography.Text type="danger" style={{ fontSize: 12, overflowWrap: 'anywhere' }}>{row.activityError}</Typography.Text>}
                </Space>
              ) : <Typography.Text type="secondary">{t('trafficActivityNever')}</Typography.Text>,
            },
            {
              title: t('integrationActions'),
              width: 220,
              render: (_, row) => (
                <TableActions>
                  <Button size="small" loading={testingId === row.id} disabled={busy} onClick={() => test(row)}>{t('testConnection')}</Button>
                  <Button size="small" disabled={busy} onClick={() => openEdit(row)}>{t('integrationEdit')}</Button>
                  {!reviewId && <Popconfirm title={t('trafficSourceDeleteConfirm')} onConfirm={() => run(async () => { await deleteTrafficSource(row.id) })}>
                    <Button size="small" danger disabled={busy}>{t('del')}</Button>
                  </Popconfirm>}
                </TableActions>
              ),
            },
          ]}
        />
      )}

      <Modal
        title={t(saved ? 'trafficSourceEdit' : 'trafficSourceAdd')}
        open={!!editing}
        onCancel={() => setEditing(null)}
        confirmLoading={busy}
        okText={t('save')}
        onOk={() => form.submit()}
      >
        <Form form={form} layout="vertical" onFinish={submit}>
          <Form.Item name="name" label={t('integrationName')} rules={[{ required: true, whitespace: true, max: 100 }]}>
            <Input maxLength={100} />
          </Form.Item>
          <Form.Item name="groupId" label={t('group')} extra={t('trafficSourceGroupHint')} rules={[{ required: true }]}>
            <Select disabled={!!saved} options={groups.map(g => ({ value: g.id, label: g.name, disabled: items.some(i => i.groupId === g.id) }))} />
          </Form.Item>
          <Form.Item name="url" label={t('trafficSourceUrl')} extra={t('trafficSourceUrlHint')}
            rules={[{ required: true, whitespace: true }, { pattern: /^\s*https:\/\/\S+\s*$/i, message: t('trafficSourceUrlInvalid') }]}>
            <Input placeholder="https://traffic-source.example" className="mono" />
          </Form.Item>
          <Form.Item name="token" label={t('trafficSourceToken')} dependencies={['url']}
            extra={saved && (urlChanged ? t('trafficSourceTokenAgain') : t('trafficSourceTokenKeep', { hint: saved.tokenHint }))}
            rules={[{ required: !saved || urlChanged, whitespace: true }]}>
            <Input.Password autoComplete="new-password" disabled={!vaultConfigured} />
          </Form.Item>
          <Form.Item name="ca" label={t('trafficSourceCa')} extra={t(saved?.hasCa ? 'trafficSourceCaKeep' : 'trafficSourceCaHint')}>
            <Input.TextArea rows={3} className="mono" placeholder="-----BEGIN CERTIFICATE-----" />
          </Form.Item>
          {saved?.hasCa && (
            <Form.Item name="clearCa" valuePropName="checked">
              <Checkbox>{t('trafficSourceCaClear')}</Checkbox>
            </Form.Item>
          )}
          <Form.Item name="enabled" label={t('trafficSourceEnabled')} valuePropName="checked">
            <Switch />
          </Form.Item>
        </Form>
      </Modal>
    </TableCard>
  )
}
