import { DeleteOutlined, PlusOutlined } from '@ant-design/icons'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { App, Button, Empty, Form, Input, Modal, Popconfirm, Select, Space, Switch, Table, Tag, Typography } from 'antd'
import { useState } from 'react'
import { createAVRule, deleteAVRule, fetchAVRules, updateAVRule, type AVRuleRow } from '../api'
import { useSession } from '../app/session'
import { LoadError } from '../components/LoadError'
import { Page, STICKY_HEADER, TableCard } from '../components/Page'
import { errText, fmtTime } from '../components/format'
import { useI18n } from '../i18n'

type Engine = 'clamav' | 'yara'

// AV 规则：ClamAV / YARA 自定义规则，扫描节点按 engine+name+version+sha256 轮询拉取
export function AVRulesPage() {
  const { t } = useI18n()
  const { message } = App.useApp()
  const { isAdmin } = useSession()
  const client = useQueryClient()
  const [editing, setEditing] = useState<AVRuleRow | 'new' | null>(null)
  const [busy, setBusy] = useState(false)
  const [togglingId, setTogglingId] = useState<string | null>(null)
  const [form] = Form.useForm<{ engine: Engine; name: string; content: string }>()
  const { data, isPending, isError, error, refetch } = useQuery({ queryKey: ['av-rules'], queryFn: fetchAVRules })
  const refresh = () => client.invalidateQueries({ queryKey: ['av-rules'] })

  const openEdit = (row?: AVRuleRow) => {
    form.resetFields()
    form.setFieldsValue(row ? { engine: row.engine, name: row.name, content: row.content } : { engine: 'yara', name: '', content: '' })
    setEditing(row ?? 'new')
  }
  const submit = async (v: { engine: Engine; name: string; content: string }) => {
    setBusy(true)
    try {
      if (editing && editing !== 'new') {
        await updateAVRule(editing.id, { content: v.content })
        message.success(t('save'))
      } else {
        await createAVRule({ engine: v.engine, name: v.name.trim(), content: v.content })
        message.success(t('create'))
      }
      setEditing(null)
      await refresh()
    } catch (e) {
      message.error(errText(e, t))
    } finally {
      setBusy(false)
    }
  }
  const toggle = async (row: AVRuleRow, enabled: boolean) => {
    setTogglingId(row.id)
    try {
      await updateAVRule(row.id, { enabled })
      await refresh()
    } catch (e) {
      message.error(errText(e, t))
    } finally {
      setTogglingId(null)
    }
  }
  const remove = async (row: AVRuleRow) => {
    try {
      await deleteAVRule(row.id)
      await refresh()
    } catch (e) {
      message.error(errText(e, t))
    }
  }

  return (
    <Page
      title={t('navAVRules')}
      subtitle={t('avRulesSubtitle')}
      extra={isAdmin && <Button type="primary" icon={<PlusOutlined />} onClick={() => openEdit()}>{t('avRuleAdd')}</Button>}
    >
      <TableCard>
        {isError ? <LoadError error={error} onRetry={() => refetch()} /> : <Table<AVRuleRow>
          sticky={STICKY_HEADER}
          rowKey="id"
          size="small"
          loading={isPending}
          scroll={{ x: 1000 }}
          dataSource={data ?? []}
          pagination={{ defaultPageSize: 20, hideOnSinglePage: true }}
          locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t('avRuleEmpty')} /> }}
          columns={[
            { title: t('avRuleEngine'), dataIndex: 'engine', width: 100, render: v => <Tag color={v === 'clamav' ? 'blue' : 'purple'}>{v === 'clamav' ? t('avRuleEngineClamav') : t('avRuleEngineYara')}</Tag> },
            { title: t('avRuleName'), dataIndex: 'name', render: (v, r) => <Typography.Text className="mono" title={r.content}>{v}</Typography.Text> },
            { title: t('avRuleVersion'), dataIndex: 'version', width: 80, align: 'right' },
            { title: t('avRuleSHA256'), dataIndex: 'sha256', width: 140, render: v => <Typography.Text className="mono" copyable={{ text: v }}>{String(v ?? '').slice(0, 12)}</Typography.Text> },
            { title: t('avRuleEnabled'), dataIndex: 'enabled', width: 90, render: (v, r) => <Switch size="small" checked={v} loading={togglingId === r.id} disabled={!isAdmin || togglingId === r.id} onChange={on => void toggle(r, on)} /> },
            { title: t('avRuleUpdatedBy'), dataIndex: 'updatedBy', width: 120, render: v => v || '—' },
            { title: t('avRuleUpdatedAt'), dataIndex: 'updatedAt', width: 170, render: fmtTime },
            ...(isAdmin
              ? [{
                  title: t('actions'), width: 150,
                  render: (_: unknown, r: AVRuleRow) => (
                    <Space size={4}>
                      <Button type="link" size="small" onClick={() => openEdit(r)}>{t('avRuleEdit')}</Button>
                      <Popconfirm title={t('avRuleDeleteConfirm')} okButtonProps={{ danger: true }} onConfirm={() => remove(r)}>
                        <Button type="link" danger size="small" icon={<DeleteOutlined />} aria-label={t('del')} />
                      </Popconfirm>
                    </Space>
                  ),
                }]
              : []),
          ]}
        />}
      </TableCard>
      <Modal
        open={!!editing}
        title={editing && editing !== 'new' ? t('avRuleEdit') : t('avRuleAdd')}
        onCancel={() => { if (!busy) setEditing(null) }}
        onOk={() => form.submit()}
        confirmLoading={busy}
        width={720}
        destroyOnHidden
      >
        <Form form={form} layout="vertical" onFinish={submit} disabled={busy}>
          <Space wrap align="start" style={{ width: '100%' }}>
            <Form.Item name="engine" label={t('avRuleEngine')} rules={[{ required: true }]}>
              <Select style={{ width: 180 }} disabled={!!editing && editing !== 'new'}
                options={[{ value: 'clamav', label: t('avRuleEngineClamav') }, { value: 'yara', label: t('avRuleEngineYara') }]} />
            </Form.Item>
            <Form.Item name="name" label={t('avRuleName')} extra={t('avRuleNameHint')} rules={[{ required: true, pattern: /^[A-Za-z0-9._-]{1,64}$/, message: t('avRuleNameHint') }]}>
              <Input className="mono" style={{ width: 300 }} maxLength={64} disabled={!!editing && editing !== 'new'} />
            </Form.Item>
          </Space>
          <Form.Item name="content" label={t('avRuleContent')} extra={t('avRuleContentHint')} rules={[{ required: true, whitespace: true }]}>
            <Input.TextArea className="mono" rows={12} maxLength={256 * 1024} showCount />
          </Form.Item>
        </Form>
      </Modal>
    </Page>
  )
}
