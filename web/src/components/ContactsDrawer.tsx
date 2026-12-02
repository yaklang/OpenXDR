import { DeleteOutlined, EditOutlined, PlusOutlined } from '@ant-design/icons'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Alert, App, Button, Drawer, Form, Input, Modal, Popconfirm, Select, Space, Table, Typography } from 'antd'
import { useEffect, useState } from 'react'
import { createContact, deleteContact, fetchContacts, updateContact, type Contact, type ContactInput } from '../api'
import { useSession } from '../app/session'
import { errText } from './format'
import { LoadError } from './LoadError'
import { useI18n } from '../i18n'

// 联系人管理抽屉：按资产组归属，组 admin 可增删改，analyst 可见邮箱/电话，viewer 仅见姓名与组织
export function ContactsDrawer({ open, defaultGroupId, onClose }: {
  open: boolean
  defaultGroupId?: string | null
  onClose: () => void
}) {
  const { t } = useI18n()
  const { message } = App.useApp()
  const client = useQueryClient()
  const { groups, group: activeGroup, isAdmin } = useSession()
  const [groupId, setGroupId] = useState<string>(defaultGroupId || activeGroup?.id || groups[0]?.id || '')
  const [editing, setEditing] = useState<Contact | 'new' | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (!open) return
    const next = defaultGroupId || activeGroup?.id || groups[0]?.id || ''
    if (next) setGroupId(next)
  }, [open, defaultGroupId, activeGroup?.id, groups])

  const selectedGroup = groups.find(g => g.id === groupId)
  const canManage = isAdmin || selectedGroup?.role === 'admin'
  const canSeePII = canManage || selectedGroup?.role === 'analyst'

  const contacts = useQuery({
    queryKey: ['contacts', groupId],
    queryFn: () => fetchContacts(groupId),
    enabled: open && Boolean(groupId),
  })

  const refresh = async () => {
    await client.invalidateQueries({ queryKey: ['contacts', groupId] })
    client.invalidateQueries({ queryKey: ['assets'] })
    client.invalidateQueries({ queryKey: ['assetProfile'] })
  }

  const save = async (values: ContactInput) => {
    setBusy(true)
    try {
      if (editing === 'new') {
        await createContact({ ...values, groupId })
        message.success(t('contactCreated'))
      } else if (editing) {
        await updateContact(editing.id, values)
        message.success(t('contactUpdated'))
      }
      setEditing(null)
      await refresh()
    } catch (e) {
      message.error(errText(e, t))
    } finally {
      setBusy(false)
    }
  }

  const remove = async (c: Contact) => {
    setBusy(true)
    try {
      await deleteContact(c.id)
      message.success(t('contactDeleted'))
      await refresh()
    } catch (e) {
      message.error(errText(e, t))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Drawer
      open={open}
      onClose={onClose}
      title={t('contactsTitle')}
      size="large"
      extra={
        <Space>
          {groups.length > 0 && (
            <Select
              size="small"
              style={{ width: 170 }}
              value={groupId || undefined}
              onChange={setGroupId}
              options={groups.map(g => ({ value: g.id, label: g.name }))}
            />
          )}
          {canManage && groupId && (
            <Button size="small" type="primary" icon={<PlusOutlined />} onClick={() => setEditing('new')}>
              {t('contactAdd')}
            </Button>
          )}
        </Space>
      }
    >
      {!groupId ? (
        <Alert type="info" showIcon title={t('noGroups')} />
      ) : contacts.isError ? (
        <LoadError error={contacts.error} onRetry={() => contacts.refetch()} />
      ) : (
        <Space orientation="vertical" size={12} style={{ width: '100%' }}>
          {!canSeePII && <Alert type="info" showIcon title={t('contactPiiHiddenHint')} />}
          <Table<Contact>
            size="small"
            rowKey="id"
            loading={contacts.isPending}
            dataSource={contacts.data ?? []}
            pagination={{ pageSize: 15, hideOnSinglePage: true }}
            columns={[
              { title: t('contactName'), dataIndex: 'name', width: 120, render: v => <Typography.Text strong>{v}</Typography.Text> },
              { title: t('contactOrg'), dataIndex: 'org', width: 130, render: v => v || '-' },
              ...(canSeePII ? [
                { title: t('contactEmail'), dataIndex: 'email', width: 170, ellipsis: true, render: (v?: string | null) => v ? <Typography.Text copyable>{v}</Typography.Text> : '-' },
                { title: t('contactPhone'), dataIndex: 'phone', width: 130, render: (v?: string | null) => v ? <Typography.Text copyable>{v}</Typography.Text> : '-' },
              ] : []),
              { title: t('contactAssets'), dataIndex: 'assetCount', width: 70, align: 'right' },
              { title: t('contactNote'), dataIndex: 'note', ellipsis: true, render: v => v || '-' },
              ...(canManage ? [{
                title: t('thActions'),
                width: 96,
                render: (_: unknown, c: Contact) => (
                  <Space size={4}>
                    <Button size="small" type="text" icon={<EditOutlined />} onClick={() => setEditing(c)} />
                    <Popconfirm
                      title={t('contactDeleteConfirm', { name: c.name })}
                      description={c.assetCount > 0 ? t('contactDeleteUnlinkHint', { n: c.assetCount }) : undefined}
                      onConfirm={() => remove(c)}
                    >
                      <Button size="small" type="text" danger icon={<DeleteOutlined />} loading={busy} />
                    </Popconfirm>
                  </Space>
                ),
              }] : []),
            ]}
          />
        </Space>
      )}

      {editing !== null && (
        <ContactEditModal
          key={editing === 'new' ? 'new' : editing.id}
          contact={editing === 'new' ? null : editing}
          busy={busy}
          onClose={() => { if (!busy) setEditing(null) }}
          onSave={save}
        />
      )}
    </Drawer>
  )
}

function ContactEditModal({ contact, busy, onClose, onSave }: {
  contact: Contact | null
  busy: boolean
  onClose: () => void
  onSave: (values: ContactInput) => Promise<void>
}) {
  const { t } = useI18n()
  const [form] = Form.useForm<ContactInput>()
  return (
    <Modal
      open
      title={contact ? t('contactEdit') : t('contactAdd')}
      onCancel={onClose}
      onOk={() => form.submit()}
      confirmLoading={busy}
      destroyOnHidden
    >
      <Form
        form={form}
        layout="vertical"
        disabled={busy}
        onFinish={onSave}
        initialValues={{
          name: contact?.name ?? '',
          org: contact?.org ?? '',
          email: contact?.email ?? '',
          phone: contact?.phone ?? '',
          note: contact?.note ?? '',
        }}
      >
        <Form.Item label={t('contactName')} name="name" rules={[{ required: true, whitespace: true, max: 64 }]}>
          <Input />
        </Form.Item>
        <Form.Item label={t('contactOrg')} name="org" rules={[{ max: 128 }]}>
          <Input />
        </Form.Item>
        <Form.Item label={t('contactEmail')} name="email" rules={[{ max: 128 }]}>
          <Input type="email" />
        </Form.Item>
        <Form.Item label={t('contactPhone')} name="phone" rules={[{ max: 32 }]}>
          <Input />
        </Form.Item>
        <Form.Item label={t('contactNote')} name="note" rules={[{ max: 500 }]}>
          <Input.TextArea rows={2} />
        </Form.Item>
      </Form>
    </Modal>
  )
}
