import { Alert, Form, Input, Modal, Typography } from 'antd'
import { useId, useRef, useState, type ReactNode } from 'react'
import { useI18n } from '../i18n'
import { ModalForm } from './ModalForm'

// 结案与处理待办共用：必须写明原因，备注会作为案例交给 AI。onSubmit 失败时应抛出，弹窗与备注保留
export function ResolveModal({ open, title, hint, initialNote, optional, contradicts, children, onCancel, onSubmit }: {
  open: boolean
  title: string
  hint: string
  // 采纳 AI 结案建议时预填它的说明，人可以改
  initialNote?: string
  // 与 AI 研判一致，理由选填
  optional?: boolean
  // 所选结论与 AI 研判相反：提示为什么要写理由，以及同意 AI 时该点哪个按钮
  contradicts?: boolean
  // 批量结案的附加提示与确认（如 AI 判恶意的事件），放在备注之前
  children?: ReactNode
  onCancel: () => void
  onSubmit: (note: string) => Promise<void>
}) {
  const { t } = useI18n()
  const formId = useId()
  const [busy, setBusy] = useState(false)
  const submitting = useRef(false)
  const finish = async ({ note }: { note?: string }) => {
    if (submitting.current) return
    submitting.current = true
    setBusy(true)
    try {
      await onSubmit((note ?? '').trim())
    } catch {
      // 调用方已提示失败原因；保留备注，改完可以直接再提交
    } finally {
      submitting.current = false
      setBusy(false)
    }
  }
  return (
    <Modal open={open} title={<div style={{ paddingInlineEnd: 24 }}>{title}</div>} onCancel={() => { if (!busy) onCancel() }} closable={!busy} maskClosable={!busy} keyboard={!busy} cancelButtonProps={{ disabled: busy }} okButtonProps={{ htmlType: 'submit', form: formId }} confirmLoading={busy} destroyOnHidden>
      <Typography.Paragraph type="secondary">{hint}</Typography.Paragraph>
      {contradicts && <Alert type="warning" showIcon title={t('resolveContradicts')} style={{ marginBottom: 16 }} />}
      {children}
      <ModalForm<{ note?: string }> id={formId} disabled={busy} layout="vertical" onFinish={finish} initialValues={{ note: initialNote }}>
        <Form.Item name="note" label={t('resolveNote')} extra={optional && <div style={{ paddingInlineEnd: 72 }}>{t('resolveNoteOptional')}</div>}
          rules={optional ? [] : [{ required: true, whitespace: true, message: t('resolveNoteRequired') }]}>
          <Input.TextArea rows={4} maxLength={2000} showCount autoFocus placeholder={optional ? t('resolveNoteOptionalPlaceholder') : undefined} />
        </Form.Item>
      </ModalForm>
    </Modal>
  )
}
