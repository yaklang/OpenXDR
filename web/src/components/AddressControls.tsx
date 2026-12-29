import { useQueryClient } from '@tanstack/react-query'
import { App, Button, Popconfirm, Tag } from 'antd'
import { useRef, useState } from 'react'
import { liftContainment, type BlockVerify, type Containment, type ContainmentState } from '../api'
import { useI18n } from '../i18n'
import { STATE, VERIFY, liftResult, stateKey } from './containmentStatus'
import { errText } from './format'

export function DecisionTag({ state, row }: { state: ContainmentState; row?: Containment }) {
  const { t } = useI18n()
  return <Tag color={STATE[state]?.color}>
    {t(row ? stateKey(row) : STATE[state]?.key ?? 'linkUnknown')}
  </Tag>
}

export function VerificationTag({ result }: { result: BlockVerify }) {
  const { t } = useI18n()
  return <Tag color={result === 'answered' ? 'error' : result === 'blocked' ? 'success' : result === 'elsewhere' ? 'warning' : 'default'}>
    {t(VERIFY[result]?.label ?? 'linkUnknown')}
  </Tag>
}

export function UnblockButton({ id, ip, point }: { id: string; ip: string; point: string }) {
  const { t } = useI18n()
  const { message } = App.useApp()
  const client = useQueryClient()
  const lock = useRef(false)
  const [busy, setBusy] = useState(false)
  const lift = async () => {
    if (lock.current) return
    lock.current = true
    setBusy(true)
    try {
      const result = await liftContainment(id, '')
      if (result.executor && result.liftStatus === 'unknown') message.warning(t('cmtLiftNoReceipt'))
      else message.success(t(liftResult(result)))
      await Promise.all(['address', 'containments', 'containment-status'].map(key => client.invalidateQueries({ queryKey: [key] })))
    } catch (e) { message.error(errText(e, t)) }
    finally { lock.current = false; setBusy(false) }
  }
  return <Popconfirm title={t('linkUnblockTitle', { point, ip })} description={t('linkUnblockHint')} onConfirm={lift}
    okText={t('linkUnblock')} cancelText={t('cancel')} okButtonProps={{ danger: true }}>
    <Button size="small" danger loading={busy}>{t('linkUnblock')}</Button>
  </Popconfirm>
}
