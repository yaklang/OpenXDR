import { CopyOutlined } from '@ant-design/icons'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Alert, App, Button, Checkbox, Flex, Form, Input, Modal, Select, Space, Typography } from 'antd'
import { useEffect, useRef, useState } from 'react'
import { fetchAssets, fetchExecutors, fetchIntegrations, fetchTrafficSources, HttpError, issueLinkCode, registerLink, type LinkCapability, type LinkCode, type LinkCodeInput, type LinkProduct, type LinkRegistration, type ProductLink } from '../api'
import { useSession } from '../app/session'
import { useI18n, type MsgKey } from '../i18n'
import { errText } from './format'
import { LoadError } from './LoadError'

export const CAPABILITY_NAMES: Record<LinkCapability, MsgKey> = {
  alerts: 'linkAlerts', actions: 'linkActions', intel: 'linkIntel', lookup: 'linkLookup',
}
const options: Record<LinkProduct, LinkCapability[]> = {
  waf: ['alerts', 'actions'], ndr: ['alerts', 'lookup', 'intel'],
}
type Values = LinkRegistration & LinkCodeInput

export function LinkDialog({ current, manual, links, origin, close }: {
  current?: ProductLink; manual: boolean; links: ProductLink[]; origin: string; close: () => void
}) {
  const { t } = useI18n()
  const { groups, group } = useSession()
  const { message } = App.useApp()
  const client = useQueryClient()
  const [form] = Form.useForm<Values>()
  const [code, setCode] = useState<LinkCode>()
  const [busy, setBusy] = useState(false)
  const lock = useRef(false)
  const product = Form.useWatch('product', form) ?? current?.product ?? 'waf'
  const groupId = Form.useWatch('groupId', form)
  const caps = Form.useWatch('capabilities', form) ?? []
  const needsHost = !manual && caps.includes('actions') && !current?.executorId
  const assets = useQuery({ queryKey: ['assets'], queryFn: () => fetchAssets(), enabled: needsHost })
  const ids = useQuery({ queryKey: ['integrations'], queryFn: fetchIntegrations, enabled: manual })
  const executors = useQuery({ queryKey: ['executors'], queryFn: fetchExecutors, enabled: manual && product === 'waf' })
  const sources = useQuery({ queryKey: ['trafficSources'], queryFn: fetchTrafficSources, enabled: manual && product === 'ndr' })
  const failed = (manual ? [ids, product === 'waf' ? executors : sources] : needsHost ? [assets] : []).find(q => q.isError)
  const conflict = !current && links.some(link => link.groupId === groupId && link.product === product)
  const occupied = (id: string) => links.some(l => l.alertIntegrationId === id || l.executorId === id)
  const submit = async (v: Values) => {
    if (lock.current || conflict || failed || (!origin && !manual)) return
    const { name, product, groupId, alertIntegrationId, executorId, trafficSourceId } = v
    if (manual && !alertIntegrationId && !executorId && !trafficSourceId) {
      message.warning(t('linkSelectOne'))
      return
    }
    lock.current = true
    setBusy(true)
    try {
      if (manual) {
        await registerLink({ name, product, groupId, alertIntegrationId, executorId, trafficSourceId })
        close()
      } else {
        const result = await issueLinkCode({ name, product, groupId, linkId: current?.id, capabilities: v.capabilities, assetId: needsHost ? v.assetId : undefined })
        setCode(result)
      }
      await client.invalidateQueries({ queryKey: ['links'] })
    } catch (err) {
      if (err instanceof HttpError && [400, 409, 503].includes(err.status)) {
        message.error(t(err.status === 409 ? 'linkConflict' : err.status === 503 ? 'linkUnavailable' : 'linkFailed'))
      } else message.error(errText(err, t))
    } finally {
      setBusy(false)
      lock.current = false
    }
  }
  if (code) return <IssuedCode code={code} close={close} />
  return <Modal open width={440} title={t(current ? 'linkReconnect' : manual ? 'linkExisting' : 'linkAdd')} onCancel={() => { if (!lock.current) close() }} closable={!busy} cancelButtonProps={{ disabled: busy }}
    confirmLoading={busy} onOk={form.submit} okButtonProps={{ disabled: conflict || !!failed || (!origin && !manual) }}
    okText={t(manual ? 'linkRegister' : 'linkNew')}>
    <Form form={form} layout="vertical" disabled={busy} onFinish={submit}
      initialValues={{ product: current?.product ?? 'waf', groupId: current?.groupId ?? group?.id, name: current?.name, capabilities: current?.capabilities.map(c => c.name) ?? ['alerts'] }}
      onValuesChange={changed => {
        if ('groupId' in changed || 'product' in changed) {
          form.resetFields(['assetId', 'alertIntegrationId', 'executorId', 'trafficSourceId'])
          if ('product' in changed) form.setFieldValue('capabilities', ['alerts'])
        }
      }}>
      <Form.Item name="product" label={t('linkProduct')} rules={[{ required: true }]}>
        <Select disabled={!!current || busy} options={[{ value: 'waf', label: 'WAF' }, { value: 'ndr', label: t('linkProbe') }]} />
      </Form.Item>
      <Form.Item name="groupId" label={t('group')} rules={[{ required: true }]}>
        <Select showSearch={{ optionFilterProp: 'label' }} disabled={!!current || busy} options={groups.map(g => ({ value: g.id, label: g.name }))} />
      </Form.Item>
      <Form.Item name="name" label={t('linkInstance')} rules={[{ required: true, whitespace: true, max: 100 }]}>
        <Input maxLength={100} disabled={!!current || busy} />
      </Form.Item>
      {manual ? <>
        <Form.Item name="alertIntegrationId" label={t('linkManualIdentity')} preserve={false}>
          <Select allowClear loading={ids.isPending} options={ids.data?.filter(i =>
            i.groupIds?.length === 1 && i.groupIds[0] === groupId && !i.scopes.includes('actions:execute') &&
            (i.scopes.includes('events:write') || product === 'ndr' && i.scopes.includes('intel:read')) &&
            !occupied(i.id)
          ).map(i => ({ value: i.id, label: i.name }))} />
        </Form.Item>
        {product === 'waf' ? <Form.Item name="executorId" label={t('linkManualExecutor')} preserve={false}>
          <Select allowClear loading={executors.isPending} options={executors.data?.items.filter(x => x.groupId === groupId && !occupied(x.integrationId)).map(x => ({ value: x.integrationId, label: x.label }))} />
        </Form.Item> : <Form.Item name="trafficSourceId" label={t('linkManualLookup')} preserve={false}>
          <Select allowClear loading={sources.isPending} options={sources.data?.items.filter(x => x.groupId === groupId && !links.some(l => l.trafficSourceId === x.id)).map(x => ({ value: x.id, label: x.name }))} />
        </Form.Item>}
      </> : <>
        <Form.Item label={t('linkPick')} name="capabilities" rules={[{ type: 'array', min: 1, required: true }]}>
          <Checkbox.Group options={(options[product] ?? []).map(value => ({ value, label: t(CAPABILITY_NAMES[value]) }))} />
        </Form.Item>
        {needsHost && <Form.Item name="assetId" preserve={false} label={t('linkHost')} rules={[{ required: true }]}>
          <Select showSearch={{ optionFilterProp: 'label' }} loading={assets.isPending}
            options={assets.data?.filter(a => a.groupId === groupId).map(a => ({ value: a.id, label: a.hostname }))} />
        </Form.Item>}
        <Space orientation="vertical">
          {current && <Typography.Text type="secondary">{t('linkRotation')}</Typography.Text>}
          {origin ? <Typography.Text className="mono">{origin}</Typography.Text> : <Alert type="warning" title={t('linkOrigin')} />}
        </Space>
      </>}
      {conflict && <Alert type="warning" title={t('linkConflict')} />}
      {failed && <LoadError error={failed.error} onRetry={() => failed.refetch()} />}
    </Form>
  </Modal>
}

// 接入码只留在当次弹窗，关闭即卸载。按实际到期时间计算，切到后台再回来也不会少算时间。
function IssuedCode({ code, close }: { code: LinkCode; close: () => void }) {
  const { t } = useI18n()
  const { message } = App.useApp()
  const expires = Date.parse(code.expiresAt)
  const [now, setNow] = useState(Date.now)
  const left = Math.ceil((expires - now) / 1000)
  const expired = !(left > 0)
  useEffect(() => {
    if (expired) return
    const timer = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [expired])
  const copy = async () => {
    if (Date.now() >= expires) return
    try {
      await navigator.clipboard.writeText(code.code)
      message.success(t('linkCopied'))
    } catch { message.error(t('linkCopyError')) }
  }
  const time = [Math.floor(left / 60), left % 60].map(n => String(n).padStart(2, '0')).join(':')
  return <Modal open width={440} title={t('linkCode')} onCancel={close} footer={[
    <Button key="close" onClick={close}>{t('linkDone')}</Button>,
    <Button key="copy" disabled={expired} type="primary" icon={<CopyOutlined />} onClick={copy}>{t('linkCopy')}</Button>,
  ]}>
    {expired ? <Alert type="warning" title={t('linkCodeExpired')} /> : <Flex vertical gap={10}>
      <Typography.Text>{t('linkCodeHint')}</Typography.Text>
      <Input.TextArea readOnly autoComplete="off" spellCheck={false} className="mono" aria-label={t('linkCode')}
        autoSize={{ maxRows: 6 }} value={code.code} onFocus={e => e.target.select()} />
      <Typography.Text type="secondary" role="timer">{t('linkRemaining', { time })}</Typography.Text>
    </Flex>}
  </Modal>
}
