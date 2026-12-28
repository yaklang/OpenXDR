import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Alert, App, Button, Card, Select, Space, Typography } from 'antd'
import { useState } from 'react'
import { Link } from 'react-router'
import { fetchBlockOptions, requestBlock } from '../api'
import { useSession } from '../app/session'
import { useI18n, type MsgKey } from '../i18n'
import { ExecutorTags } from './ExecutorTags'
import { errText } from './format'

// 地址在告警里的位置；转发头里的是请求自己报的，没有核实
const FROM: Record<'source' | 'destination' | 'forwarded', MsgKey> = { source: 'blockFromSource', destination: 'blockFromDestination', forwarded: 'blockFromForwarded' }

// 主机前面有 WAF 时，组管理员可以从事件里的地址中选一个提出封锁。没有可选的就不显示
export function BlockAddressCard({ incidentId }: { incidentId: string }) {
  const { t } = useI18n()
  const { message } = App.useApp()
  const client = useQueryClient()
  const { canWrite, isAdmin, groups } = useSession()
  const allowed = isAdmin || (canWrite && groups.some(g => g.role === 'admin'))
  const { data } = useQuery({ queryKey: ['block-options', incidentId], queryFn: () => fetchBlockOptions(incidentId), enabled: allowed, retry: false })
  const [executorId, setExecutorId] = useState<string>()
  const [address, setAddress] = useState<string>()
  const [hours, setHours] = useState<number>()
  const [busy, setBusy] = useState(false)
  if (!data?.executors.length) return null

  const site = data.executors.find(x => x.id === executorId) ?? data.executors[0]
  const picked = site.candidates.find(c => c.address === address)
  const submit = async () => {
    if (!picked || busy) return
    setBusy(true)
    try {
      await requestBlock({ incidentId, executorId: site.id, address: picked.address, hours: hours ?? data.defaultHours })
      setAddress(undefined)
      message.success(t('blockAddressDone'))
      void client.invalidateQueries({ queryKey: ['containments'] })
    } catch (e) {
      message.error(errText(e, t))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card title={t('blockAddressTitle')} extra={<Link to="/containment">{t('blockAddressGo')}</Link>}>
      <Space orientation="vertical" style={{ width: '100%' }}>
        <Space>
          {data.executors.length > 1 ? (
            <Select aria-label={t('blockAddressSite')} style={{ minWidth: 180 }} value={site.id} onChange={v => { setExecutorId(v); setAddress(undefined) }}
              options={data.executors.map(x => ({ value: x.id, label: x.label }))} />
          ) : <Typography.Text strong>{site.label}</Typography.Text>}
          <ExecutorTags enabled online={site.online} />
        </Space>
        <Select aria-label={t('blockAddressPick')} placeholder={t('blockAddressPick')} style={{ width: '100%' }} value={picked?.address} onChange={setAddress}
          options={site.candidates.map(c => ({ value: c.address, label: `${c.address} · ${t(FROM[c.from])}` }))} />
        {picked?.owner && <Alert type="warning" showIcon title={t('cmtAddressOwner', { owner: picked.owner })} />}
        <Space>
          <Typography.Text>{t('blockAddressHours')}</Typography.Text>
          <Select aria-label={t('blockAddressHours')} style={{ width: 110 }} value={hours ?? data.defaultHours} onChange={setHours}
            options={data.hours.map(n => ({ value: n, label: t('cmtHours', { n }) }))} />
          <Button danger loading={busy} disabled={!picked} onClick={submit}>{t('blockAddressSubmit')}</Button>
        </Space>
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>{t('blockAddressHint')}</Typography.Text>
      </Space>
    </Card>
  )
}
