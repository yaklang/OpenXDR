import { Space, Tag, Typography } from 'antd'
import type { NetDevice } from '../api'
import { useI18n, type T } from '../i18n'

// 一行说清是哪台设备；只知道 MAC 时给厂商
export function deviceText(d: NetDevice, t: T): string {
  if (d.conflict?.length) return t('devConflict')
  switch (d.kind) {
    case 'asset': return t('devSameNic', { name: d.name ?? '' })
    case 'guest': return t(d.runtime === 'lxc' ? 'devLxc' : 'devVm', { name: d.name || d.uid || '', host: d.host ?? '' })
    case 'virtual': return t('devVirtual')
    case 'container': return t('devContainer')
    default: return d.vendor || t('devUnknown')
  }
}

export function DeviceInfo({ device }: { device?: NetDevice }) {
  const { t } = useI18n()
  if (!device) return <>-</>
  const known = !!device.kind && !device.conflict?.length
  return (
    <Space orientation="vertical" size={0}>
      <Typography.Text type={device.conflict?.length ? 'warning' : known ? undefined : 'secondary'}>{deviceText(device, t)}</Typography.Text>
      {device.conflict?.length
        ? device.conflict.map(m => <Tag key={m} className="mono">{m}</Tag>)
        : device.mac && (
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            <span className="mono">{device.mac}</span>
          </Typography.Text>
        )}
    </Space>
  )
}
