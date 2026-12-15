import { Card, Col, Flex, Progress, Row, Tag, Tooltip, Typography, theme } from 'antd'
import type { ReactNode } from 'react'
import type { HostResources } from '../api'
import { useI18n } from '../i18n'
import { fmtTime } from './format'

// 与集成接口的 stale 同口径：样本超过 5 分钟没更新
const STALE_MS = 5 * 60 * 1000
const UNITS = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']

function fmtBytes(n: number) {
  let i = 0
  while (n >= 1024 && i < UNITS.length - 1) { n /= 1024; i++ }
  return `${n >= 100 || i === 0 ? Math.round(n) : n.toFixed(1)} ${UNITS[i]}`
}

const usedPercent = (total: number, free: number) => total > 0 ? Math.round((1 - free / total) * 1000) / 10 : 0

function Metric({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>{label}</Typography.Text>
      <div style={{ fontWeight: 500, fontVariantNumeric: 'tabular-nums', marginTop: 2 }}>{children}</div>
    </div>
  )
}

// 资产详情的主机资源卡片（选配采集）：没有样本就不占地方，样本过期整体标灰
export function HostResourcesCard({ res }: { res: HostResources }) {
  const { t } = useI18n()
  const { token } = theme.useToken()
  const stale = Date.now() - res.sampledUnixMs > STALE_MS
  const grey = stale ? token.colorTextQuaternary : undefined
  const bar = (percent: number, info: string) => (
    <Tooltip title={info}>
      <Progress percent={percent} size="small" strokeColor={grey} status={!stale && percent >= 90 ? 'exception' : 'normal'}
        format={p => `${p}%`} />
    </Tooltip>
  )
  const usage = (total: number, free: number) =>
    bar(usedPercent(total, free), `${t('resUsedOf', { used: fmtBytes(total - free), total: fmtBytes(total) })} · ${t('resFree', { free: fmtBytes(free) })}`)
  const days = Math.floor(res.uptimeSecs / 86400)
  const hours = Math.floor(res.uptimeSecs % 86400 / 3600)
  const uptime = days > 0
    ? t('resUptimeDays', { d: days, h: hours })
    : t('resUptimeHours', { h: hours, m: Math.floor(res.uptimeSecs % 3600 / 60) })

  return (
    <Col span={24}>
      <Card size="small" title={t('resTitle')} style={stale ? { opacity: 0.65 } : undefined}
        extra={
          <Flex gap={6} align="center">
            {stale && <Tooltip title={t('resStaleHint')}><Tag style={{ margin: 0 }}>{t('resStale')}</Tag></Tooltip>}
            <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
              {t('resSampled', { time: fmtTime(new Date(res.sampledUnixMs).toISOString()) })}
            </Typography.Text>
          </Flex>
        }>
        <Row gutter={[24, 12]}>
          {res.cpuPercent !== undefined && (
            <Col xs={24} sm={12} lg={6}><Metric label={t('resCpu')}>{bar(Math.round(res.cpuPercent * 10) / 10, `${res.cpuPercent.toFixed(1)}%`)}</Metric></Col>
          )}
          <Col xs={24} sm={12} lg={6}><Metric label={t('resMem')}>{usage(res.memTotalBytes, res.memAvailableBytes)}</Metric></Col>
          {res.swapTotalBytes > 0 && (
            <Col xs={24} sm={12} lg={6}><Metric label={t('resSwap')}>{usage(res.swapTotalBytes, res.swapTotalBytes - res.swapUsedBytes)}</Metric></Col>
          )}
          {res.load1 !== undefined && (
            <Col xs={12} lg={3}><Metric label={t('resLoad')}>{[res.load1, res.load5, res.load15].map(v => v?.toFixed(2) ?? '-').join(' / ')}</Metric></Col>
          )}
          <Col xs={12} lg={3}><Metric label={t('resUptime')}>{uptime}</Metric></Col>
        </Row>
        {res.disks.length > 0 && (
          <div style={{ marginTop: 16 }}>
            <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>{t('resDisks')}</Typography.Text>
            <Row gutter={[24, 4]} style={{ marginTop: 4 }}>
              {res.disks.map(d => (
                <Col key={d.mount} xs={24} md={12} xl={8}>
                  <Flex gap={8} align="center">
                    <Typography.Text className="mono" ellipsis={{ tooltip: d.mount }} style={{ fontSize: 12.5, width: 120, flexShrink: 0 }}>{d.mount}</Typography.Text>
                    <Typography.Text type="secondary" style={{ fontSize: 12, width: 44, flexShrink: 0 }}>{d.fs}</Typography.Text>
                    <div style={{ flex: 1, minWidth: 0 }}>{usage(d.totalBytes, d.availableBytes)}</div>
                  </Flex>
                </Col>
              ))}
            </Row>
          </div>
        )}
      </Card>
    </Col>
  )
}
