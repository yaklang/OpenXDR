import { Alert, Tag, Tooltip } from 'antd'
import type { AlertRow, IntegrationRef, Verdict } from '../api'
import { useI18n } from '../i18n'

const nameOf = (ref: IntegrationRef) => ref.name || ref.id.slice(-8)

// 告警由第三方连接器或 AV 扫描集成提交，不是平台自己看到的
export function IntegrationTag({ value }: { value?: IntegrationRef }) {
  const { t } = useI18n()
  if (!value) return null
  return (
    <Tooltip title={t('externalAlertHint')}>
      <Tag color="purple" style={{ marginInlineEnd: 0 }}>{t('externalAlertTag', { name: nameOf(value) })}</Tag>
    </Tooltip>
  )
}

// 事件沾了第三方内容：说清来源，以及它为什么不自动处置、不自动结案
export function ExternalEvidenceNotice({ alerts, verdict }: { alerts: AlertRow[]; verdict: Verdict | null }) {
  const { t } = useI18n()
  const refs = alerts.flatMap(a => a.integration ?? [])
  if (refs.length === 0 && !verdict?.external_evidence) return null
  const names = [...new Set(refs.map(nameOf))].join(', ')
  return (
    <Alert type="info" showIcon title={t('externalNoticeTitle')} description={<>
      <div>{refs.length > 0 ? t('externalNoticeAlerts', { n: refs.length, names }) : t('externalNoticeVerdict')}</div>
      <div>{t('externalNoticeEffect')}</div>
    </>} />
  )
}
