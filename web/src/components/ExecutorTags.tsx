import { Tag } from 'antd'
import { useI18n } from '../i18n'

// 启用与在线是两回事：停用的执行器仍会来取解封任务，照样可能在线
export function ExecutorTags({ enabled, online }: { enabled: boolean; online: boolean }) {
  const { t } = useI18n()
  return <>
    {!enabled && <Tag color="warning">{t('executorStopped')}</Tag>}
    <Tag color={online ? 'green' : 'default'}>{t(online ? 'executorOnline' : 'executorOffline')}</Tag>
  </>
}
