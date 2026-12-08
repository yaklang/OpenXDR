import { Button } from 'antd'
import type { ReactNode } from 'react'
import { useCopilot } from '../app/copilot'
import { useI18n } from '../i18n'

// 就地以只读模式打开后台执行记录，不再通过旧 /chat/:id 路由强行跳离当前页面
export function SessionRecordLink({
  sessionId,
  onOpen,
  children,
}: {
  sessionId: string
  onOpen?: () => void
  children?: ReactNode
}) {
  const copilot = useCopilot()
  const { t } = useI18n()
  return (
    <Button
      type="link"
      size="small"
      data-copilot-trigger
      style={{ padding: 0, height: 'auto', fontSize: 'inherit', lineHeight: 'inherit' }}
      onClick={e => {
        e.stopPropagation()
        onOpen?.()
        copilot.openSession(sessionId)
      }}
    >
      {children ?? t('openSession')}
    </Button>
  )
}
