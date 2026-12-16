import { CloseOutlined } from '@ant-design/icons'
import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { Link, useLocation } from 'react-router'
import { fetchNotifyHealth } from '../api'
import { useSession } from '../app/session'
import { useI18n } from '../i18n'
import styles from './NotifyBanner.module.css'

const DISMISS_KEY = 'openxdr_notify_banner_dismissed'

// 通知渠道断了而事件在积压时常驻提示：区分「未配置」与「连续投递失败」两档视觉权重，
// 支持本会话临时收起（新增积压或升级为失败时自动重新提示），已在设置页时不重复打扰。
export function NotifyBanner() {
  const { t, locale } = useI18n()
  const { isAdmin } = useSession()
  const { pathname } = useLocation()
  const { data } = useQuery({ queryKey: ['notify-health'], queryFn: fetchNotifyHealth, refetchInterval: 60_000 })
  const [dismissedSig, setDismissedSig] = useState<string>(() => {
    try { return sessionStorage.getItem(DISMISS_KEY) ?? '' } catch { return '' }
  })

  if (!data || data.status === 'ok' || data.pendingIncidents === 0) return null
  if (pathname === '/settings') return null

  const sig = `${data.status}:${data.pendingIncidents}`
  if (dismissedSig === sig) return null

  const isFailure = data.status !== 'unconfigured'
  const reason = data.status === 'unconfigured'
    ? t('notifyReasonUnconfigured')
    : t('notifyReasonFailing', { n: data.consecutiveFailures, error: data.lastError ?? '' })

  const dismiss = () => {
    try { sessionStorage.setItem(DISMISS_KEY, sig) } catch { /* ignore storage quota/privacy restrictions */ }
    setDismissedSig(sig)
  }

  const lead = locale === 'en'
    ? (isFailure ? 'Delivery issue' : 'Notifications unconfigured')
    : (isFailure ? '通知投递异常' : '通知渠道未配置')
  const detail = t('notifyUndelivered', { n: data.pendingIncidents, reason }).replace(/^(?:通知未送达|Notifications undelivered)[：:]\s*/i, '')

  return (
    <div className={styles.banner} data-tone={isFailure ? 'error' : 'warn'} role="status">
      <div className={styles.left}>
        <span className={styles.dot} aria-hidden="true" />
        <span className={styles.text}>
          <span className={styles.lead}>{lead}</span>
          <span>{detail}</span>
        </span>
      </div>
      <div className={styles.right}>
        {isAdmin && (
          <Link to="/settings" className={styles.actionLink}>
            <span>{t('notifyGoSettings')}</span>
            <span aria-hidden="true">→</span>
          </Link>
        )}
        <button
          type="button"
          className={styles.dismissBtn}
          title={t('notifyDismissSession')}
          aria-label={t('notifyDismissSession')}
          onClick={dismiss}
        >
          <CloseOutlined style={{ fontSize: 11 }} />
        </button>
      </div>
    </div>
  )
}
