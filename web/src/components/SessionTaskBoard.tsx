import {
  CheckCircleFilled, ClockCircleOutlined, DownOutlined, ExclamationCircleFilled,
  LoadingOutlined, MinusCircleOutlined, RightOutlined, UnorderedListOutlined,
} from '@ant-design/icons'
import { Flex, Space, Tag, Typography, theme } from 'antd'
import { useState } from 'react'
import type { TaskBoardRecord } from '../api'
import { useI18n } from '../i18n'

// 紧凑可折叠的任务看板条（Gemini 柔和表面风格）：复杂多步排查时展示 AI 实时进度，不喧宾夺主
export function SessionTaskBoard({ board }: { board: TaskBoardRecord | null | undefined }) {
  const { t } = useI18n()
  const { token } = theme.useToken()
  const [expanded, setExpanded] = useState(false)

  const items = board?.items ?? []
  if (items.length === 0) return null

  const doneCount = items.filter(x => x.status === 'done').length
  const inProgress = items.find(x => x.status === 'in_progress')
  const headline = board?.active_headline || board?.activeHeadline || inProgress?.title || t('taskBoardTitle')

  const statusIcon = (status: string) => {
    switch (status) {
      case 'done':
        return <CheckCircleFilled style={{ color: token.colorSuccess }} />
      case 'in_progress':
        return <LoadingOutlined style={{ color: token.colorPrimary }} />
      case 'blocked':
        return <ExclamationCircleFilled style={{ color: token.colorWarning }} />
      case 'skipped':
        return <MinusCircleOutlined style={{ color: token.colorTextQuaternary }} />
      default:
        return <ClockCircleOutlined style={{ color: token.colorTextTertiary }} />
    }
  }

  return (
    <div
      style={{
        margin: '8px 28px 0',
        background: token.colorFillQuaternary,
        borderRadius: 14,
        border: `1px solid ${token.colorBorderSecondary}`,
        overflow: 'hidden',
      }}
    >
      <button
        type="button"
        aria-expanded={expanded}
        onClick={() => setExpanded(v => !v)}
        style={{
          width: '100%',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 10,
          padding: '8px 14px',
          background: 'transparent',
          border: 'none',
          cursor: 'pointer',
          color: token.colorText,
          textAlign: 'left',
        }}
      >
        <Flex align="center" gap={8} style={{ minWidth: 0, flex: 1 }}>
          <UnorderedListOutlined style={{ color: token.colorPrimary, flex: 'none' }} />
          <Typography.Text strong ellipsis style={{ fontSize: 13 }}>{headline}</Typography.Text>
          <Tag
            color={doneCount === items.length ? 'success' : 'processing'}
            style={{ margin: 0, fontSize: 11, fontVariantNumeric: 'tabular-nums', borderRadius: 10 }}
          >
            {doneCount} / {items.length}
          </Tag>
        </Flex>
        <span style={{ fontSize: 11, color: token.colorTextTertiary, flex: 'none' }}>
          {expanded ? <DownOutlined /> : <RightOutlined />}
        </span>
      </button>
      {expanded && (
        <div style={{ padding: '4px 14px 10px', borderTop: `1px solid ${token.colorBorderSecondary}` }}>
          <Space orientation="vertical" size={6} style={{ width: '100%' }}>
            {items.map(item => (
              <Flex key={item.id} align="flex-start" gap={8}>
                <span style={{ marginTop: 2, flex: 'none' }}>{statusIcon(item.status)}</span>
                <div style={{ minWidth: 0, flex: 1 }}>
                  <Typography.Text
                    delete={item.status === 'skipped'}
                    type={item.status === 'done' || item.status === 'skipped' ? 'secondary' : undefined}
                    style={{ fontSize: 13 }}
                  >
                    {item.title}
                  </Typography.Text>
                  {item.note && (
                    <Typography.Paragraph type="secondary" style={{ fontSize: 12, margin: '2px 0 0' }}>
                      {item.note}
                    </Typography.Paragraph>
                  )}
                </div>
              </Flex>
            ))}
          </Space>
        </div>
      )}
    </div>
  )
}
