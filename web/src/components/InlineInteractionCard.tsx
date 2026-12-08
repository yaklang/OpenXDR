import { QuestionCircleOutlined, SendOutlined } from '@ant-design/icons'
import { App, Button, Checkbox, Flex, Input, Space, Typography, theme } from 'antd'
import { useState } from 'react'
import { resolveSessionInteraction, type SessionInteraction } from '../api'
import { useI18n } from '../i18n'
import { errText } from './format'

// AI 运行中发起的 Solaris ask_user 交互卡片：支持单选/多选胶囊与自由输入，答完即恢复当前轮次
export function InlineInteractionCard({
  sessionId,
  interaction,
  canAnswer,
  onResolved,
}: {
  sessionId: string
  interaction: SessionInteraction
  canAnswer: boolean
  onResolved: (interactionId: string) => void
}) {
  const { t } = useI18n()
  const { token } = theme.useToken()
  const { message } = App.useApp()
  const [selected, setSelected] = useState<string[]>([])
  const [freeText, setFreeText] = useState('')
  const [busy, setBusy] = useState(false)

  const payload = interaction.payload ?? {}
  const options = payload.options ?? []
  const multi = !!payload.multiSelect
  const allowFreeText = payload.allowFreeText !== false || options.length === 0

  const submit = async (overrideSelected?: string[]) => {
    const picked = overrideSelected ?? selected
    const trimmed = freeText.trim()
    if (picked.length === 0 && !trimmed) return
    setBusy(true)
    try {
      const resolution: Record<string, unknown> = {}
      if (picked.length > 0) resolution.selectedOptionIds = picked
      if (trimmed) {
        resolution.answer = trimmed
      } else if (picked.length > 0) {
        const labels = picked.map(id => options.find(o => o.id === id)?.label ?? id)
        resolution.answer = labels.join(', ')
      }
      await resolveSessionInteraction(sessionId, interaction.interactionId, resolution)
      onResolved(interaction.interactionId)
    } catch (e) {
      message.error(errText(e, t))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div
      className="chat-indent"
      style={{
        background: token.colorInfoBg,
        border: `1px solid ${token.colorInfoBorder}`,
        borderRadius: 16,
        padding: '14px 18px',
        marginBlock: 8,
      }}
    >
      <Flex align="center" gap={8} style={{ marginBottom: 6 }}>
        <QuestionCircleOutlined style={{ color: token.colorPrimary, fontSize: 16 }} />
        <Typography.Text strong style={{ fontSize: 14 }}>{t('askUserTitle')}</Typography.Text>
      </Flex>
      <Typography.Paragraph style={{ marginBottom: payload.context ? 4 : 10, fontSize: 14, lineHeight: 1.65 }}>
        {payload.question || t('askUserFallbackQuestion')}
      </Typography.Paragraph>
      {payload.context && (
        <Typography.Paragraph type="secondary" style={{ fontSize: 12.5, marginBottom: 10 }}>
          {payload.context}
        </Typography.Paragraph>
      )}
      {!canAnswer ? (
        <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>{t('askUserReadonlyHint')}</Typography.Text>
      ) : (
        <Space orientation="vertical" size={10} style={{ width: '100%' }}>
          {options.length > 0 && !multi && (
            <Flex wrap gap={8}>
              {options.map(opt => (
                <Button
                  key={opt.id}
                  shape="round"
                  loading={busy}
                  onClick={() => void submit([opt.id])}
                  title={opt.description}
                >
                  {opt.label}
                </Button>
              ))}
            </Flex>
          )}
          {options.length > 0 && multi && (
            <Checkbox.Group
              value={selected}
              onChange={vals => setSelected(vals.map(String))}
              style={{ display: 'flex', flexDirection: 'column', gap: 6 }}
            >
              {options.map(opt => (
                <Checkbox key={opt.id} value={opt.id}>
                  <span>{opt.label}</span>
                  {opt.description && <Typography.Text type="secondary" style={{ marginLeft: 6, fontSize: 12 }}>{opt.description}</Typography.Text>}
                </Checkbox>
              ))}
            </Checkbox.Group>
          )}
          {(allowFreeText || multi) && (
            <Flex gap={8}>
              {allowFreeText && (
                <Input
                  value={freeText}
                  disabled={busy}
                  placeholder={t('askUserPlaceholder')}
                  onChange={e => setFreeText(e.target.value)}
                  onPressEnter={() => void submit()}
                />
              )}
              <Button
                type="primary"
                shape="round"
                icon={<SendOutlined />}
                loading={busy}
                disabled={selected.length === 0 && !freeText.trim()}
                onClick={() => void submit()}
              >
                {t('askUserSubmit')}
              </Button>
            </Flex>
          )}
        </Space>
      )}
    </div>
  )
}
