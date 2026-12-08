import { CopyOutlined, FileTextOutlined } from '@ant-design/icons'
import { Alert, App, Button, Drawer, Flex, Space, Spin, Typography } from 'antd'
import { useEffect, useRef, useState } from 'react'
import { fetchSessionArtifact, type ArtifactSlice } from '../api'
import { useI18n } from '../i18n'
import { errText } from './format'

// Solaris 大工具输出产物分页抽屉：按 64 KiB 分片按需加载，不撑爆对话主消息流
export function ArtifactDrawer({
  sessionId,
  artifactRef,
  onClose,
}: {
  sessionId?: string
  artifactRef: string | null
  onClose: () => void
}) {
  const { t } = useI18n()
  const { message } = App.useApp()
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [content, setContent] = useState('')
  const [meta, setMeta] = useState<Pick<ArtifactSlice, 'offset' | 'totalBytes' | 'done' | 'sha256'> | null>(null)
  const reqSeq = useRef(0)

  const loadSlice = async (offset: number, append: boolean) => {
    if (!sessionId || !artifactRef) return
    const seq = ++reqSeq.current
    setLoading(true)
    setError(null)
    try {
      const slice = await fetchSessionArtifact(sessionId, artifactRef, offset, 65536)
      if (seq !== reqSeq.current) return
      const nextOffset = slice.nextOffset ?? (slice.offset + new TextEncoder().encode(slice.text).length)
      setContent(prev => (append ? prev + slice.text : slice.text))
      setMeta({
        offset: nextOffset,
        totalBytes: slice.totalBytes,
        done: slice.done,
        sha256: slice.sha256,
      })
    } catch (e) {
      if (seq !== reqSeq.current) return
      setError(errText(e, t))
    } finally {
      if (seq === reqSeq.current) setLoading(false)
    }
  }

  useEffect(() => {
    reqSeq.current++
    if (!sessionId || !artifactRef) {
      setContent('')
      setMeta(null)
      setError(null)
      setLoading(false)
      return
    }
    void loadSlice(0, false)
  }, [sessionId, artifactRef]) // eslint-disable-line react-hooks/exhaustive-deps

  const copyAll = async () => {
    try {
      await navigator.clipboard.writeText(content)
      message.success(t('copied'))
    } catch {
      message.error(t('copyMessage'))
    }
  }

  return (
    <Drawer
      size={760}
      open={!!artifactRef}
      onClose={onClose}
      title={
        <Space size={8}>
          <FileTextOutlined />
          <span className="mono">{artifactRef}</span>
        </Space>
      }
      extra={
        <Button icon={<CopyOutlined />} disabled={!content} onClick={() => void copyAll()}>
          {t('copyMessage')}
        </Button>
      }
    >
      {error && <Alert type="error" showIcon title={error} style={{ marginBottom: 12 }} />}
      {meta && (
        <Flex justify="space-between" align="center" wrap gap={8} style={{ marginBottom: 10 }}>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {t('artifactBytes', { loaded: meta.offset.toLocaleString(), total: meta.totalBytes.toLocaleString() })}
          </Typography.Text>
          {meta.sha256 && <Typography.Text type="secondary" className="mono" style={{ fontSize: 11 }}>SHA256: {meta.sha256.slice(0, 16)}…</Typography.Text>}
        </Flex>
      )}
      {loading && !content ? (
        <Spin style={{ display: 'block', margin: '48px auto' }} />
      ) : (
        <pre className="chat-code" style={{ maxHeight: '72vh', overflow: 'auto', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
          {content || t('emptyOutput')}
        </pre>
      )}
      {meta && !meta.done && (
        <div style={{ marginTop: 12, textAlign: 'center' }}>
          <Button shape="round" loading={loading} onClick={() => void loadSlice(meta.offset, true)}>
            {t('artifactLoadMore')}
          </Button>
        </div>
      )}
    </Drawer>
  )
}
