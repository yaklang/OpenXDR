import { useRef, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Alert, App, Button, Card, Input, Popconfirm, Space, Table, Tag, Typography } from 'antd'
import { HttpError, addIntel, lookupVTFile, type VTFileResult } from '../api'
import { useSession } from '../app/session'
import { useI18n } from '../i18n'
import { errText, fmtTime } from './format'

const HASH_RE = /^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$/

// VirusTotal 文件查询：按哈希查文件信誉，只展示与人工确认后加入 IOC，不自动写库
export function VTFileLookup() {
  const { t } = useI18n()
  const { message } = App.useApp()
  const { canWrite, isAdmin } = useSession()
  const client = useQueryClient()
  const lock = useRef(false)
  const [busy, setBusy] = useState(false)
  const [hash, setHash] = useState('')
  const [result, setResult] = useState<VTFileResult>()
  const [error, setError] = useState('')
  const [invalid, setInvalid] = useState(false)

  const run = async (action: () => Promise<void>) => {
    if (lock.current) return
    lock.current = true; setBusy(true); setError('')
    try { await action() } catch (e) {
      if (e instanceof HttpError && e.status === 503) setError(t('vtLookupUnconfigured'))
      else if (e instanceof HttpError && e.status === 429) setError(t('vtLookupQuota'))
      else setError(errText(e, t))
    } finally { lock.current = false; setBusy(false) }
  }
  const search = (raw: string) => {
    const v = raw.trim()
    if (!HASH_RE.test(v)) { setInvalid(true); setResult(undefined); return }
    setInvalid(false)
    void run(async () => { setResult(undefined); setResult(await lookupVTFile(v.toLowerCase())) })
  }

  return <Card title={t('vtLookupTitle')}>
    <Typography.Paragraph type="secondary">{t('vtLookupHint')}</Typography.Paragraph>
    <Input.Search aria-label={t('vtLookupPlaceholder')} placeholder={t('vtLookupPlaceholder')} style={{ width: '100%', maxWidth: 460 }}
      value={hash} onChange={e => { setHash(e.target.value); setResult(undefined); setInvalid(false) }}
      disabled={!canWrite || busy} loading={busy}
      status={invalid ? 'error' : undefined}
      onSearch={search} />
    {invalid && <Alert type="warning" showIcon title={t('vtLookupInvalidHash')} style={{ marginTop: 12 }} />}
    {error && <Alert type="error" showIcon title={error} style={{ marginTop: 12 }} />}
    {result && <div style={{ marginTop: 16 }}>
      <Space wrap>
        <Typography.Text strong copyable>{result.hash}</Typography.Text>
        <Tag>virustotal</Tag>
        {result.cached && <Tag>{t('threatBookCached')}</Tag>}
        {!result.found && <Typography.Text type="secondary">{t('vtLookupNotFound')}</Typography.Text>}
      </Space>
      {result.found && <>
        <Typography.Paragraph style={{ marginTop: 8, marginBottom: 4 }}>
          <Typography.Text type={result.stats.malicious > 0 ? 'danger' : undefined}>
            {t('vtLookupStats', {
              malicious: result.stats.malicious, suspicious: result.stats.suspicious,
              undetected: result.stats.undetected, harmless: result.stats.harmless,
            })}
          </Typography.Text>
        </Typography.Paragraph>
        {(result.name || result.type || result.size != null) && (
          <Typography.Paragraph type="secondary" style={{ marginBottom: 4 }}>
            {t('vtLookupMeta', { name: result.name ?? '-', type: result.type ?? '-', size: result.size ?? '-' })}
          </Typography.Paragraph>
        )}
        {result.tlsh && <Typography.Paragraph type="secondary" style={{ marginBottom: 4 }}>
          <Typography.Text className="mono" copyable>{t('vtLookupTLSH', { tlsh: result.tlsh })}</Typography.Text>
        </Typography.Paragraph>}
      </>}
      <Typography.Paragraph type="secondary" style={{ marginTop: 8 }}>
        {t('threatBookTimes', { queried: fmtTime(result.queriedAt), expires: fmtTime(result.expiresAt) })}
      </Typography.Paragraph>
      {result.found && (result.engines ?? []).length > 0 && (
        <Table
          size="small"
          rowKey={r => r.engine}
          pagination={false}
          dataSource={(result.engines ?? []).slice(0, 10)}
          title={() => t('vtLookupEngines', { n: Math.min(10, (result.engines ?? []).length) })}
          columns={[
            { title: t('avRuleEngine'), dataIndex: 'engine', width: 220 },
            { title: t('thResult'), dataIndex: 'verdict', width: 140, render: v => <Tag color={v === 'malicious' ? 'red' : v === 'suspicious' ? 'orange' : v === 'harmless' ? 'green' : 'default'}>{v}</Tag> },
            { title: t('thTarget'), dataIndex: 'result', render: v => v || '—' },
          ]}
        />
      )}
      {result.found && (result.engines ?? []).length === 0 && <Typography.Text type="secondary">{t('vtLookupNoEngines')}</Typography.Text>}
      {result.found && <Popconfirm title={t('vtLookupImportConfirm')} onConfirm={() => void run(async () => {
        try {
          await addIntel({ kind: 'hash', value: result.hash, source: 'virustotal', severity: 4, expiresInDays: 30 })
          message.success(t('intelImported', { n: 1, skipped: 0 }))
        } catch (e) {
          if (e instanceof HttpError && e.status === 409) message.info(t('intelAlreadyExists'))
          else throw e
        }
        await client.invalidateQueries({ queryKey: ['intel'] })
      })}>
        <Button disabled={!isAdmin || busy} style={{ marginTop: 12 }}>{t('vtLookupImport')}</Button>
      </Popconfirm>}
    </div>}
  </Card>
}
