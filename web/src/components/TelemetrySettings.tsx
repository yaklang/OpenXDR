import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Alert, App, Button, Card, Checkbox, Empty, Input, Modal, Popconfirm, Skeleton, Space, Switch, Table, Tag, Typography } from 'antd'
import { useEffect, useState } from 'react'
import {
  fetchTelemetrySettings,
  forgetTelemetry,
  previewTelemetrySettings,
  saveTelemetrySettings,
  uploadTelemetryNow,
  type TelemetryPreview,
  type TelemetryUploadRecord,
} from '../api'
import { useI18n } from '../i18n'
import { LoadError } from './LoadError'
import { errText, fmtTime } from './format'

// 匿名使用遥测设置：默认关闭、整装级、仅 admin 可改；勾选层显式保存，载荷可先预览再上传
export function TelemetrySettings() {
  const { t } = useI18n()
  const { message } = App.useApp()
  const client = useQueryClient()
  const query = useQuery({ queryKey: ['telemetry-settings'], queryFn: fetchTelemetrySettings })

  // 本地草稿：与已保存视图分开，用户改动未保存前不覆盖
  const [enabled, setEnabled] = useState(false)
  const [tiers, setTiers] = useState<string[]>([])
  const [endpoint, setEndpoint] = useState('')
  const [preview, setPreview] = useState<TelemetryPreview | null>(null)
  const [previewOpen, setPreviewOpen] = useState(false)

  useEffect(() => {
    if (!query.data) return
    setEnabled(query.data.enabled)
    setTiers(query.data.tiers)
    setEndpoint(query.data.endpoint)
  }, [query.data])

  const save = useMutation({
    mutationFn: () => saveTelemetrySettings({ enabled, tiers, endpoint: endpoint.trim() }),
    onSuccess: (next) => {
      client.setQueryData(['telemetry-settings'], next)
      message.success(t('telemetrySaved'))
    },
    onError: e => message.error(errText(e, t)),
  })
  const previewMut = useMutation({
    mutationFn: () => previewTelemetrySettings({ tiers }),
    onSuccess: (r) => { setPreview(r); setPreviewOpen(true) },
    onError: e => message.error(errText(e, t)),
  })
  const upload = useMutation({
    mutationFn: () => uploadTelemetryNow(),
    onSuccess: (rec) => {
      if (rec.status === 'sent') message.success(t('telemetryUploaded'))
      else message.error(rec.error ? `${t('telemetryUploadFailed')}: ${rec.error}` : t('telemetryUploadFailed'))
      void client.invalidateQueries({ queryKey: ['telemetry-settings'] })
    },
    onError: e => message.error(errText(e, t)),
  })
  const forget = useMutation({
    mutationFn: () => forgetTelemetry(),
    onSuccess: (next) => {
      client.setQueryData(['telemetry-settings'], next)
      setPreview(null)
      setPreviewOpen(false)
      message.success(t('telemetryForgotten'))
    },
    onError: e => message.error(errText(e, t)),
  })

  if (query.isError) return <LoadError error={query.error} onRetry={() => query.refetch()} />
  if (!query.data) return <Card title={t('settingsTelemetry')}><Skeleton active /></Card>
  const view = query.data

  const disabled = view.lockedByEnv || !view.vaultAvailable
  const lockedHint = view.lockedByEnv ? t('telemetryLockedByEnv') : (!view.vaultAvailable ? t('telemetryNoVault') : '')
  const busy = save.isPending || previewMut.isPending || upload.isPending || forget.isPending

  const toggleTier = (key: string, checked: boolean) => {
    setTiers(old => checked ? (old.includes(key) ? old : [...old, key]) : old.filter(k => k !== key))
  }
  const onSave = () => {
    if (enabled && tiers.length === 0) {
      message.warning(t('telemetryPickTier'))
      return
    }
    save.mutate()
  }
  const uploads = view.uploads ?? (view.lastUpload ? [view.lastUpload] : [])
  const statusTag = (status: string) => (
    <Tag color={status === 'sent' ? 'green' : status === 'failed' ? 'red' : 'default'} variant="filled">
      {status === 'sent' ? t('telemetryStatusSent') : status === 'failed' ? t('telemetryStatusFailed') : status}
    </Tag>
  )

  return (
    <Card title={t('settingsTelemetry')}>
      <Typography.Paragraph type="secondary">{t('telemetryHint')}</Typography.Paragraph>
      <Alert type="info" showIcon style={{ marginBottom: 16 }} title={t('telemetryAlert')} />
      {lockedHint && <Alert type="warning" showIcon style={{ marginBottom: 16 }} title={lockedHint} />}

      <Space direction="vertical" size="middle" style={{ width: '100%', maxWidth: 720 }}>
        <Space size="middle">
          <Typography.Text strong>{t('telemetryEnabled')}</Typography.Text>
          <Switch
            checked={enabled}
            loading={save.isPending}
            disabled={disabled}
            onChange={setEnabled}
          />
          {!enabled && <Typography.Text type="secondary">{t('telemetryEnabledOff')}</Typography.Text>}
        </Space>

        <div>
          <Typography.Text strong>{t('telemetryTiers')}</Typography.Text>
          <div style={{ marginTop: 8 }}>
            {view.tierDefs.map(d => (
              <div key={d.key} style={{ marginBottom: 10 }}>
                <Checkbox
                  checked={tiers.includes(d.key)}
                  disabled={disabled}
                  onChange={e => toggleTier(d.key, e.target.checked)}
                >
                  {d.name}
                </Checkbox>
                <Typography.Paragraph type="secondary" style={{ margin: '2px 0 0 24px' }}>
                  {d.desc}
                  {d.sampleCap !== undefined && <> {t('telemetrySampleCap', { n: d.sampleCap })}</>}
                </Typography.Paragraph>
              </div>
            ))}
          </div>
        </div>

        <div>
          <Typography.Text strong>{t('telemetryEndpoint')}</Typography.Text>
          <Input
            style={{ marginTop: 8 }}
            value={endpoint}
            disabled={disabled}
            placeholder={view.defaultEndpoint}
            onChange={e => setEndpoint(e.target.value)}
          />
          <Typography.Paragraph type="secondary" style={{ marginTop: 4, marginBottom: 0 }}>
            {t('telemetryEndpointPlaceholder')}
          </Typography.Paragraph>
          <Typography.Paragraph type="secondary" style={{ marginTop: 4, marginBottom: 0 }}>
            {t('telemetryEffectiveEndpoint', { url: view.effectiveEndpoint })}
          </Typography.Paragraph>
        </div>

        <Space wrap>
          <Button type="primary" loading={save.isPending} disabled={disabled} onClick={onSave}>
            {t('telemetrySave')}
          </Button>
          <Button loading={previewMut.isPending} disabled={tiers.length === 0} onClick={() => previewMut.mutate()}>
            {t('telemetryPreview')}
          </Button>
          <Button loading={upload.isPending} disabled={!view.enabled || view.lockedByEnv} onClick={() => upload.mutate()}>
            {t('telemetryUploadNow')}
          </Button>
          <Popconfirm
            title={t('telemetryForgetTitle')}
            description={t('telemetryForgetConfirm')}
            okButtonProps={{ danger: true }}
            onConfirm={() => forget.mutate()}
            disabled={busy}
          >
            <Button danger loading={forget.isPending} disabled={disabled}>
              {t('telemetryForget')}
            </Button>
          </Popconfirm>
        </Space>

        {view.grantedAt && (
          <Typography.Text type="secondary">
            {t('telemetryConsentInfo', {
              at: fmtTime(view.grantedAt),
              by: view.grantedBy || '-',
              version: view.consentVersion,
              salt: view.saltVersion,
            })}
          </Typography.Text>
        )}
        <Typography.Text type="secondary" style={{ wordBreak: 'break-all' }}>
          {t('telemetryInstallId', { id: view.installId })}
        </Typography.Text>

        <div>
          <Typography.Title level={5} style={{ marginTop: 8 }}>{t('telemetryUploads')}</Typography.Title>
          <Table<TelemetryUploadRecord>
            size="small"
            rowKey="batchId"
            pagination={false}
            scroll={{ x: 760 }}
            dataSource={uploads}
            locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} /> }}
            columns={[
              { title: t('telemetryUploadTime'), dataIndex: 'sentAt', width: 170, render: (v: string) => fmtTime(v) },
              {
                title: t('telemetryUploadWindow'), dataIndex: 'windowFrom', width: 190,
                render: (_: unknown, r) => `${r.windowFrom}${r.windowTo && r.windowTo !== r.windowFrom ? ` ~ ${r.windowTo}` : ''}`,
              },
              { title: t('telemetryUploadTiers'), dataIndex: 'tiers', render: (v: string[]) => v?.join(', ') || '-' },
              { title: t('telemetryUploadBytes'), dataIndex: 'bytes', width: 90, align: 'right', render: (v: number) => v?.toLocaleString() },
              { title: t('telemetryUploadStatus'), dataIndex: 'status', width: 110, render: (v: string) => statusTag(v) },
              { title: t('telemetryUploadError'), dataIndex: 'error', ellipsis: true, render: (v?: string) => v || '-' },
            ]}
          />
        </div>
      </Space>

      <Modal
        open={previewOpen}
        title={t('telemetryPreviewTitle')}
        onCancel={() => setPreviewOpen(false)}
        footer={<Button onClick={() => setPreviewOpen(false)}>{t('telemetryPreviewClose')}</Button>}
        width={860}
      >
        {preview && (
          <>
            <Typography.Paragraph type="secondary">
              {t('telemetryPreviewBytes', { bytes: preview.bytes.toLocaleString() })}
            </Typography.Paragraph>
            <pre style={{ maxHeight: 480, overflow: 'auto', fontSize: 12, margin: 0 }}>{JSON.stringify(preview.payload, null, 2)}</pre>
          </>
        )}
      </Modal>
    </Card>
  )
}
