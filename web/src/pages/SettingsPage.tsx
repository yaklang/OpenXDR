import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { App, Button, Card, Form, Input, Select, Skeleton, Space, Switch, Tabs, Tooltip, Typography } from 'antd'
import { useEffect, type RefObject } from 'react'
import { useSearchParams } from 'react-router'
import { fetchDeceptionConfig, fetchNotifySettings, saveDeceptionConfig, saveNotifySettings, testNotifySettings, type NotifySettings } from '../api'
import { AIModelSettings, IntelLookupSettings } from '../components/AISettings'
import { AIKnowledgeSettings } from '../components/AIKnowledgeSettings'
import { AIAccuracy } from '../components/AIAccuracy'
import { AIUsageOverview } from '../components/AIUsage'
import { TelemetrySettings } from '../components/TelemetrySettings'
import { RunParamsSettings } from '../components/RunParamsSettings'
import { LoadError } from '../components/LoadError'
import { Page } from '../components/Page'
import { useI18n } from '../i18n'
import { errText } from '../components/format'

const TABS = ['notify', 'ai', 'knowledge', 'intel', 'usage', 'accuracy', 'telemetry', 'params', 'features'] as const

// 系统设置：运营中会改的配置集中在这里，按标签分开；当前标签记在地址栏，链接可以直接打开某一页
export function SettingsPage() {
  const { t } = useI18n()
  const [params, setParams] = useSearchParams()
  const tab = TABS.find(x => x === params.get('tab')) ?? 'notify'
  return (
    <Page title={t('navSettings')} subtitle={t('settingsSubtitle')}>
      <Tabs activeKey={tab} onChange={k => setParams(k === 'notify' ? {} : { tab: k }, { replace: true })} destroyOnHidden
        items={[
          { key: 'notify', label: t('settingsNotify'), children: <NotifySettingsCard /> },
          { key: 'ai', label: t('settingsAI'), children: <AIModelSettings /> },
          { key: 'knowledge', label: t('settingsKnowledge'), children: <AIKnowledgeSettings /> },
          { key: 'intel', label: t('settingsIntelLookup'), children: <IntelLookupSettings /> },
          { key: 'usage', label: t('settingsUsage'), children: <AIUsageOverview /> },
          { key: 'accuracy', label: t('settingsAccuracy'), children: <AIAccuracy /> },
          { key: 'telemetry', label: t('settingsTelemetry'), children: <TelemetrySettings /> },
          { key: 'params', label: t('settingsRunParams'), children: <RunParamsSettings /> },
          { key: 'features', label: t('settingsFeatures'), children: <FeatureSettingsCard /> },
        ]} />
    </Page>
  )
}

function FeatureSettingsCard() {
  const { t } = useI18n()
  const { message } = App.useApp()
  const client = useQueryClient()
  const { data, isPending, isError, error, refetch } = useQuery({ queryKey: ['deception-config'], queryFn: fetchDeceptionConfig })
  const toggle = useMutation({
    mutationFn: (enabled: boolean) => saveDeceptionConfig(enabled),
    onSuccess: (next) => {
      client.setQueryData(['deception-config'], next)
      void client.invalidateQueries({ queryKey: ['deception-config'] })
      message.success(t(next.enabled ? 'deceptionEnabledSaved' : 'deceptionDisabledSaved'))
    },
    onError: e => message.error(errText(e, t)),
  })
  const sw = (
    <Switch
      checked={!!data?.enabled}
      loading={toggle.isPending}
      disabled={!!data?.locked}
      onChange={checked => toggle.mutate(checked)}
    />
  )
  return (
    <Card title={t('settingsFeatures')}>
      <Typography.Paragraph type="secondary">{t('settingsFeaturesHint')}</Typography.Paragraph>
      {isPending ? <Skeleton active /> : isError ? <LoadError error={error} onRetry={() => refetch()} /> : (
        <Space align="start" size="large" style={{ justifyContent: 'space-between', width: '100%', maxWidth: 640 }}>
          <div>
            <Typography.Text strong>{t('deceptionFeatureName')}</Typography.Text>
            <Typography.Paragraph type="secondary" style={{ marginBottom: 0, marginTop: 4 }}>
              {t('deceptionFeatureHint')}
            </Typography.Paragraph>
          </div>
          {data?.locked ? <Tooltip title={t('deceptionLocked', { name: 'DECEPTION_ENABLED' })}>{sw}</Tooltip> : sw}
        </Space>
      )}
    </Card>
  )
}

// 通知：出口只有一个——IM 群，填地址、点测试、保存
// submitRef：引导页用它在「下一步」时保存；表单没动过直接放行，校验或保存失败返回 false
export function NotifySettingsCard({ submitRef }: { submitRef?: RefObject<(() => Promise<boolean>) | null> }) {
  const { t } = useI18n()
  const { message } = App.useApp()
  const [form] = Form.useForm<NotifySettings>()
  const { data, isPending, isError, error, refetch } = useQuery({ queryKey: ['notify-settings'], queryFn: fetchNotifySettings })

  useEffect(() => {
    // 控制台地址没填过就用当前地址，绝大多数情况正是它
    if (data) form.setFieldsValue({ ...data, linkBase: data.linkBase || window.location.origin })
  }, [data, form])

  const save = useMutation({
    mutationFn: (v: NotifySettings) => saveNotifySettings(v),
    onSuccess: () => message.success(t('notifySaved')),
    onError: e => message.error(errText(e, t)),
  })
  if (submitRef) submitRef.current = async () => {
    if (!form.isFieldsTouched()) return true
    try { await save.mutateAsync(await form.validateFields()); return true } catch { return false }
  }
  const test = useMutation({
    mutationFn: (v: NotifySettings) => testNotifySettings(v),
    onSuccess: () => message.success(t('notifyTestOk')),
    onError: e => message.error(errText(e, t)),
  })

  const formats = [
    { value: 'dingtalk', label: t('formatDingtalk') },
    { value: 'feishu', label: t('formatFeishu') },
    { value: 'wecom', label: t('formatWecom') },
    { value: 'generic', label: t('formatGeneric') },
  ]
  const severities = [
    { value: 0, label: t('notifyAllSeverity') },
    ...[1, 2, 3, 4, 5].map(n => ({ value: n, label: t(`sev${n}` as 'sev1') })),
  ]

  return (
    <Card title={t('settingsNotify')}>
      <Typography.Paragraph type="secondary">{t('settingsNotifyHint')}</Typography.Paragraph>
      {isPending ? <Skeleton active /> : isError ? <LoadError error={error} onRetry={() => refetch()} /> : (
        <Form form={form} layout="vertical" style={{ maxWidth: 640 }} onFinish={v => save.mutate(v)}>
          <Form.Item name="url" label={t('notifyUrl')} extra={t('notifyUrlHint')}>
            <Input allowClear placeholder="https://oapi.dingtalk.com/robot/send?access_token=…" />
          </Form.Item>
          <Form.Item name="format" label={t('notifyFormat')}>
            <Select options={formats} style={{ width: 200 }} />
          </Form.Item>
          <Form.Item name="linkBase" label={t('notifyLinkBase')} extra={t('notifyLinkBaseHint')}>
            <Input />
          </Form.Item>
          <Form.Item name="minSeverity" label={t('notifyMinSeverity')}>
            <Select options={severities} style={{ width: 200 }} />
          </Form.Item>
          <Space>
            <Button type="primary" htmlType="submit" loading={save.isPending}>{t('save')}</Button>
            <Button loading={test.isPending} onClick={() => test.mutate(form.getFieldsValue())}>{t('notifyTest')}</Button>
          </Space>
        </Form>
      )}
    </Card>
  )
}
