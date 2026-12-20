import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { App, Button, Card, Flex, Input, InputNumber, Skeleton, Space, Switch, Tag, Tooltip, Typography } from 'antd'
import { useState } from 'react'
import { fetchRunParams, saveRunParams, type RunParam, type RunParamChange } from '../api'
import { useI18n, type MsgKey } from '../i18n'
import { errText } from './format'
import { LoadError } from './LoadError'

const GROUPS = [
  { key: 'detection', title: 'rpGroupDetection' },
  { key: 'operations', title: 'rpGroupOperations' },
  { key: 'ai', title: 'rpGroupAI' },
  { key: 'session', title: 'rpGroupSession' },
  { key: 'response', title: 'rpGroupResponse' },
  { key: 'intel', title: 'rpGroupIntel' },
] as const satisfies readonly { key: RunParam['group']; title: MsgKey }[]

const UNIT: Record<NonNullable<RunParam['unit']>, MsgKey> = {
  minutes: 'rpUnitMinutes', hours: 'rpUnitHours', days: 'rpUnitDays', percent: 'rpUnitPercent', count: 'rpUnitCount', seconds: 'rpUnitSeconds', tokens: 'rpUnitTokens', mb: 'rpUnitMB',
}

// 运行参数：每组一张卡，改了点保存才提交；部署配置（环境变量）锁定的项只读，标明来源
export function RunParamsSettings() {
  const { t } = useI18n()
  const { data, isPending, isError, error, refetch } = useQuery({ queryKey: ['runparams'], queryFn: fetchRunParams })
  if (isError) return <LoadError error={error} onRetry={() => refetch()} />
  if (isPending) return <Skeleton active />
  return (
    <Flex vertical gap={16}>
      <Typography.Paragraph type="secondary" style={{ margin: 0 }}>{t('rpIntro')}</Typography.Paragraph>
      {GROUPS.map(g => <GroupCard key={g.key} title={t(g.title)} items={data.filter(p => p.group === g.key)} />)}
    </Flex>
  )
}

function GroupCard({ title, items }: { title: string; items: RunParam[] }) {
  const { t } = useI18n()
  const { message } = App.useApp()
  const client = useQueryClient()
  const [draft, setDraft] = useState<Record<string, string>>({})
  const dirty = Object.keys(draft).filter(k => draft[k] !== items.find(p => p.key === k)?.value)
  const save = useMutation({
    mutationFn: (changes: RunParamChange[]) => saveRunParams(changes),
    onSuccess: next => {
      client.setQueryData(['runparams'], next)
      setDraft({})
      message.success(t('rpSaved'))
    },
    onError: e => message.error(errText(e, t)),
  })
  const submit = () => save.mutate(dirty.map(key => ({ key, value: draft[key] })))

  return (
    <Card title={title} extra={
      <Space>
        {dirty.length > 0 && <Button onClick={() => setDraft({})} disabled={save.isPending}>{t('cancel')}</Button>}
        <Button type="primary" disabled={dirty.length === 0} loading={save.isPending} onClick={submit}>{t('save')}</Button>
      </Space>
    }>
      <Flex vertical gap={18}>
        {items.map(p => (
          <ParamRow key={p.key} p={p} value={draft[p.key] ?? p.value} busy={save.isPending}
            onChange={v => setDraft(d => ({ ...d, [p.key]: v }))}
            onReset={() => save.mutate([{ key: p.key, reset: true }])} />
        ))}
      </Flex>
    </Card>
  )
}

function ParamRow({ p, value, busy, onChange, onReset }: { p: RunParam; value: string; busy: boolean; onChange: (v: string) => void; onReset: () => void }) {
  const { t } = useI18n()
  const locked = p.source === 'env'
  const label = t(`rp_${p.key}` as MsgKey)
  const control = p.type === 'bool'
    ? <Switch aria-label={label} checked={value === 'true'} disabled={locked || busy} onChange={c => onChange(String(c))} />
    : p.type === 'int'
      ? <InputNumber aria-label={label} value={Number(value)} min={p.min} max={p.max} precision={0} disabled={locked || busy} style={{ width: 160 }}
          suffix={p.unit ? t(UNIT[p.unit]) || undefined : undefined} onChange={v => v !== null && onChange(String(v))} />
      : <Input aria-label={label} value={value} disabled={locked || busy} style={{ maxWidth: 420 }} className="mono" onChange={e => onChange(e.target.value)} />
  return (
    <Flex justify="space-between" align="center" gap={16} wrap>
      <div style={{ flex: '1 1 320px', minWidth: 0 }}>
        <Space size={6} wrap>
          <Typography.Text strong>{label}</Typography.Text>
          <Typography.Text type="secondary" className="mono" style={{ fontSize: 12 }}>{p.key}</Typography.Text>
          {locked && <Tooltip title={t('rpLockedHint')}><Tag color="gold">{t('rpLocked')}</Tag></Tooltip>}
          {p.source === 'console' && <Tag color="blue">{t('rpCustomized')}</Tag>}
          {p.restart && <Tag>{t('rpRestart')}</Tag>}
        </Space>
        <Typography.Paragraph type="secondary" style={{ margin: '2px 0 0', fontSize: 12.5 }}>
          {t(`rpd_${p.key}` as MsgKey)}{' '}{t('rpDefault', { v: p.default === '' ? t('rpEmpty') : p.type === 'bool' ? t(p.default === 'true' ? 'rpOn' : 'rpOff') : p.default })}
        </Typography.Paragraph>
      </div>
      <Space>
        {control}
        {p.source === 'console' && <Button type="link" size="small" disabled={busy} onClick={onReset}>{t('rpReset')}</Button>}
      </Space>
    </Flex>
  )
}
