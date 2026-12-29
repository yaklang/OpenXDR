import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Alert, App, Button, Card, Col, Form, Input, InputNumber, Row, Select, Skeleton, Space, Switch, Tag, Typography, type FormInstance } from 'antd'
import { useState, type RefObject } from 'react'
import { fetchAIModels, fetchAISettings, saveAISettings, testAISettings, type AIHeaderPatch, type AIHeaderView, type AISettings, type AISettingsPatch, type AIProviderPatch } from '../api'
import { useI18n } from '../i18n'
import { LoadError } from './LoadError'
import { errText, uuid4 } from './format'

// 每项旁边标明来自控制台还是环境变量；控制台改过的可以一键回到环境变量
function Source({ field, view, onReset }: { field: string; view: AISettings; onReset: (f: string) => void }) {
  const { t } = useI18n()
  return view.source[field] === 'console'
    ? <Space size={4}><Tag color="blue" variant="filled">{t('srcConsole')}</Tag><Button type="link" size="small" aria-label={t('srcReset')} style={{ padding: 0 }} onClick={() => onReset(field)}>{t('srcReset')}</Button></Space>
    : <Tag variant="filled">{t('srcEnv')}</Tag>
}

// 密钥输入：不回显原值，只给末四位；留空不改，「清空」显式置空
function SecretField({ name, label, set, hint, view, onReset, onClear, extra }: {
  name: string; label: string; set: boolean; hint?: string; view: AISettings; onReset: (f: string) => void; onClear: () => void; extra?: string
}) {
  const { t } = useI18n()
  return (
    <Form.Item htmlFor={name} label={<Space>{label}<Source field={name} view={view} onReset={onReset} /></Space>} extra={extra}>
      <Space.Compact style={{ width: '100%', maxWidth: 520 }}>
        <Form.Item name={name} noStyle>
          <Input.Password id={name} aria-label={label} autoComplete="new-password" disabled={!view.canSaveSecrets}
            placeholder={set ? t('secretKeep', { hint: hint ? `····${hint}` : '' }) : t('secretEmpty')} />
        </Form.Item>
        {set && <Button disabled={!view.canSaveSecrets} onClick={onClear}>{t('secretClear')}</Button>}
      </Space.Compact>
    </Form.Item>
  )
}

type HeaderFormValue = { name?: string; value?: string }

// 表单行转成提交用的请求头补丁：未改名也未填值的新空行忽略；已保存的同名项留空沿用旧值，新请求头留空则保存空值
function headersPatch(rows: HeaderFormValue[] | undefined, saved: AIHeaderView[]): AIHeaderPatch[] {
  const savedNames = new Set((saved || []).map(h => h.name.toLowerCase()))
  const out: AIHeaderPatch[] = []
  for (const row of rows || []) {
    const name = (row?.name || '').trim()
    const value = row?.value || ''
    if (!name && !value) continue
    if (value !== '') out.push({ name, value })
    else if (savedNames.has(name.toLowerCase())) out.push({ name })
    else out.push({ name, value: '' })
  }
  return out
}

function HeaderRow({ form, index, watchPath, saved, canSave, onRemove }: {
  form: FormInstance; index: number; watchPath: (string | number)[]; saved: AIHeaderView[]; canSave: boolean; onRemove: () => void
}) {
  const { t } = useI18n()
  const nameField = [...watchPath, index, 'name']
  const rowName = Form.useWatch(nameField, form) as string | undefined
  const savedHeader = (saved || []).find(h => h.name.toLowerCase() === (rowName || '').trim().toLowerCase())
  return (
    <Space align="start" wrap style={{ display: 'flex', marginBottom: 8 }}>
      <Form.Item name={[index, 'name']} rules={[{ required: true, whitespace: true, message: t('aiHeaderNameRequired') }]} style={{ marginBottom: 0 }}>
        <Input placeholder={t('aiHeaderNamePlaceholder')} aria-label={t('aiHeaderName')} maxLength={64} style={{ width: 200 }} />
      </Form.Item>
      <Form.Item name={[index, 'value']} style={{ marginBottom: 0 }}>
        <Input.Password autoComplete="new-password" aria-label={t('aiHeaderValue')} disabled={!canSave} maxLength={1024}
          placeholder={savedHeader
            ? (savedHeader.hint ? t('aiHeaderKeep', { hint: `····${savedHeader.hint}` }) : t('aiHeaderKeepNoHint'))
            : t('aiHeaderValuePlaceholder')}
          style={{ width: 260 }} />
      </Form.Item>
      <Button danger onClick={onRemove}>{t('aiHeaderRemove')}</Button>
    </Space>
  )
}

function HeadersEditor({ form, listName, watchPath, label, saved, canSave }: {
  form: FormInstance; listName: string | (string | number)[]; watchPath: (string | number)[]; label: string; saved: AIHeaderView[]; canSave: boolean
}) {
  const { t } = useI18n()
  return (
    <Form.Item label={label} style={{ marginBottom: 16 }}>
      <Typography.Paragraph type="secondary" style={{ marginBottom: 8 }}>{t('aiHeadersHint')}</Typography.Paragraph>
      <Form.List name={listName}>
        {(fields, { add, remove }) => <>
          {fields.map(({ key, name: index }) => (
            <HeaderRow key={key} form={form} index={index} watchPath={watchPath} saved={saved} canSave={canSave} onRemove={() => remove(index)} />
          ))}
          <Button disabled={!canSave || fields.length >= 16} onClick={() => add({ name: '', value: '' })}>{t('aiAddHeader')}</Button>
        </>}
      </Form.List>
    </Form.Item>
  )
}

function useAISettings() {
  const { t } = useI18n()
  const { message, modal } = App.useApp()
  const client = useQueryClient()
  const query = useQuery({ queryKey: ['ai-settings'], queryFn: fetchAISettings })
  const [busy, setBusy] = useState(false)
  const save = async (p: AISettingsPatch, ok = t('settingsSaved')) => {
    setBusy(true)
    try {
      client.setQueryData(['ai-settings'], await saveAISettings(p))
      message.success(ok)
      return true
    } catch (e) {
      message.error(errText(e, t))
      return false
    } finally {
      setBusy(false)
    }
  }
  const reset = (field: string) => modal.confirm({ title: t('srcResetConfirm'), onOk: () => save({ reset: [field] }) })
  const test = async (p: AISettingsPatch & { target: 'model' | 'piModel' | 'vt' }) => {
    setBusy(true)
    try {
      const r = await testAISettings(p)
      message.success(p.target === 'vt' ? t('testVtOk', { ms: r.ms }) : t('testModelOk', { ms: r.ms, reply: r.reply || '-' }))
    } catch (e) {
      message.error(errText(e, t))
    } finally {
      setBusy(false)
    }
  }
  return { query, busy, save, reset, test }
}

// 只把改过的项发出去，没动的保持来源不变（环境变量的仍跟着环境变量走）
function diff(v: Record<string, unknown>, view: AISettings, keys: (keyof AISettings)[], secrets: string[]): AISettingsPatch {
  const p: Record<string, unknown> = {}
  for (const k of keys) if (v[k] !== undefined && v[k] !== view[k]) p[k] = v[k]
  for (const k of secrets) if (typeof v[k] === 'string' && v[k]) p[k] = v[k]
  return p as AISettingsPatch
}

// submitRef：引导页用它在「下一步」时保存；表单没动过直接放行，校验或保存失败返回 false
export function AIModelSettings({ submitRef }: { submitRef?: RefObject<(() => Promise<boolean>) | null> }) {
  const { t } = useI18n()
  const { message } = App.useApp()
  const [models, setModels] = useState<string[]>([])
  const [discovering, setDiscovering] = useState(false)
  const [providerModels, setProviderModels] = useState<Record<string, string[]>>({})
  const [clearedProviders, setClearedProviders] = useState<Record<string, boolean>>({})
  const [form] = Form.useForm()
  const { query, busy, save, reset, test } = useAISettings()
  if (query.isError) return <LoadError error={query.error} onRetry={() => query.refetch()} />
  if (!query.data) return <Card><Skeleton active /></Card>
  const view = query.data
  const protocolOptions = [
    { value: 'chat-completions', label: 'OpenAI Chat Completions' },
    { value: 'openai-responses', label: 'OpenAI Responses (Stateless)' },
    { value: 'anthropic-messages', label: 'Anthropic Messages' },
  ]
  const effortOptions = [
    { value: '', label: t('aiEffortAuto') },
    { value: 'none', label: 'none' },
    { value: 'minimal', label: 'minimal' },
    { value: 'low', label: 'low' },
    { value: 'medium', label: 'medium' },
    { value: 'high', label: 'high' },
    { value: 'xhigh', label: 'xhigh' },
    { value: 'max', label: 'max' },
  ]
  const patch = (): AISettingsPatch => ({
    ...diff(form.getFieldsValue(), view, [
      'baseUrl', 'protocol', 'model', 'piModel', 'fallbackModels', 'reasoningEffort',
      'contextWindow', 'maxOutputTokens', 'requestTimeoutSeconds', 'maxRetries', 'taskMaxRunning',
    ], ['apiKey']),
    headers: headersPatch(form.getFieldValue('headers'), view.headers || []),
    providers: (form.getFieldValue('providers') || []).map((p: AIProviderPatch) => {
      const savedProvider = view.providers?.find(x => x.id === p.id)
      return {
        id: p.id, name: p.name, baseUrl: p.baseUrl, protocol: p.protocol || 'chat-completions', model: p.model || '', piModel: p.piModel || '',
        fallbackModels: p.fallbackModels || '', enabled: p.enabled ?? false,
        headers: headersPatch(p.headers, savedProvider?.headers || []),
        ...(p.apiKey ? { apiKey: p.apiKey } : clearedProviders[p.id] ? { apiKey: '' } : {}),
      }
    }),
  })
  const clearHeaderValues = (rows: HeaderFormValue[] | undefined) => (rows || []).map(h => ({ name: h.name, value: undefined }))
  const commit = async () => {
    if (!(await save(patch()))) return false
    setClearedProviders({})
    form.setFieldsValue({
      apiKey: '',
      headers: clearHeaderValues(form.getFieldValue('headers')),
      providers: (form.getFieldValue('providers') || []).map((p: AIProviderPatch) => ({
        ...p, apiKey: undefined, headers: clearHeaderValues(p.headers as HeaderFormValue[] | undefined),
      })),
    })
    return true
  }
  if (submitRef) submitRef.current = async () => {
    if (!form.isFieldsTouched()) return true
    try { await form.validateFields() } catch { return false }
    return commit()
  }

  return (
    <Card title={t('settingsAI')}>
      <Typography.Paragraph type="secondary">{t('settingsAIHint')}</Typography.Paragraph>
      {!view.canSaveSecrets && <Alert type="info" showIcon style={{ marginBottom: 16 }} title={t('noVaultHint')} />}
      <Form form={form} layout="vertical" style={{ maxWidth: 640 }} disabled={busy} initialValues={view} key={JSON.stringify(view)}
        onFinish={commit}>
        <Form.Item name="baseUrl" label={<Space>{t('aiBaseUrl')}<Source field="baseUrl" view={view} onReset={reset} /></Space>} extra={t('aiBaseUrlHint')}
          rules={[{ required: true, pattern: /^https?:\/\/\S+$/, message: t('aiBaseUrlHint') }]}>
          <Input style={{ maxWidth: 520 }} placeholder="https://…/v1" />
        </Form.Item>
        <Form.Item name="protocol" label={<Space>{t('aiProtocol')}<Source field="protocol" view={view} onReset={reset} /></Space>} extra={t('aiProtocolHint')}>
          <Select style={{ maxWidth: 320 }} options={protocolOptions} />
        </Form.Item>
        <HeadersEditor form={form} listName="headers" watchPath={['headers']} label={t('aiHeaders')} saved={view.headers || []} canSave={view.canSaveSecrets} />
        <SecretField name="apiKey" label={t('aiApiKey')} set={view.apiKeySet} hint={view.apiKeyHint} view={view} onReset={reset}
          onClear={() => save({ apiKey: '' }, t('secretCleared'))} />
        <Button loading={discovering} style={{ marginBottom: 16 }} onClick={async () => {
          setDiscovering(true)
          try { setModels((await fetchAIModels(patch())).models); message.success(t('aiModelsLoaded')) }
          catch (e) { message.error(errText(e, t)) }
          finally { setDiscovering(false) }
        }}>{t('aiDiscoverModels')}</Button>
        {(['model', 'piModel'] as const).map(name => (
          <Form.Item key={name} label={<Space>{t(name === 'model' ? 'aiModel' : 'aiPiModel')}<Source field={name} view={view} onReset={reset} /></Space>}
            extra={t(name === 'model' ? 'aiModelHint' : 'aiPiModelHint')}>
            <Space.Compact style={{ width: '100%', maxWidth: 520 }}>
              <Form.Item name={name} noStyle><Input list="ai-model-options" placeholder={t('aiModelEmpty')} /></Form.Item>
              <Button loading={busy} onClick={() => test({ ...patch(), target: name })}>{t('testConnection')}</Button>
            </Space.Compact>
          </Form.Item>
        ))}
        <datalist id="ai-model-options">{models.map(id => <option key={id} value={id} />)}</datalist>
        <Form.Item name="fallbackModels" label={<Space>{t('aiFallbackModels')}<Source field="fallbackModels" view={view} onReset={reset} /></Space>}
          extra={t('aiFallbackHint')} getValueProps={(value: string) => ({ value: value ? value.split(',') : [] })}
          getValueFromEvent={(values: string[]) => values.join(',')}>
          <Select mode="tags" maxCount={8} tokenSeparators={[',']} options={models.map(value => ({ value, label: value }))} />
        </Form.Item>
        <Form.Item name="reasoningEffort" label={<Space>{t('aiReasoningEffort')}<Source field="reasoningEffort" view={view} onReset={reset} /></Space>} extra={t('aiReasoningEffortHint')}>
          <Select style={{ maxWidth: 260 }} options={effortOptions} />
        </Form.Item>
        <Row gutter={16}>
          <Col xs={24} sm={12}>
            <Form.Item
              name="contextWindow"
              label={<Space>{t('aiContextWindow')}<Source field="contextWindow" view={view} onReset={reset} /></Space>}
              extra={t('aiContextWindowHint')}
              rules={[{ required: true, type: 'integer', min: 16384, max: 4194304, message: t('aiContextWindowRange') }]}
            >
              <InputNumber min={16384} max={4194304} step={8192} precision={0} style={{ width: '100%' }} suffix={t('aiUnitTokens')} />
            </Form.Item>
          </Col>
          <Col xs={24} sm={12}>
            <Form.Item
              name="maxOutputTokens"
              dependencies={['contextWindow']}
              label={<Space>{t('aiMaxOutputTokens')}<Source field="maxOutputTokens" view={view} onReset={reset} /></Space>}
              extra={t('aiMaxOutputTokensHint')}
              rules={[
                { required: true, type: 'integer', min: 8192, max: 262144, message: t('aiMaxOutputTokensRange') },
                ({ getFieldValue }) => ({
                  validator(_, value) {
                    const ctxWin = getFieldValue('contextWindow')
                    if (typeof value === 'number' && typeof ctxWin === 'number' && value > Math.floor(ctxWin / 2)) {
                      return Promise.reject(new Error(t('aiMaxOutputExceedsContext')))
                    }
                    return Promise.resolve()
                  },
                }),
              ]}
            >
              <InputNumber min={8192} max={262144} step={1024} precision={0} style={{ width: '100%' }} suffix={t('aiUnitTokens')} />
            </Form.Item>
          </Col>
          <Col xs={24} sm={12}>
            <Form.Item
              name="requestTimeoutSeconds"
              label={<Space>{t('aiRequestTimeout')}<Source field="requestTimeoutSeconds" view={view} onReset={reset} /></Space>}
              extra={t('aiRequestTimeoutHint')}
              rules={[{ required: true, type: 'integer', min: 10, max: 3600, message: t('aiRequestTimeoutRange') }]}
            >
              <InputNumber min={10} max={3600} step={30} precision={0} style={{ width: '100%' }} suffix={t('aiUnitSeconds')} />
            </Form.Item>
          </Col>
          <Col xs={24} sm={12}>
            <Form.Item
              name="maxRetries"
              label={<Space>{t('aiMaxRetries')}<Source field="maxRetries" view={view} onReset={reset} /></Space>}
              extra={t('aiMaxRetriesHint')}
              rules={[{ required: true, type: 'integer', min: 0, max: 9, message: t('aiMaxRetriesRange') }]}
            >
              <InputNumber min={0} max={9} step={1} precision={0} style={{ width: '100%' }} suffix={t('aiUnitTimes')} />
            </Form.Item>
          </Col>
          <Col xs={24} sm={12}>
            <Form.Item
              name="taskMaxRunning"
              label={<Space>{t('aiTaskMaxRunning')}<Source field="taskMaxRunning" view={view} onReset={reset} /></Space>}
              extra={t('aiTaskMaxRunningHint')}
              rules={[{ required: true, type: 'integer', min: 0, max: 64, message: t('aiTaskMaxRunningRange') }]}
            >
              <InputNumber min={0} max={64} step={1} precision={0} style={{ width: '100%' }} />
            </Form.Item>
          </Col>
        </Row>
        <Typography.Title level={5}>{t('aiProviders')}</Typography.Title>
        <Typography.Paragraph type="secondary">{t('aiProvidersHint')}</Typography.Paragraph>
        <Form.List name="providers">
          {(fields, { add, remove, move }) => <>
            {fields.map(({ key, name }, index) => {
              const id = form.getFieldValue(['providers', name, 'id']) as string
              const saved = view.providers?.find(p => p.id === id)
              const options = (providerModels[id] || []).map(value => ({ value, label: value }))
              return <Card key={key} size="small" style={{ marginBottom: 16 }} title={t('aiProviderOrder', { n: index + 1 })}
                extra={<Space><Button size="small" disabled={index === 0} onClick={() => move(index, index - 1)}>{t('aiMoveUp')}</Button>
                  <Button size="small" disabled={index === fields.length - 1} onClick={() => move(index, index + 1)}>{t('aiMoveDown')}</Button>
                  <Button size="small" danger onClick={() => remove(name)}>{t('aiRemoveProvider')}</Button></Space>}>
                <Form.Item name={[name, 'id']} hidden><Input /></Form.Item>
                <Form.Item name={[name, 'name']} label={t('aiProviderName')} rules={[{ required: true }]}><Input maxLength={40} /></Form.Item>
                <Form.Item name={[name, 'enabled']} valuePropName="checked" label={t('aiProviderEnabled')}><Switch /></Form.Item>
                <Form.Item name={[name, 'baseUrl']} label={t('aiBaseUrl')} rules={[{ required: true, pattern: /^https?:\/\/\S+$/ }]}><Input placeholder="https://…/v1" /></Form.Item>
                <Form.Item name={[name, 'protocol']} label={t('aiProtocol')} initialValue="chat-completions"><Select options={protocolOptions} /></Form.Item>
                <HeadersEditor form={form} listName={[name, 'headers']} watchPath={['providers', name, 'headers']} label={t('aiHeaders')} saved={saved?.headers || []} canSave={view.canSaveSecrets} />
                <Form.Item label={t('aiApiKey')} extra={t('aiProviderKeyHint')}>
                  <Space.Compact style={{ width: '100%' }}>
                    <Form.Item name={[name, 'apiKey']} noStyle><Input.Password autoComplete="new-password" disabled={!view.canSaveSecrets}
                      onChange={e => { if (e.target.value && clearedProviders[id]) setClearedProviders(old => ({ ...old, [id]: false })) }}
                      placeholder={saved?.apiKeySet && !clearedProviders[id] ? t('secretKeep', { hint: saved.apiKeyHint ? `····${saved.apiKeyHint}` : '' }) : t('secretEmpty')} /></Form.Item>
                    {saved?.apiKeySet && <Button disabled={!view.canSaveSecrets} onClick={() => { setClearedProviders(old => ({ ...old, [id]: true })); form.setFieldValue(['providers', name, 'apiKey'], '') }}>{t('secretClear')}</Button>}
                  </Space.Compact>
                </Form.Item>
                <Button loading={discovering} style={{ marginBottom: 16 }} onClick={async () => {
                  setDiscovering(true)
                  try { const result = await fetchAIModels({ ...patch(), providerId: id }); setProviderModels(old => ({ ...old, [id]: result.models })); message.success(t('aiModelsLoaded')) }
                  catch (e) { message.error(errText(e, t)) }
                  finally { setDiscovering(false) }
                }}>{t('aiDiscoverModels')}</Button>
                {(['model', 'piModel'] as const).map(field => <Form.Item key={field} name={[name, field]} label={t(field === 'model' ? 'aiModel' : 'aiPiModel')}>
                  <Input list={`provider-models-${id}`} placeholder={t('aiProviderUnused')} />
                </Form.Item>)}
                <datalist id={`provider-models-${id}`}>{options.map(o => <option key={o.value} value={o.value} />)}</datalist>
                <Form.Item name={[name, 'fallbackModels']} label={t('aiFallbackModels')} extra={t('aiProviderModelsHint')}
                  getValueProps={(value: string) => ({ value: value ? value.split(',') : [] })} getValueFromEvent={(values: string[]) => values.join(',')}>
                  <Select mode="tags" maxCount={3} tokenSeparators={[',']} options={options} />
                </Form.Item>
              </Card>
            })}
            <Button disabled={fields.length >= 4} style={{ marginBottom: 16 }} onClick={() => add({ id: uuid4(), name: '', baseUrl: '', protocol: 'chat-completions', model: '', piModel: '', fallbackModels: '', enabled: false, headers: [] })}>{t('aiAddProvider')}</Button>
          </>}
        </Form.List>
        <Button type="primary" htmlType="submit" loading={busy}>{t('save')}</Button>
      </Form>
    </Card>
  )
}

export function IntelLookupSettings() {
  const { t } = useI18n()
  const [form] = Form.useForm()
  const { query, busy, save, reset, test } = useAISettings()
  if (query.isError) return <LoadError error={query.error} onRetry={() => query.refetch()} />
  if (!query.data) return <Card><Skeleton active /></Card>
  const view = query.data
  const patch = () => diff(form.getFieldsValue(), view, ['ptr', 'vtAlertMin'], ['vtKey', 'threatBookKey'])

  return (
    <Card title={t('settingsIntelLookup')}>
      <Typography.Paragraph type="secondary">{t('settingsIntelLookupHint')}</Typography.Paragraph>
      {!view.canSaveSecrets && <Alert type="info" showIcon style={{ marginBottom: 16 }} title={t('noVaultHint')} />}
      <Form form={form} layout="vertical" style={{ maxWidth: 640 }} disabled={busy} initialValues={view} key={JSON.stringify(view)}
        onFinish={async () => { if (await save(patch())) form.setFieldsValue({ vtKey: '', threatBookKey: '' }) }}>
        <Form.Item name="ptr" valuePropName="checked" label={<Space>{t('ptrLabel')}<Source field="ptr" view={view} onReset={reset} /></Space>} extra={t('ptrHint')}>
          <Switch />
        </Form.Item>
        <SecretField name="vtKey" label={t('vtKeyLabel')} set={view.vtKeySet} hint={view.vtKeyHint} view={view} onReset={reset}
          onClear={() => save({ vtKey: '' }, t('secretCleared'))} extra={t('vtKeyHint')} />
        <SecretField name="threatBookKey" label={t('threatBookKeyLabel')} set={view.threatBookKeySet} hint={view.threatBookKeyHint} view={view} onReset={reset}
          onClear={() => save({ threatBookKey: '' }, t('secretCleared'))} extra={t('threatBookKeyHint')} />
        <Form.Item name="vtAlertMin" label={<Space>{t('vtAlertMinLabel')}<Source field="vtAlertMin" view={view} onReset={reset} /></Space>} extra={t('vtAlertMinHint')}>
          <InputNumber min={0} max={100} style={{ width: 120 }} />
        </Form.Item>
        <Space>
          <Button type="primary" htmlType="submit" loading={busy}>{t('save')}</Button>
          <Button loading={busy} onClick={() => test({ ...patch(), target: 'vt' })}>{t('testVt')}</Button>
        </Space>
      </Form>
    </Card>
  )
}
