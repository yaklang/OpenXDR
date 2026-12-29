import { ThreatBookLookup } from '../components/ThreatBookLookup'
import { VTFileLookup } from '../components/VTFileLookup'
import { DeleteOutlined, ImportOutlined, PlusOutlined, SyncOutlined } from '@ant-design/icons'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { App, Button, Card, Checkbox, Empty, Flex, Form, Input, InputNumber, List, Modal, Popconfirm, Select, Space, Spin, Switch, Table, Tag, Typography } from 'antd'
import { useMemo, useRef, useState } from 'react'
import { addCustomIntelFeed, addIntelAllow, deleteCustomIntelFeed, deleteIntel, deleteIntelAllow, fetchIntel, fetchIntelAllowlist, fetchIntelFeeds, fetchIntelSources, importIntel, revokeIntelSource, saveIntelFeeds, syncIntelFeeds, type CustomFeedInput, type IntelAllowRow, type IntelFeeds, type IntelRow } from '../api'
import { useSession } from '../app/session'
import { LoadError } from '../components/LoadError'
import { Clamp } from '../components/Clamp'
import { Page, STICKY_HEADER, TableCard } from '../components/Page'
import { SeverityTag, fmtTime, errText } from '../components/format'
import { useI18n, type MsgKey } from '../i18n'

// 情报订阅：开关即时生效（开的马上拉、关的马上清），自定义源增删后立即同步，命中过的订阅情报直接列出来
function FeedsCard() {
  const { t } = useI18n()
  const { message } = App.useApp()
  const client = useQueryClient()
  const { isAdmin } = useSession()
  const { data, isPending, isError, error, refetch } = useQuery({ queryKey: ['intel-feeds'], queryFn: fetchIntelFeeds })
  const pending = useRef(false)
  const [busy, setBusy] = useState<string>()
  const [adding, setAdding] = useState(false)
  const [form] = Form.useForm<CustomFeedInput>()
  // 接口保存整份订阅配置，串行提交，避免后一次用旧快照覆盖前一次。
  const run = async (key: string, call: () => Promise<IntelFeeds>) => {
    if (pending.current || !data) return false
    pending.current = true
    setBusy(key)
    try {
      client.setQueryData(['intel-feeds'], await call())
      await client.invalidateQueries({ queryKey: ['intel'] })
      return true
    } catch (e) {
      message.error(errText(e, t))
      // 配置可能已保存、同步才失败；重新读取实际开关与情报，避免旧快照覆盖下一次操作。
      await Promise.all([
        client.invalidateQueries({ queryKey: ['intel-feeds'] }),
        client.invalidateQueries({ queryKey: ['intel'] }),
      ])
      return false
    } finally {
      pending.current = false
      setBusy(undefined)
    }
  }
  const toggle = (id: string, on: boolean) => run(id, () => saveIntelFeeds(data!.feeds.filter(f => f.id === id ? on : f.enabled).map(f => f.id)))
  const add = async (v: CustomFeedInput) => {
    if (await run('add', () => addCustomIntelFeed(v))) setAdding(false)
  }

  return (
    <Card
      title={t('intelFeeds')}
      extra={isAdmin && <Space>
        <Button icon={<PlusOutlined />} disabled={!!busy || isPending || isError} onClick={() => { form.resetFields(); setAdding(true) }}>{t('intelFeedAdd')}</Button>
        <Button icon={<SyncOutlined />} loading={busy === 'sync'} disabled={!!busy || isPending || isError} onClick={() => run('sync', syncIntelFeeds)}>{t('intelFeedSync')}</Button>
      </Space>}
    >
      {isError ? <LoadError error={error} onRetry={() => refetch()} /> : isPending ? <Spin /> : <>
      <Typography.Paragraph type="secondary">{t('intelFeedsHint', { n: data?.intervalHours ?? 6 })}</Typography.Paragraph>
      <List
        className="intel-feed-list"
        size="small"
        split={false}
        dataSource={data?.feeds ?? []}
        renderItem={f => (
          <List.Item
            actions={[
              <Switch key="on" checked={f.enabled} aria-label={feedName(f, t)} disabled={!isAdmin || !!busy} loading={busy === f.id}
                onChange={on => toggle(f.id, on)} />,
              ...(f.custom && isAdmin ? [
                <Popconfirm key="del" title={t('intelFeedDeleteConfirm')} onConfirm={() => run('del:' + f.id, () => deleteCustomIntelFeed(f.id))}>
                  <Button type="text" danger size="small" icon={<DeleteOutlined />} aria-label={t('del')} disabled={!!busy} loading={busy === 'del:' + f.id} />
                </Popconfirm>,
              ] : []),
            ]}
          >
            <List.Item.Meta
              title={<Space wrap><span>{feedName(f, t)}</span><SeverityTag value={f.severity} />
                {f.optional && <Tag>{t('intelFeedOptional')}</Tag>}
                {f.custom && <Tag color="blue">{t('intelFeedCustom')}</Tag>}
                {f.custom && <Tag>{t(FORMAT_KEY[f.custom.format])}</Tag>}
                {f.attribution && <Typography.Link href={f.attribution} target="_blank" rel="noopener noreferrer">{t('intelFeedAttribution')}</Typography.Link>}
              </Space>}
              description={<>
                {FEED_HINT[f.id] && <div style={{ marginBottom: 4 }}>{t(FEED_HINT[f.id])}</div>}
                {f.custom && <div style={{ marginBottom: 4 }}><Typography.Text className="mono">{f.url}</Typography.Text>
                  {f.custom.headerName && <> · {t('intelFeedHeaderSet', { name: f.custom.headerName })}</>}</div>}
                <Space wrap size={12}>
                  <span>{t('intelFeedCount', { n: f.count })}</span>
                  <span>{t('intelFeedHits', { n: f.hits })}</span>
                  <span>{f.syncedAt ? t('intelFeedSynced', { time: fmtTime(f.syncedAt) }) : t('intelFeedNever')}</span>
                  {f.error && f.attemptedAt && <span>{t('intelFeedAttempted', { time: fmtTime(f.attemptedAt) })}</span>}
                  {f.error && <Typography.Text type="danger">{t('intelFeedError', { err: f.error })}</Typography.Text>}
                </Space>
              </>}
            />
          </List.Item>
        )}
      />
      <Typography.Title level={5} style={{ marginTop: 20, marginBottom: 10 }}>{t('intelFeedHitList')}</Typography.Title>
      <Table<IntelRow>
        scroll={{ x: 750 }}
        size="small"
        rowKey="id"
        dataSource={data?.hits ?? []}
        pagination={{ pageSize: 10, hideOnSinglePage: true }}
        locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t('intelFeedNoHits')} /> }}
        columns={[
          { title: t('thKind'), dataIndex: 'kind', width: 95, sorter: (a, b) => a.kind.localeCompare(b.kind), render: v => <Tag>{kindLabel(v, t)}</Tag> },
          { title: t('thValue'), dataIndex: 'value', sorter: (a, b) => a.value.localeCompare(b.value), render: (v, r) => <Typography.Text className="mono" copyable title={r.note ?? ''} style={{ overflowWrap: 'anywhere' }}>{v}</Typography.Text> },
          { title: t('thSource'), dataIndex: 'source', width: 160, sorter: (a, b) => (a.source ?? '').localeCompare(b.source ?? '') },
          { title: t('thHits'), dataIndex: 'matchedCount', width: 95, align: 'right', sorter: (a, b) => a.matchedCount - b.matchedCount },
          { title: t('thLastMatched'), dataIndex: 'lastMatchedAt', width: 110, sorter: (a, b) => (a.lastMatchedAt ?? '').localeCompare(b.lastMatchedAt ?? ''), render: fmtTime },
        ]}
      />
      </>}
      <Modal open={adding} title={t('intelFeedAdd')} onCancel={() => { if (busy !== 'add') setAdding(false) }} closable={busy !== 'add'} maskClosable={busy !== 'add'}
        cancelButtonProps={{ disabled: busy === 'add' }} onOk={() => form.submit()} confirmLoading={busy === 'add'} width={640} destroyOnHidden>
        <Typography.Paragraph type="secondary">{t('intelFeedAddHint')}</Typography.Paragraph>
        <Form disabled={busy === 'add'} form={form} layout="vertical" onFinish={add} initialValues={{ format: 'list', severity: 3 }}>
          <Form.Item name="name" label={t('intelFeedName')} rules={[{ required: true, whitespace: true, max: 64 }]}>
            <Input maxLength={64} />
          </Form.Item>
          <Form.Item name="url" label={t('intelFeedURL')} extra={t('intelFeedURLHint')} rules={[{ required: true, whitespace: true }, { pattern: /^https:\/\//, message: t('intelFeedURLHttps') }]}>
            <Input.Password visibilityToggle autoComplete="off" placeholder="https://" />
          </Form.Item>
          <Space wrap align="start">
            <Form.Item name="format" label={t('intelFeedFormat')}>
              <Select style={{ width: 280 }} options={(['list', 'hosts', 'threatfox'] as const).map(v => ({ value: v, label: t(FORMAT_KEY[v]) }))} />
            </Form.Item>
            <Form.Item name="severity" label={t('thSeverity')}>
              <InputNumber min={1} max={5} precision={0} style={{ width: 120 }} />
            </Form.Item>
          </Space>
          <Space wrap align="start">
            <Form.Item name="headerName" label={t('intelFeedHeaderName')} extra={t('intelFeedHeaderHint')}>
              <Input style={{ width: 220 }} placeholder="Auth-Key" autoComplete="off" />
            </Form.Item>
            <Form.Item name="headerValue" label={t('intelFeedHeaderValue')}>
              <Input.Password style={{ width: 280 }} autoComplete="new-password" />
            </Form.Item>
          </Space>
        </Form>
      </Modal>
    </Card>
  )
}

const FORMAT_KEY: Record<'list' | 'hosts' | 'threatfox', MsgKey> = { list: 'intelFeedFormatList', hosts: 'intelFeedFormatHosts', threatfox: 'intelFeedFormatThreatFox' }

// 威胁情报：命中数让每条 IOC 的价值可见，长期零命中的陈年情报该清理
// 内置订阅源名称按 ID 走前端翻译，服务端名称只作未知源的兜底
const FEED_KEY: Record<string, MsgKey> = { feodo: 'feedFeodo', 'et-compromised': 'feedETCompromised', netapi: 'feedNetAPI' }
// 需要说明适用场景的源
const FEED_HINT: Record<string, MsgKey> = { netapi: 'feedNetAPIHint' }
const feedName = (f: { id: string; name: string }, t: (key: MsgKey) => string) => (FEED_KEY[f.id] ? t(FEED_KEY[f.id]) : f.name)

// 情报类型：ip / domain / hash 是存储值，界面上显示成可读名称
// 情报白名单：只有全局 admin 能增删（与情报写入同一门槛），必须写原因
function AllowlistCard() {
  const { t } = useI18n()
  const { message } = App.useApp()
  const client = useQueryClient()
  const { isAdmin } = useSession()
  const [adding, setAdding] = useState(false)
  const [busy, setBusy] = useState(false)
  const [form] = Form.useForm()
  const { data, isPending, isError, error, refetch } = useQuery({ queryKey: ['intel-allowlist'], queryFn: fetchIntelAllowlist })
  const refresh = () => client.invalidateQueries({ queryKey: ['intel-allowlist'] })

  const add = async (v: { value: string; reason: string; expiresInDays?: number }) => {
    setBusy(true)
    try {
      await addIntelAllow({ value: v.value.trim(), reason: v.reason.trim(), expiresInDays: v.expiresInDays ?? 0 })
      setAdding(false)
      form.resetFields()
      refresh()
    } catch (e) {
      message.error(errText(e, t))
    } finally {
      setBusy(false)
    }
  }
  const remove = (id: string) => deleteIntelAllow(id).then(refresh).catch(e => message.error(errText(e, t)))

  return (
    <TableCard
      title={t('intelAllowTitle')}
      extra={isAdmin && <Button icon={<PlusOutlined />} onClick={() => setAdding(true)}>{t('intelAllowAdd')}</Button>}
    >
      <Typography.Paragraph type="secondary" style={{ fontSize: 12.5 }}>{t('intelAllowHint')}</Typography.Paragraph>
      {isError ? <LoadError error={error} onRetry={() => refetch()} /> : <Table<IntelAllowRow>
        rowKey="id"
        size="small"
        scroll={{ x: 900 }}
        loading={isPending}
        dataSource={data ?? []}
        pagination={{ defaultPageSize: 10, hideOnSinglePage: true }}
        locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t('intelAllowEmpty')} /> }}
        columns={[
          { title: t('thKind'), dataIndex: 'kind', width: 95, render: v => <Tag>{kindLabel(v, t)}</Tag> },
          { title: t('thValue'), dataIndex: 'value', render: v => <Typography.Text className="mono" copyable>{v}</Typography.Text> },
          { title: t('reason'), dataIndex: 'reason', render: v => <Clamp text={v} /> },
          { title: t('thCreatedBy'), dataIndex: 'createdBy', width: 110 },
          { title: t('thHits'), dataIndex: 'matchedCount', width: 80, align: 'right' },
          { title: t('thLastMatched'), dataIndex: 'lastMatchedAt', width: 110, render: fmtTime },
          { title: t('thExpires'), dataIndex: 'expiresAt', width: 110, render: v => (v ? fmtTime(v) : t('longTerm')) },
          ...(isAdmin
            ? [{
                title: t('actions'), width: 90,
                render: (_: unknown, r: IntelAllowRow) => (
                  <Popconfirm title={t('intelAllowRemoveConfirm')} okButtonProps={{ danger: true }} onConfirm={() => remove(r.id)}>
                    <Button type="link" danger size="small" icon={<DeleteOutlined />} aria-label={t('revoke')} />
                  </Popconfirm>
                ),
              }]
            : []),
        ]}
      />}
      <Modal open={adding} title={t('intelAllowAdd')} onCancel={() => { if (!busy) setAdding(false) }} onOk={() => form.submit()} confirmLoading={busy} destroyOnHidden>
        <Form disabled={busy} form={form} layout="vertical" onFinish={add} initialValues={{ expiresInDays: 0 }}>
          <Form.Item name="value" label={t('intelAllowValue')} extra={t('intelAllowValueHint')} rules={[{ required: true, whitespace: true }]}>
            <Input className="mono" maxLength={256} />
          </Form.Item>
          <Form.Item name="reason" label={t('reason')} extra={t('intelAllowReasonHint')} rules={[{ required: true, whitespace: true }]}>
            <Input.TextArea rows={2} maxLength={500} />
          </Form.Item>
          <Form.Item name="expiresInDays" label={t('validityDays')} extra={t('validityZero')}>
            <InputNumber min={0} max={3650} precision={0} style={{ width: 160 }} />
          </Form.Item>
        </Form>
      </Modal>
    </TableCard>
  )
}

const KIND_KEY: Record<string, MsgKey> = { ip: 'intelKindIP', domain: 'intelKindDomain', hash: 'intelKindHash', fuzzy: 'intelKindFuzzy' }
const kindLabel = (k: string, t: (key: MsgKey) => string) => (KIND_KEY[k] ? t(KIND_KEY[k]) : k)

export function IntelPage() {
  const { t } = useI18n()
  const { message } = App.useApp()
  const client = useQueryClient()
  const { isAdmin } = useSession()
  const [importing, setImporting] = useState(false)
  const [busy, setBusy] = useState(false)
  const [q, setQ] = useState('')
  const [kindFilter, setKindFilter] = useState('')
  const [sevFilter, setSevFilter] = useState(0)
  const [sourceFilter, setSourceFilter] = useState('')
  const submitting = useRef(false)
  const [form] = Form.useForm()
  const { data, isPending, isError, error, refetch } = useQuery({ queryKey: ['intel'], queryFn: fetchIntel })
  // 列表只回最近 500 条，来源条数以库为准，批量撤销确认用它
  const { data: sources } = useQuery({ queryKey: ['intel', 'sources'], queryFn: fetchIntelSources })
  const sourceCount = sources?.find(s => s.source === sourceFilter)?.count ?? 0

  const kinds = useMemo(() => {
    const set = new Set<string>()
    for (const r of data ?? []) if (r.kind) set.add(r.kind)
    return Array.from(set).sort()
  }, [data])

  const activeQ = q.trim().toLowerCase()
  const hasFilters = Boolean(activeQ || kindFilter || sevFilter || sourceFilter)
  const rows = useMemo(() => (data ?? []).filter(r =>
    (!sourceFilter || r.source === sourceFilter) &&
    (!kindFilter || r.kind === kindFilter) &&
    (!sevFilter || r.severity === sevFilter) &&
    (!activeQ || r.value.toLowerCase().includes(activeQ) || (r.source ?? '').toLowerCase().includes(activeQ) || (r.note ?? '').toLowerCase().includes(activeQ))
  ), [data, sourceFilter, kindFilter, sevFilter, activeQ])

  const refresh = () => client.invalidateQueries({ queryKey: ['intel'] })
  const doImport = async (v: { text: string; source?: string; expiresInDays?: number; replace?: boolean }) => {
    if (submitting.current) return
    submitting.current = true
    setBusy(true)
    try {
      const r = await importIntel({ text: v.text, source: v.source || undefined, expiresInDays: v.expiresInDays ?? 0, replace: v.replace })
      message.success(t('intelImported', { n: r.imported, updated: r.updated, skipped: r.skipped, revoked: r.revoked }))
      setImporting(false)
      form.resetFields()
      refresh()
    } catch (e) {
      message.error(errText(e, t))
    } finally {
      submitting.current = false
      setBusy(false)
    }
  }
  const revoke = (id: string) => deleteIntel(id).then(refresh).catch(e => message.error(errText(e, t)))
  const revokeSource = (source: string) => revokeIntelSource(source)
    .then(r => { message.success(t('intelSourceRevoked', { n: r.revoked })); setSourceFilter(''); refresh() })
    .catch(e => message.error(errText(e, t)))

  return (
    <Page
      title={t('navIntel')}
      subtitle={t('intelSubtitle', { n: data?.length ?? 0 })}
      extra={isAdmin && <Button type="primary" icon={<ImportOutlined />} onClick={() => setImporting(true)}>{t('intelImport')}</Button>}
    >
      <Flex vertical gap={20}>
      <ThreatBookLookup />
      <VTFileLookup />
      <FeedsCard />
      <AllowlistCard />
      <TableCard
        title={t('intelManual')}
        extra={
          <Space wrap>
            {hasFilters && data && <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>{t('filteredCount', { n: rows.length, total: data.length })}</Typography.Text>}
            <Input.Search allowClear style={{ width: 240 }} placeholder={t('searchIntel')} value={q} onChange={e => setQ(e.target.value)} />
            <Select aria-label={t('thSource')} style={{ width: 170 }} value={sourceFilter} onChange={setSourceFilter}
              options={[{ value: '', label: t('allSources') }, ...(sources ?? []).map(s => ({ value: s.source, label: `${s.source} (${s.count})` }))]} />
            <Select aria-label={t('thKind')} style={{ width: 130 }} value={kindFilter} onChange={setKindFilter}
              options={[{ value: '', label: t('allKinds') }, ...kinds.map(k => ({ value: k, label: kindLabel(k, t) }))]} />
            <Select aria-label={t('thSeverity')} style={{ width: 130 }} value={sevFilter} onChange={setSevFilter}
              options={[{ value: 0, label: t('allSeverities') }, ...[5, 4, 3, 2, 1].map(n => ({ value: n, label: t(`sev${n}` as 'sev1') }))]} />
            {hasFilters && <Button type="link" onClick={() => { setQ(''); setKindFilter(''); setSevFilter(0); setSourceFilter('') }}>{t('resetFilters')}</Button>}
            {isAdmin && sourceFilter && sourceCount > 0 && (
              <Popconfirm title={t('intelRevokeSourceConfirm', { source: sourceFilter, n: sourceCount })} okButtonProps={{ danger: true }} onConfirm={() => revokeSource(sourceFilter)}>
                <Button danger>{t('intelRevokeSource', { n: sourceCount })}</Button>
              </Popconfirm>
            )}
          </Space>
        }
      >
        {isError ? <LoadError error={error} onRetry={() => refetch()} /> : <Table<IntelRow>
          sticky={STICKY_HEADER}
          scroll={{ x: 960 }}
          rowKey="id"
          loading={isPending}
          dataSource={rows}
          pagination={{ defaultPageSize: 20, showSizeChanger: true, hideOnSinglePage: true }}
          locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t(hasFilters ? 'noMatch' : 'noIntel')} /> }}
          columns={[
            { title: t('thKind'), dataIndex: 'kind', width: 95, sorter: (a, b) => a.kind.localeCompare(b.kind), render: v => <Tag>{kindLabel(v, t)}</Tag> },
            { title: t('thValue'), dataIndex: 'value', sorter: (a, b) => a.value.localeCompare(b.value), render: (v, r) => <Typography.Text className="mono" copyable title={r.note ?? ''} style={{ overflowWrap: 'anywhere' }}>{v}</Typography.Text> },
            { title: t('thSource'), dataIndex: 'source', width: 120, sorter: (a, b) => (a.source ?? '').localeCompare(b.source ?? '') },
            { title: t('thSeverity'), dataIndex: 'severity', width: 95, sorter: (a, b) => a.severity - b.severity, render: v => <SeverityTag value={v} /> },
            { title: t('thHits'), dataIndex: 'matchedCount', width: 95, align: 'right', sorter: (a, b) => a.matchedCount - b.matchedCount },
            { title: t('thLastMatched'), dataIndex: 'lastMatchedAt', width: 110, sorter: (a, b) => (a.lastMatchedAt ?? '').localeCompare(b.lastMatchedAt ?? ''), render: fmtTime },
            { title: t('thExpires'), dataIndex: 'expiresAt', width: 110, sorter: (a, b) => (a.expiresAt ?? '9999').localeCompare(b.expiresAt ?? '9999'), render: v => (v ? fmtTime(v) : t('longTerm')) },
            ...(isAdmin
              ? [{
                  title: t('actions'), width: 90,
                  render: (_: unknown, r: IntelRow) => (
                    <Popconfirm title={t('confirmRevoke')} onConfirm={() => revoke(r.id)}>
                      <Button type="link" danger size="small">{t('revoke')}</Button>
                    </Popconfirm>
                  ),
                }]
              : []),
          ]}
        />}
      </TableCard>
      </Flex>
      <Modal open={importing} title={t('intelImport')} onCancel={() => { if (!busy) setImporting(false) }} closable={!busy} maskClosable={!busy} keyboard={!busy} cancelButtonProps={{ disabled: busy }} onOk={() => form.submit()} confirmLoading={busy} width={640} destroyOnHidden>
        <Form disabled={busy} form={form} layout="vertical" onFinish={doImport} initialValues={{ expiresInDays: 0 }}>
          <Form.Item name="text" label={t('intelIocs')} extra={t('intelImportHint')} rules={[{ required: true, whitespace: true }]}>
            <Input.TextArea rows={8} className="mono" />
          </Form.Item>
          <Form.Item name="source" label={t('intelSource')} extra={t('intelSourceHint')}>
            <Input />
          </Form.Item>
          <Form.Item name="expiresInDays" label={t('validityDays')} extra={t('validityZero')}>
            <InputNumber min={0} precision={0} style={{ width: 160 }} />
          </Form.Item>
          <Form.Item name="replace" valuePropName="checked" extra={t('intelReplaceHint')}>
            <Checkbox>{t('intelReplace')}</Checkbox>
          </Form.Item>
        </Form>
      </Modal>
    </Page>
  )
}
