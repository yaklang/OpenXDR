import { DeleteOutlined, EditOutlined, ExperimentOutlined, PlusOutlined, UploadOutlined } from '@ant-design/icons'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Alert, App, Button, Drawer, Input, Modal, Popconfirm, Select, Space, Switch, Table, Tag, Tooltip, Typography } from 'antd'
import { useMemo, useRef, useState } from 'react'
import {
  batchCustomRules, checkCustomRule, deleteCustomRule, fetchCustomRules, importCustomRules, saveCustomRule, toggleRuleEnabled,
  type BacktestResult, type CustomRule, type CustomRuleImportResult,
} from '../api'
import { useSession } from '../app/session'
import { useI18n } from '../i18n'
import { EmptyHint } from './Ago'
import { CLASS_KEY, errText, fmtTime, SeverityTag, uuid4 } from './format'
import { LoadError } from './LoadError'
import { FilterCard, STICKY_HEADER } from './Page'
import { TableActions } from './TableActions'

const template = (author: string) => `title:
id: ${uuid4()}
status: experimental
description:
author: ${author}
level: medium
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    CommandLine|contains: ''
  condition: selection
tags:
  - attack.execution
`

type Editing = { id: string | null; content: string; enabled: boolean }

// 自定义规则：Sigma 格式，存库后各节点热加载，叠在内置规则之上
export function CustomRules() {
  const { t } = useI18n()
  const { message } = App.useApp()
  const client = useQueryClient()
  const { isAdmin, me } = useSession()
  const { data, isPending, isError, error, refetch } = useQuery({ queryKey: ['custom-rules'], queryFn: fetchCustomRules })

  const [q, setQ] = useState('')
  const [sev, setSev] = useState(0)
  const [classFilter, setClassFilter] = useState(0)
  const [platformFilter, setPlatformFilter] = useState('')
  const [stateFilter, setStateFilter] = useState('')
  const [selectedIds, setSelectedIds] = useState<string[]>([])
  const [batchBusy, setBatchBusy] = useState(false)

  const [editing, setEditing] = useState<Editing | null>(null)
  const [check, setCheck] = useState<{ result?: BacktestResult; error?: string } | null>(null)
  const [busy, setBusy] = useState(false)

  const [importOpen, setImportOpen] = useState(false)
  const [importFiles, setImportFiles] = useState<File[]>([])
  const [importEnableAfter, setImportEnableAfter] = useState(false)
  const [importing, setImporting] = useState(false)
  const [importResult, setImportResult] = useState<CustomRuleImportResult | null>(null)
  const fileInput = useRef<HTMLInputElement>(null)

  const refresh = () => Promise.all([
    client.invalidateQueries({ queryKey: ['custom-rules'] }),
    client.invalidateQueries({ queryKey: ['rules'] }),
    client.invalidateQueries({ queryKey: ['attack'] }),
  ])
  const open = (e: Editing) => { setEditing(e); setCheck(null) }
  // 改筛选条件时清空选择：已看不见的规则不该留在批量操作里
  const filterBy = <T,>(set: (v: T) => void) => (v: T) => { set(v); setSelectedIds([]) }

  const { platforms, hasUnspecifiedPlatform } = useMemo(() => {
    const set = new Set<string>()
    let unspecified = false
    for (const r of data ?? []) {
      if (r.product) set.add(r.product)
      else unspecified = true
    }
    return { platforms: Array.from(set).sort(), hasUnspecifiedPlatform: unspecified }
  }, [data])

  const activeQ = q.trim().toLowerCase()
  const hasFilters = Boolean(activeQ || sev || classFilter || platformFilter || stateFilter)
  const rows = useMemo(() => (data ?? []).filter(r =>
    (!activeQ || (r.title + ' ' + r.id + ' ' + (r.author ?? '')).toLowerCase().includes(activeQ)) &&
    (!sev || r.severity === sev) &&
    (!classFilter || r.classUid === classFilter) &&
    (!platformFilter || (platformFilter === '__none__' ? !r.product : r.product === platformFilter)) &&
    (!stateFilter || (
      stateFilter === 'enabled' ? r.enabled :
        stateFilter === 'disabled' ? !r.enabled :
          Boolean(r.error)
    )),
  ), [data, activeQ, sev, classFilter, platformFilter, stateFilter])
  const selectedSet = useMemo(() => new Set(selectedIds), [selectedIds])
  const canSelectAllFiltered = rows.length > 0 && rows.some(r => !selectedSet.has(r.id))

  const runCheck = async () => {
    if (!editing) return
    setBusy(true)
    try {
      setCheck({ result: await checkCustomRule(editing.content) })
    } catch (e) {
      setCheck({ error: errText(e, t) })
    } finally {
      setBusy(false)
    }
  }

  const save = async () => {
    if (!editing) return
    setBusy(true)
    try {
      await saveCustomRule(editing.id, editing.content, editing.enabled)
      setEditing(null)
      await refresh()
      message.success(t('customRuleSaved'))
    } catch (e) {
      setCheck({ error: errText(e, t) })
    } finally {
      setBusy(false)
    }
  }

  const toggle = async (r: CustomRule, enabled: boolean) => {
    try {
      await toggleRuleEnabled(r.id, enabled)
      await refresh()
    } catch (e) {
      message.error(errText(e, t))
    }
  }

  const remove = async (id: string) => {
    try {
      await deleteCustomRule(id)
      setSelectedIds(prev => prev.filter(x => x !== id))
      await refresh()
    } catch (e) {
      message.error(errText(e, t))
    }
  }

  const runBatch = async (action: 'enable' | 'disable' | 'delete') => {
    if (!selectedIds.length) return
    setBatchBusy(true)
    try {
      const res = await batchCustomRules(action, selectedIds)
      setSelectedIds([])
      message.success(t('customRuleBatchDone', { n: res.affected }))
    } catch (e) {
      message.error(errText(e, t))
    } finally {
      // 分批中途失败时前几批已生效，也要刷新
      await refresh()
      setBatchBusy(false)
    }
  }

  const pickFiles = (list: FileList | null) => {
    const picked = list ? Array.from(list) : []
    setImportFiles(picked)
    setImportResult(null)
    // 含压缩包默认关闭，避免大规则包直接放开触发大量误报与 AI 研判；单/多个 YAML 默认开启
    setImportEnableAfter(picked.length > 0 && !picked.some(f => f.name.toLowerCase().endsWith('.zip')))
    if (fileInput.current) fileInput.current.value = ''
  }

  const submitImport = async () => {
    if (!importFiles.length) return
    setImporting(true)
    try {
      const res = await importCustomRules(importFiles, importEnableAfter)
      setImportResult(res)
      setImportFiles([])
      await refresh()
      if (res.failed === 0 && res.skipped === 0 && !res.unsupported) message.success(t('customRuleImported', { n: res.imported }))
    } catch (e) {
      message.error(errText(e, t))
    } finally {
      setImporting(false)
    }
  }

  const closeImport = () => {
    if (importing) return
    setImportOpen(false)
    setImportFiles([])
    setImportResult(null)
  }

  return (
    <Space orientation="vertical" size={12} style={{ width: '100%' }}>
      <Alert type="info" showIcon title={t('customRuleIntro')} />
      <FilterCard
        onReset={hasFilters ? () => { setQ(''); setSev(0); setClassFilter(0); setPlatformFilter(''); setStateFilter(''); setSelectedIds([]) } : undefined}
        extra={
          <Space wrap>
            {hasFilters && data && <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>{t('filteredCount', { n: rows.length, total: data.length })}</Typography.Text>}
            {isAdmin && (
              <>
                <Button type="primary" icon={<PlusOutlined />} onClick={() => open({ id: null, content: template(me.username), enabled: true })}>{t('customRuleNew')}</Button>
                <Button icon={<UploadOutlined />} onClick={() => { setImportOpen(true); setImportResult(null) }}>{t('customRuleImport')}</Button>
              </>
            )}
          </Space>
        }
        filters={
          <Space wrap>
            <Input.Search allowClear style={{ width: 240, maxWidth: '100%' }} aria-label={t('ruleSearchHint')} value={q} placeholder={t('ruleSearchHint')} onChange={e => filterBy(setQ)(e.target.value)} />
            <Select aria-label={t('thSeverity')} style={{ width: 130 }} value={sev} onChange={filterBy(setSev)} options={[{ value: 0, label: t('allSeverities') }, ...[5, 4, 3, 2, 1].map(n => ({ value: n, label: t(`sev${n}` as 'sev1') }))]} />
            <Select aria-label={t('thClass')} style={{ width: 135 }} value={classFilter} onChange={filterBy(setClassFilter)}
              options={[{ value: 0, label: t('allClasses') }, ...Object.entries(CLASS_KEY).map(([k, label]) => ({ value: Number(k), label: t(label) }))]} />
            <Select aria-label={t('thPlatform')} style={{ width: 130 }} value={platformFilter} onChange={filterBy(setPlatformFilter)}
              options={[
                { value: '', label: t('allPlatforms') },
                ...(hasUnspecifiedPlatform ? [{ value: '__none__', label: t('platformUnspecified') }] : []),
                ...platforms.map(p => ({ value: p, label: p })),
              ]} />
            <Select aria-label={t('customRuleEnabled')} style={{ width: 125 }} value={stateFilter} onChange={filterBy(setStateFilter)}
              options={[
                { value: '', label: t('ruleAllStates') },
                { value: 'enabled', label: t('ruleStateEnabled') },
                { value: 'disabled', label: t('ruleStateDisabled') },
                { value: 'broken', label: t('ruleStateBroken') },
              ]} />
          </Space>
        }
      >
        {isAdmin && selectedIds.length > 0 && (
          <div style={{ padding: '10px 16px', borderBottom: '1px solid rgba(128,128,128,0.16)', display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
            <Space size={4} wrap>
              <Typography.Text strong>{t('customRuleSelectedCount', { n: selectedIds.length })}</Typography.Text>
              {canSelectAllFiltered && (
                <Button size="small" type="link" onClick={() => setSelectedIds(Array.from(new Set([...selectedIds, ...rows.map(r => r.id)])))}>
                  {t('customRuleSelectAllFiltered', { n: rows.length })}
                </Button>
              )}
              <Button size="small" type="link" onClick={() => setSelectedIds([])}>{t('customRuleClearSelection')}</Button>
            </Space>
            <Space wrap>
              <Button size="small" loading={batchBusy} onClick={() => void runBatch('enable')}>{t('customRuleBatchEnable')}</Button>
              <Button size="small" loading={batchBusy} onClick={() => void runBatch('disable')}>{t('customRuleBatchDisable')}</Button>
              <Popconfirm title={t('customRuleBatchDeleteConfirm', { n: selectedIds.length })} onConfirm={() => void runBatch('delete')}>
                <Button size="small" danger loading={batchBusy}>{t('customRuleBatchDelete')}</Button>
              </Popconfirm>
            </Space>
          </div>
        )}
        {isError ? <LoadError error={error} onRetry={() => refetch()} /> : <Table<CustomRule>
          sticky={STICKY_HEADER}
          size="small"
          rowKey="id"
          loading={isPending}
          dataSource={rows}
          rowSelection={isAdmin ? {
            selectedRowKeys: selectedIds,
            onChange: keys => setSelectedIds(keys.map(String)),
            preserveSelectedRowKeys: true,
          } : undefined}
          pagination={{ defaultPageSize: 30, showSizeChanger: true, hideOnSinglePage: true }}
          scroll={{ x: 1020 }}
          locale={{ emptyText: <EmptyHint title={t('customRuleEmpty')} hint={t('customRuleEmptyHint')} /> }}
          columns={[
            {
              title: t('thRule'), dataIndex: 'title',
              sorter: (a, b) => (a.title || a.id).localeCompare(b.title || b.id, 'zh-CN'),
              render: (v, r) => <>
                <Typography.Text>{v || r.id}</Typography.Text>
                {r.error && <Tooltip title={r.error}><Tag color="error" style={{ marginLeft: 8 }}>{t('customRuleBroken')}</Tag></Tooltip>}
                <Typography.Text type="secondary" className="mono" style={{ display: 'block', fontSize: 12 }}>
                  {r.id}{r.author ? ` · ${r.author}` : ''}
                </Typography.Text>
              </>,
            },
            { title: t('thSeverity'), dataIndex: 'severity', width: 95, sorter: (a, b) => a.severity - b.severity, render: v => (v ? <SeverityTag value={v} /> : '-') },
            { title: t('thClass'), dataIndex: 'classUid', width: 115, sorter: (a, b) => a.classUid - b.classUid, render: v => (CLASS_KEY[v] ? t(CLASS_KEY[v]) : v || t('allClasses')) },
            { title: t('thPlatform'), dataIndex: 'product', width: 110, sorter: (a, b) => (a.product ?? '').localeCompare(b.product ?? ''), render: v => v || '-' },
            {
              title: t('customRuleEnabled'), dataIndex: 'enabled', width: 85,
              sorter: (a, b) => Number(a.enabled) - Number(b.enabled),
              render: (v: boolean, r) => <Switch size="small" checked={v} disabled={!isAdmin} onChange={on => void toggle(r, on)} />,
            },
            { title: t('customRuleUpdated'), dataIndex: 'updatedAt', width: 220, sorter: (a, b) => a.updatedAt.localeCompare(b.updatedAt), render: (v, r) => `${fmtTime(v)} · ${r.updatedBy}` },
            {
              title: '', width: 140, align: 'right',
              render: (_, r) => (
                <TableActions>
                  <Button size="small" type="link" icon={<EditOutlined />} onClick={() => open({ id: r.id, content: r.content, enabled: r.enabled })}>{t(isAdmin ? 'customRuleEditBtn' : 'customRuleView')}</Button>
                  {isAdmin && (
                    <Popconfirm title={t('customRuleDeleteConfirm')} onConfirm={() => remove(r.id)}>
                      <Button size="small" type="link" danger icon={<DeleteOutlined />} aria-label={t('del')} />
                    </Popconfirm>
                  )}
                </TableActions>
              ),
            },
          ]}
        />}
      </FilterCard>

      <Modal
        open={importOpen}
        title={t('customRuleImportTitle')}
        width={640}
        onCancel={closeImport}
        footer={importResult && !importFiles.length ? (
          <Button type="primary" onClick={closeImport}>{t('customRuleImportDone')}</Button>
        ) : (
          <Space>
            <Button onClick={closeImport} disabled={importing}>{t('cancel')}</Button>
            <Button type="primary" loading={importing} disabled={!importFiles.length} onClick={() => void submitImport()}>{t('customRuleImportSubmit')}</Button>
          </Space>
        )}
      >
        <Space orientation="vertical" size={14} style={{ width: '100%' }}>
          <Typography.Text type="secondary">{t('customRuleImportHint')}</Typography.Text>
          <div>
            <Button icon={<UploadOutlined />} disabled={importing} onClick={() => fileInput.current?.click()}>{t('customRuleImportPick')}</Button>
            <input ref={fileInput} type="file" accept=".zip,.yml,.yaml" multiple hidden onChange={e => pickFiles(e.target.files)} />
            {importFiles.length > 0 && (
              <Typography.Paragraph style={{ marginTop: 8, marginBottom: 0, fontSize: 13 }}>
                {t('customRuleImportPicked', {
                  n: importFiles.length,
                  names: importFiles.slice(0, 3).map(f => f.name).join(', ') + (importFiles.length > 3 ? '…' : ''),
                })}
              </Typography.Paragraph>
            )}
          </div>
          <Space align="start">
            <Switch checked={importEnableAfter} disabled={importing} onChange={setImportEnableAfter} />
            <div>
              <Typography.Text strong style={{ display: 'block' }}>{t('customRuleImportEnableAfter')}</Typography.Text>
              <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>{t('customRuleImportEnableHint')}</Typography.Text>
            </div>
          </Space>
          {importResult && (
            <Alert
              type={importResult.failed > 0 ? 'warning' : 'success'}
              showIcon
              title={
                t('customRuleImportSummary', { imported: importResult.imported, skipped: importResult.skipped })
                + (importResult.unsupported ? t('customRuleImportSummaryUnsupported', { n: importResult.unsupported }) : '')
                + (importResult.failed ? t('customRuleImportSummaryFailed', { n: importResult.failed }) : '')
              }
              description={(importResult.unsupportedReasons?.length || importResult.errors?.length) ? (
                <div style={{ maxHeight: 280, overflow: 'auto', marginTop: 6 }}>
                  {importResult.unsupportedReasons && importResult.unsupportedReasons.length > 0 && (
                    <div style={{ marginBottom: importResult.errors?.length ? 10 : 0 }}>
                      <Typography.Paragraph type="secondary" style={{ fontSize: 12, marginBottom: 6 }}>
                        {t('customRuleImportUnsupportedTitle')}
                      </Typography.Paragraph>
                      {importResult.unsupportedReasons.map(g => (
                        <details key={g.reason} style={{ marginBottom: 4, fontSize: 12.5 }}>
                          <summary style={{ cursor: 'pointer' }}>
                            <span>{g.reason}</span>
                            <Tag style={{ marginInlineStart: 6 }}>{t('customRuleImportReasonCount', { n: g.count })}</Tag>
                          </summary>
                          {g.sources && g.sources.length > 0 && (
                            <div style={{ paddingLeft: 16, marginTop: 4 }}>
                              {g.sources.map(src => (
                                <Typography.Paragraph key={src} className="mono" style={{ fontSize: 12, marginBottom: 2 }}>
                                  {src}
                                </Typography.Paragraph>
                              ))}
                              {g.count > g.sources.length && (
                                <Typography.Paragraph type="secondary" style={{ fontSize: 12, marginBottom: 2 }}>
                                  {t('customRuleImportGroupMore', { n: g.sources.length, total: g.count })}
                                </Typography.Paragraph>
                              )}
                            </div>
                          )}
                        </details>
                      ))}
                    </div>
                  )}
                  {importResult.errors && importResult.errors.length > 0 && (
                    <div>
                      <Typography.Paragraph type="secondary" style={{ fontSize: 12, marginBottom: 6 }}>
                        {t('customRuleImportErrorsTitle')}
                      </Typography.Paragraph>
                      {importResult.failed > importResult.errors.length && (
                        <Typography.Paragraph type="secondary" style={{ fontSize: 12, marginBottom: 6 }}>
                          {t('customRuleImportErrorsMore', { n: importResult.errors.length, total: importResult.failed })}
                        </Typography.Paragraph>
                      )}
                      {importResult.errors.map((e, idx) => (
                        <Typography.Paragraph key={`${e.source}-${idx}`} style={{ fontSize: 12, marginBottom: 4 }}>
                          <Typography.Text className="mono">{e.source}</Typography.Text>: {e.reason}
                        </Typography.Paragraph>
                      ))}
                    </div>
                  )}
                </div>
              ) : undefined}
            />
          )}
        </Space>
      </Modal>

      <Drawer
        open={Boolean(editing)}
        onClose={() => setEditing(null)}
        size="large"
        title={t(editing?.id ? (isAdmin ? 'customRuleEdit' : 'customRuleView') : 'customRuleNew')}
        extra={isAdmin && editing && (
          <Space>
            <Switch checked={editing.enabled} checkedChildren={t('customRuleEnabled')} unCheckedChildren={t('customRuleDisabled')} onChange={on => setEditing({ ...editing, enabled: on })} />
            <Button icon={<ExperimentOutlined />} loading={busy} onClick={runCheck}>{t('customRuleCheck')}</Button>
            <Button type="primary" loading={busy} onClick={save}>{t('save')}</Button>
          </Space>
        )}
      >
        {editing && (
          <Space orientation="vertical" size={12} style={{ width: '100%' }}>
            <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>{t('customRuleEditorHint')}</Typography.Text>
            <Input.TextArea
              className="mono"
              aria-label={t('customRuleContent')}
              value={editing.content}
              readOnly={!isAdmin}
              spellCheck={false}
              autoSize={{ minRows: 18, maxRows: 40 }}
              style={{ fontSize: 12.5 }}
              onChange={e => { setEditing({ ...editing, content: e.target.value }); setCheck(null) }}
            />
            {check?.error && <Alert type="error" showIcon title={check.error} />}
            {check?.result && (
              <Alert type={check.result.matchedCount > 0 ? 'warning' : 'success'} showIcon
                title={t('customRuleCheckResult', { matched: check.result.matchedCount, scanned: check.result.scannedEvents, hosts: check.result.hosts.length })}
                description={check.result.hosts.length > 0 ? check.result.hosts.map(h => `${h.hostname} ×${h.count}`).join('，') : undefined}
              />
            )}
          </Space>
        )}
      </Drawer>
    </Space>
  )
}
