import { useQuery, useQueryClient } from '@tanstack/react-query'
import { ContactsOutlined, ControlOutlined, DownloadOutlined, ImportOutlined, PlusOutlined, RobotOutlined, SettingOutlined } from '@ant-design/icons'
import { App, Button, Checkbox, Input, Popover, Select, Space, Table, Tag, Tooltip, Typography } from 'antd'
import type { TableColumnsType } from 'antd'
import { useEffect, useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { Ago, EmptyHint, Refreshed } from '../components/Ago'
import { assignAsset, fetchAssets, unassignAsset, type Asset } from '../api'
import { useSession } from '../app/session'
import { CRIT_KEY, CritTag } from '../components/AssetProfile'
import { ContactsDrawer } from '../components/ContactsDrawer'
import { useCanChat, useHandoff } from '../components/Handoff'
import { ExportAssetsModal } from '../components/ExportAssetsModal'
import { ImportHostsModal } from '../components/ImportHostsModal'
import { IntentModal } from '../components/IntentModal'
import { LoadError } from '../components/LoadError'
import { AddHostModal } from '../components/AddHostModal'
import { errText, fmtTime, HostStateBadge, hostSeen, hostState } from '../components/format'
import { FilterCard, Page, STICKY_HEADER, WIDE_ONLY, useWideTable } from '../components/Page'
import { useRowLink } from '../components/rowLink'
import { useI18n, type MsgKey } from '../i18n'

// 心跳超过 5 分钟视为失联——agent 掉线本身就是值得注意的信号
const UNGROUPED = '__none__'
const UNASSIGNED_OWNER = '__none__'
const STATE_ORDER: Record<ReturnType<typeof hostState>, number> = { silent: 1, stale: 2, imported: 3, online: 4, parked: 5, retired: 6 }

const COLUMNS_STORAGE_KEY = 'openxdr.assets.columns.v1'
const DEFAULT_COLUMNS = ['status', 'hostname', 'os', 'ip', 'group', 'source', 'lastSeen'] as const
const ALL_COLUMNS: { key: string; label: MsgKey }[] = [
  { key: 'status', label: 'thStatus' },
  { key: 'hostname', label: 'thHostname' },
  { key: 'os', label: 'colOs' },
  { key: 'ip', label: 'thIP' },
  { key: 'group', label: 'group' },
  { key: 'source', label: 'thSource' },
  { key: 'lastSeen', label: 'thLastSeen' },
  { key: 'owner', label: 'assetOwner' },
  { key: 'criticality', label: 'criticality' },
  { key: 'role', label: 'role' },
  { key: 'location', label: 'assetLocation' },
  { key: 'firstSeen', label: 'thFirstSeen' },
  { key: 'notes', label: 'assetNotes' },
]
const VALID_COLUMN_KEYS = new Set(ALL_COLUMNS.map(c => c.key))

function loadVisibleColumns(): string[] {
  try {
    const raw = localStorage.getItem(COLUMNS_STORAGE_KEY)
    if (!raw) return [...DEFAULT_COLUMNS]
    const parsed = JSON.parse(raw)
    if (!Array.isArray(parsed)) return [...DEFAULT_COLUMNS]
    const filtered = parsed.filter((k): k is string => typeof k === 'string' && VALID_COLUMN_KEYS.has(k))
    return filtered.length > 0 ? filtered : [...DEFAULT_COLUMNS]
  } catch {
    return [...DEFAULT_COLUMNS]
  }
}

function assetSource(a: Asset): 'agent' | 'sensor' | 'imported' | 'log' {
  if (a.agentId) return 'agent'
  if (a.sensorSeen) return 'sensor'
  if (hostState(a) === 'imported') return 'imported'
  return 'log'
}

export function AssetsPage() {
  const { t } = useI18n()
  const { message, modal } = App.useApp()
  const client = useQueryClient()
  const { groups, isAdmin, canWrite } = useSession()
  // 搜索与组、状态、来源筛选放 URL：从详情页返回、刷新都还在
  const [params, setParams] = useSearchParams()
  const q = params.get('q') ?? ''
  const [draft, setDraft] = useState(q)
  useEffect(() => setDraft(q), [q])
  const groupFilter = params.get('group') ?? ''
  const statusFilter = params.get('status') ?? ''
  const sourceFilter = params.get('source') ?? ''
  const critFilter = params.get('crit') ?? ''
  const ownerFilter = params.get('owner') ?? ''
  const setFilter = (patch: { q?: string; group?: string; status?: string; source?: string; crit?: string; owner?: string }) =>
    setParams(Object.fromEntries(Object.entries({ q, group: groupFilter, status: statusFilter, source: sourceFilter, crit: critFilter, owner: ownerFilter, ...patch }).filter(([, v]) => v)), { replace: true })
  const [adding, setAdding] = useState(false)
  const [importing, setImporting] = useState(false)
  const [exporting, setExporting] = useState(false)
  const [operating, setOperating] = useState(false)
  const [contactsOpen, setContactsOpen] = useState(false)
  const [visibleCols, setVisibleCols] = useState<string[]>(loadVisibleColumns)
  const updateVisibleCols = (cols: string[]) => {
    const next = cols.length > 0 ? cols : ['hostname']
    setVisibleCols(next)
    try { localStorage.setItem(COLUMNS_STORAGE_KEY, JSON.stringify(next)) } catch {}
  }
  // 组 admin 才能为本组签发接入令牌
  const canAdd = groups.some(g => g.role === 'admin')
  // 选「已下线」时才连同下线的主机一起取
  const showRetired = statusFilter === 'retired'
  const { data, isPending, isFetching, isError, error, dataUpdatedAt, refetch } = useQuery({
    queryKey: showRetired ? ['assets', 'retired'] : ['assets'], queryFn: () => fetchAssets(showRetired), refetchInterval: 30_000,
  })

  const wideTable = useWideTable()
  const rowLink = useRowLink<Asset>(a => `/assets/${a.id}`)
  // 批量：多台同组主机一起交给 AI 巡检；管理员可以一起移组
  const [selected, setSelected] = useState<string[]>([])
  const canChat = useCanChat()
  const handoff = useHandoff()
  const imported = (a: Asset) => hostState(a) === 'imported'
  const activeQ = (draft || q).trim().toLowerCase()
  const hasFilters = Boolean(activeQ || groupFilter || statusFilter || sourceFilter || critFilter || ownerFilter)
  const ownerOptions = useMemo(() => {
    const seen = new Map<string, string>()
    for (const a of data ?? []) {
      if (a.ownerContactId && a.ownerContactName && !seen.has(a.ownerContactId)) {
        seen.set(a.ownerContactId, a.ownerContactOrg ? `${a.ownerContactName} (${a.ownerContactOrg})` : a.ownerContactName)
      }
    }
    return [...seen.entries()]
      .sort((a, b) => a[1].localeCompare(b[1]))
      .map(([value, label]) => ({ value, label }))
  }, [data])
  const rows = (data ?? []).filter(a =>
    (!activeQ || a.hostname.toLowerCase().includes(activeQ) ||
      (a.osDisplay ?? a.os ?? '').toLowerCase().includes(activeQ) ||
      (a.role ?? '').toLowerCase().includes(activeQ) ||
      (a.location ?? a.cloudRegion ?? '').toLowerCase().includes(activeQ) ||
      (a.notes ?? '').toLowerCase().includes(activeQ) ||
      (a.ownerContactName ?? '').toLowerCase().includes(activeQ) ||
      (a.ownerContactOrg ?? '').toLowerCase().includes(activeQ) ||
      a.ipAddrs?.some(ip => ip.toLowerCase().includes(activeQ))) &&
    (!groupFilter || (groupFilter === UNGROUPED ? !a.groupId : a.groupId === groupFilter)) &&
    (!statusFilter || hostState(a) === statusFilter) &&
    (!sourceFilter || (sourceFilter === 'agent' ? Boolean(a.agentId) : sourceFilter === 'sensor' ? Boolean(a.sensorSeen) : assetSource(a) === sourceFilter)) &&
    (!critFilter || String(a.criticality ?? '') === critFilter) &&
    (!ownerFilter || (ownerFilter === UNASSIGNED_OWNER ? !a.ownerContactId : a.ownerContactId === ownerFilter)),
  )

  // 归组只有全局 admin 能改：一台主机只属于一个组，选新组即离开旧组，原组成员当场失去权限，先确认
  const move = (a: Asset, target: string) => modal.confirm({
    title: t('regroupConfirm', { host: a.hostname }),
    content: a.groupId ? t('regroupLeave', { from: groups.find(g => g.id === a.groupId)?.name ?? '-' }) : undefined,
    onOk: () => doMove(a, target),
  })
  const doMove = async (a: Asset, target: string) => {
    try {
      if (target === UNGROUPED) await unassignAsset(a.groupId!, a.id)
      else await assignAsset(target, a.id)
      await client.invalidateQueries({ queryKey: ['assets'] })
      client.invalidateQueries({ queryKey: ['groups'] })
    } catch (e) {
      message.error(errText(e, t))
    }
  }

  const picked = (data ?? []).filter(a => selected.includes(a.id))
  const pickedGroup = picked[0]?.groupId
  const sameGroup = picked.length > 0 && picked.every(a => a.groupId && a.groupId === pickedGroup)
  const handTo = () => {
    if (!pickedGroup || picked.length === 0) return
    const attached = picked.length === 1
      ? { kind: 'asset' as const, id: picked[0].id, label: `资产 · ${picked[0].hostname}` }
      : null
    handoff.start(
      pickedGroup,
      picked.length === 1 ? [`asset:${picked[0].id}`] : [],
      t('handoffHostsTitle', { n: picked.length }),
      t('handoffHostsPrompt', { hosts: picked.map(a => `${a.hostname} (${a.id})`).join(', ') }),
      attached,
    )
  }
  const moveMany = (target: string) => modal.confirm({
    title: t('regroupManyConfirm', { n: picked.length }),
    content: picked.some(a => a.groupId) ? t('regroupLeaveMany') : undefined,
    onOk: async () => {
      for (const a of picked) if ((a.groupId ?? UNGROUPED) !== target) await doMove(a, target)
      setSelected([])
    },
  })

  const groupOptions = [{ value: UNGROUPED, label: t('ungrouped') }, ...groups.map(g => ({ value: g.id, label: g.name }))]
  const total = data?.length ?? 0
  const up = (data ?? []).filter(a => hostState(a) === 'online').length

  return (
    <Page title={t('navAssets')} subtitle={t('assetsSummary', { total, online: up })}
      extra={<Space wrap>{groups.length > 0 && <Button icon={<ContactsOutlined />} onClick={() => setContactsOpen(true)}>{t('contactsTitle')}</Button>}<Button icon={<DownloadOutlined />} onClick={() => setExporting(true)}>{t('exportAssets')}</Button>{canAdd && <><Button icon={<ImportOutlined aria-hidden />} onClick={() => setImporting(true)}>{t('hostImport')}</Button><Button type="primary" icon={<PlusOutlined />} onClick={() => setAdding(true)}>{t('addHost')}</Button></>}</Space>}>
      <ContactsDrawer open={contactsOpen} defaultGroupId={groupFilter && groupFilter !== UNGROUPED ? groupFilter : undefined} onClose={() => setContactsOpen(false)} />
      <ExportAssetsModal open={exporting} onClose={() => setExporting(false)} ids={selected} q={q}
        groupId={groupFilter === UNGROUPED ? 'ungrouped' : groupFilter}
        groupName={groupFilter ? groupOptions.find(g => g.value === groupFilter)?.label ?? groupFilter : t('allGroups')} />
      <ImportHostsModal open={importing} onClose={() => setImporting(false)} />
      <AddHostModal open={adding} onClose={() => setAdding(false)} />
      <IntentModal open={operating} assetIds={selected} onClose={() => setOperating(false)} />
      <FilterCard
        onReset={hasFilters ? () => { setDraft(''); setParams({}, { replace: true }) } : undefined}
        extra={(
          <Space wrap>
            {hasFilters && <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>{t('filteredCount', { n: rows.length, total })}</Typography.Text>}
            <Popover
              trigger="click"
              placement="bottomRight"
              title={
                <Space style={{ width: '100%', justifyContent: 'space-between' }}>
                  <span>{t('selectColumns')}</span>
                  <Button type="link" size="small" style={{ padding: 0 }} onClick={() => updateVisibleCols([...DEFAULT_COLUMNS])}>{t('resetColumns')}</Button>
                </Space>
              }
              content={
                <Checkbox.Group
                  value={visibleCols}
                  onChange={vals => updateVisibleCols(vals as string[])}
                  style={{ display: 'flex', flexDirection: 'column', gap: 6, minWidth: 160 }}
                  options={ALL_COLUMNS.map(c => ({ value: c.key, label: t(c.label) }))}
                />
              }
            >
              <Button size="small" icon={<SettingOutlined />}>{t('selectColumns')}</Button>
            </Popover>
            <Refreshed at={dataUpdatedAt} fetching={isFetching} onRefresh={() => refetch()} />
            {selected.length > 0 && (
              <>
                <Typography.Text type="secondary">{t('batchSelected', { n: selected.length })}</Typography.Text>
                <Tooltip title={!sameGroup ? t('handoffSameGroup') : picked.length > 10 ? t('handoffMax') : undefined}>
                  <Button size="small" type="primary" icon={<RobotOutlined />} loading={handoff.busy}
                    disabled={!sameGroup || picked.length > 10 || !canChat(pickedGroup)} onClick={handTo}>{t('handoffHostsToAI')}</Button>
                </Tooltip>
                {canWrite && <Button size="small" icon={<ControlOutlined />} onClick={() => setOperating(true)}>{t('intentStartOps')}</Button>}
                {isAdmin && <Select size="small" style={{ width: 160 }} placeholder={t('moveToGroup')} value={null} options={groupOptions} onChange={moveMany} />}
              </>
            )}
          </Space>
        )}
        filters={
          <Space wrap>
            <Input.Search allowClear style={{ width: 250 }} placeholder={t('assetSearchHint')} value={draft} onSearch={v => setFilter({ q: v })} onChange={e => { setDraft(e.target.value); if (!e.target.value) setFilter({ q: '' }) }} />
            <Select showSearch optionFilterProp="label" aria-label={t('group')} style={{ width: 170 }} value={groupFilter} onChange={v => setFilter({ group: v })} options={[{ value: '', label: t('allGroups') }, ...groupOptions]} />
            <Select aria-label={t('thStatus')} style={{ width: 140 }} value={statusFilter} onChange={v => setFilter({ status: v })}
              options={[
                { value: '', label: t('allStatuses') },
                { value: 'online', label: t('online') },
                { value: 'stale', label: t('stale') },
                { value: 'silent', label: t('silent') },
                { value: 'parked', label: t('hostParked') },
                { value: 'imported', label: t('hostNotEnrolled') },
                { value: 'retired', label: t('hostRetired') },
              ]}
            />
            <Select aria-label={t('thSource')} style={{ width: 140 }} value={sourceFilter} onChange={v => setFilter({ source: v })}
              options={[
                { value: '', label: t('allSources') },
                { value: 'agent', label: 'Agent' },
                { value: 'sensor', label: 'Sensor' },
                { value: 'imported', label: t('hostImportedSource') },
                { value: 'log', label: t('sourceLog') },
              ]}
            />
            <Select aria-label={t('criticality')} style={{ width: 135 }} value={critFilter} onChange={v => setFilter({ crit: v })}
              options={[
                { value: '', label: t('allCriticalities') },
                ...[5, 4, 3, 2, 1].map(n => ({ value: String(n), label: `${n} · ${t(CRIT_KEY[n])}` })),
              ]}
            />
            <Select showSearch optionFilterProp="label" aria-label={t('assetOwner')} style={{ width: 160 }} value={ownerFilter} onChange={v => setFilter({ owner: v })}
              options={[
                { value: '', label: t('allOwners') },
                { value: UNASSIGNED_OWNER, label: t('assetOwnerUnassigned') },
                ...ownerOptions,
              ]}
            />
          </Space>
        }
      >
        {isError ? <LoadError error={error} onRetry={() => refetch()} /> : <Table<Asset>
          sticky={STICKY_HEADER}
          scroll={wideTable ? { x: Math.max(1100, visibleCols.length * 165) } : undefined}
          locale={{ emptyText: <EmptyHint title={t(hasFilters ? 'noMatch' : 'noAssets')} hint={hasFilters ? undefined : t('noAssetsHint')} /> }}
          rowKey="id"
          rowClassName="row-link"
          onRow={rowLink}
          rowSelection={{ selectedRowKeys: selected, onChange: keys => setSelected(keys as string[]) }}
          loading={isPending}
          dataSource={rows}
          pagination={{ defaultPageSize: 20, showSizeChanger: true, hideOnSinglePage: true }}
          columns={([
            {
              key: 'status',
              title: t('thStatus'), width: 110,
              sorter: (a: Asset, b: Asset) => STATE_ORDER[hostState(a)] - STATE_ORDER[hostState(b)],
              // 已发过失联通知的标红：这是要人去处理的，不只是暂时没数据
              render: (_: unknown, a: Asset) => <HostStateBadge asset={a} />,
            },
            { key: 'hostname', title: t('thHostname'), dataIndex: 'hostname', sorter: (a: Asset, b: Asset) => a.hostname.localeCompare(b.hostname), render: (v: string, a: Asset) => <Link to={`/assets/${a.id}`}>{v}</Link> },
            {
              key: 'os',
              responsive: WIDE_ONLY, title: 'OS', dataIndex: 'os', width: 150,
              sorter: (a: Asset, b: Asset) => (a.osDisplay ?? a.os ?? '').localeCompare(b.osDisplay ?? b.os ?? ''),
              render: (_: unknown, a: Asset) => a.osDisplay ?? a.os ?? '-',
            },
            {
              key: 'ip',
              responsive: WIDE_ONLY, title: t('thIP'), dataIndex: 'ipAddrs', width: 190,
              sorter: (a: Asset, b: Asset) => (a.ipAddrs?.[0] ?? '').localeCompare(b.ipAddrs?.[0] ?? ''),
              // 只列首个地址，其余（多是容器网桥）收进 +N，免得一台 docker 主机撑出十几行高
              render: (v: string[] | undefined) => v?.length ? (
                <Space size={4}>
                  <Typography.Text className="mono" copyable>{v[0]}</Typography.Text>
                  {v.length > 1 && <Tooltip title={<span className="mono">{v.slice(1).join(', ')}</span>}><Tag variant="filled">+{v.length - 1}</Tag></Tooltip>}
                </Space>
              ) : '-',
            },
            {
              key: 'group',
              responsive: WIDE_ONLY, title: t('group'), dataIndex: 'groupId', width: 200,
              sorter: (a: Asset, b: Asset) => (groups.find(g => g.id === a.groupId)?.name ?? '').localeCompare(groups.find(g => g.id === b.groupId)?.name ?? ''),
              render: (v: string | null, a: Asset) => isAdmin
                ? <Select size="small" style={{ width: 170 }} value={v ?? UNGROUPED} options={groupOptions} onChange={g => move(a, g)} />
                : groups.find(g => g.id === v)?.name ?? <Tag>{t('ungrouped')}</Tag>,
            },
            {
              key: 'source',
              responsive: WIDE_ONLY, title: t('thSource'), dataIndex: 'agentId', width: 140,
              sorter: (a: Asset, b: Asset) => assetSource(a).localeCompare(assetSource(b)),
              render: (v: string | null, a: Asset) => v || a.sensorSeen ? <Space size={4}>{v && <Tag>agent</Tag>}{a.sensorSeen && <Tag>sensor</Tag>}</Space> : <Tag>{t(imported(a) ? 'hostImportedSource' : 'sourceLog')}</Tag>,
            },
            {
              key: 'lastSeen',
              title: t('thLastSeen'), dataIndex: 'lastSeen', width: wideTable ? 180 : 120,
              render: (_: unknown, a: Asset) => imported(a) ? '—' : <Ago iso={hostSeen(a)} />,
              sorter: (a: Asset, b: Asset) => hostSeen(a).localeCompare(hostSeen(b)),
            },
            {
              key: 'owner',
              title: t('assetOwner'), dataIndex: 'ownerContactName', width: 160,
              sorter: (a: Asset, b: Asset) => (a.ownerContactName ?? '').localeCompare(b.ownerContactName ?? ''),
              render: (_: unknown, a: Asset) => a.ownerContactName ? (
                <Space size={4}>
                  <span>{a.ownerContactName}</span>
                  {a.ownerContactOrg && <Typography.Text type="secondary" style={{ fontSize: 12 }}>({a.ownerContactOrg})</Typography.Text>}
                </Space>
              ) : '-',
            },
            {
              key: 'criticality',
              title: t('criticality'), dataIndex: 'criticality', width: 120,
              sorter: (a: Asset, b: Asset) => (a.criticality ?? 0) - (b.criticality ?? 0),
              render: (v: number | null | undefined) => <CritTag value={v} />,
            },
            {
              key: 'role',
              title: t('role'), dataIndex: 'role', width: 140, ellipsis: true,
              sorter: (a: Asset, b: Asset) => (a.role ?? '').localeCompare(b.role ?? ''),
              render: (v: string | null | undefined) => v || '-',
            },
            {
              key: 'location',
              title: t('assetLocation'), dataIndex: 'location', width: 150, ellipsis: true,
              sorter: (a: Asset, b: Asset) => (a.location ?? a.cloudRegion ?? '').localeCompare(b.location ?? b.cloudRegion ?? ''),
              render: (_: unknown, a: Asset) => a.location ? a.location : a.cloudRegion ? (
                <Space size={4}>
                  <Typography.Text type="secondary">{a.cloudRegion}</Typography.Text>
                  <Tag>{t('locationFromCloud')}</Tag>
                </Space>
              ) : '-',
            },
            {
              key: 'firstSeen',
              title: t('thFirstSeen'), dataIndex: 'firstSeen', width: 170,
              sorter: (a: Asset, b: Asset) => a.firstSeen.localeCompare(b.firstSeen),
              render: (v: string) => fmtTime(v),
            },
            {
              key: 'notes',
              title: t('assetNotes'), dataIndex: 'notes', width: 180, ellipsis: true,
              sorter: (a: Asset, b: Asset) => (a.notes ?? '').localeCompare(b.notes ?? ''),
              render: (v: string | null | undefined) => v ? <Tooltip title={v}>{v}</Tooltip> : '-',
            },
          ] as TableColumnsType<Asset>).filter(c => visibleCols.includes(String(c.key)))}
        />}
      </FilterCard>
    </Page>
  )
}
