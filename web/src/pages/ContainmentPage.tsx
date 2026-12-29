import { Clamp } from '../components/Clamp'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Alert, App, Button, Card, Descriptions, Input, Popconfirm, Select, Space, Switch, Table, Tag, Tooltip, Typography } from 'antd'
import { useRef, useState } from 'react'
import { Link } from 'react-router'
import { approveContainment, declineContainment, fetchAssets, fetchContainments, fetchContainmentStatus, liftContainment, saveContainmentConfig, type BlockVerify, type Containment, type ContainmentState, type ContainmentStatus } from '../api'
import { useCanAct, useSession } from '../app/session'
import { EmptyHint } from '../components/Ago'
import { ExecutorTags } from '../components/ExecutorTags'
import { HostLink } from '../components/HostLink'
import { LoadError } from '../components/LoadError'
import { FilterCard, Page, ROOMY_ONLY, STICKY_HEADER, useRoomyTable, useWideTable } from '../components/Page'
import { TableActions } from '../components/TableActions'
import { CommandStatusTag, commandKind, errText, fmtTime } from '../components/format'
import { REASONS } from '../components/trafficReasons'
import { useI18n, type MsgKey, type T } from '../i18n'

const STATE: Record<ContainmentState, { key: MsgKey; color: string }> = {
  pending: { key: 'cmtPending', color: 'processing' },
  active: { key: 'cmtActive', color: 'red' },
  executed: { key: 'cmtExecuted', color: 'volcano' },
  expired: { key: 'cmtExpired', color: 'default' },
  lifted: { key: 'cmtLifted', color: 'default' },
  held: { key: 'cmtHeld', color: 'gold' },
  skipped: { key: 'cmtSkipped', color: 'default' },
  failed: { key: 'cmtFailed', color: 'warning' },
  proposed: { key: 'cmtProposed', color: 'orange' },
  declined: { key: 'cmtDeclined', color: 'default' },
}

const ROLE: Record<Containment['role'], MsgKey> = { source: 'cmtRoleSource', victim: 'cmtRoleVictim', host: 'cmtRoleHost', edge: 'cmtRoleEdge' }

// 策略矩阵：代码里写死的信号 → 动作，这里只展示
const POLICY: { signal: MsgKey; action: MsgKey }[] = [
  { signal: 'cmtSigSpray', action: 'cmtActSpray' },
  { signal: 'cmtSigBrute', action: 'cmtActBrute' },
  { signal: 'cmtSigDBShell', action: 'cmtActDBShell' },
  { signal: 'cmtSigIntelIP', action: 'cmtActIntelIP' },
  { signal: 'cmtSigIntelDomain', action: 'cmtActIntelDomain' },
  { signal: 'cmtSigIntelHash', action: 'cmtActIntelHash' },
  { signal: 'cmtSigVerdict', action: 'cmtActVerdict' },
  { signal: 'cmtSigWAF', action: 'cmtActWAF' },
]

// WAF 还没取走的封锁，解除就是直接取消
// 封在 WAF 上，而不是网关主机的 agent 上
const onWAF = (c: Containment) => !!c.executor && c.kind !== 'block_network'
const cancellable = (c: Containment) => onWAF(c) && c.state === 'pending' && c.commandStatus === 'pending'

const LIFT_PROGRESS: Record<string, MsgKey> = { pending: 'cmtLiftWaiting', sent: 'cmtLiftTaken', unknown: 'cmtLiftNoReceipt' }

// 交给 AI 审批的 WAF、网关封锁；人也可以抢先批准或驳回
const AI_REVIEW = 'ai:review'

// WAF 上的封锁与解封都要等对方来取，按指令状态细分；其余处置照旧
const stateKey = (c: Containment): MsgKey => {
  if (c.state === 'proposed' && c.signal === AI_REVIEW) return 'cmtAIReviewing'
  if (!onWAF(c) || (c.state !== 'pending' && c.state !== 'active')) return STATE[c.state].key
  if (c.liftStatus && LIFT_PROGRESS[c.liftStatus]) return LIFT_PROGRESS[c.liftStatus]
  if (c.state === 'active') return STATE.active.key
  return c.commandStatus === 'sent' ? 'cmtTaken' : c.commandStatus === 'unknown' ? 'cmtNoReceipt' : c.commandStatus === 'pending' ? 'cmtWaiting' : STATE.pending.key
}

// 解除之后按服务端返回的最新状态说话：任务作废了才算取消
const liftResult = (c: Containment): MsgKey => {
  if (!onWAF(c)) return 'cmtLiftDone'
  if (c.state === 'lifted') return c.commandStatus === 'failed' ? 'cmtCancelDone' : 'cmtLiftConfirmed'
  return LIFT_PROGRESS[c.liftStatus ?? ''] ?? 'cmtLiftDone'
}

const UNAVAILABLE: Record<'off' | 'disabled' | 'offline' | 'removed' | 'no_lease', MsgKey> = {
  off: 'cmtExecutorOff', disabled: 'cmtExecutorDisabled', offline: 'cmtExecutorOffline', removed: 'cmtExecutorRemoved', no_lease: 'cmtGatewayNoLease',
}

// 网关封锁生效后回查流量的结果
const VERIFY: Record<BlockVerify, { label: MsgKey; hint: MsgKey; type: 'success' | 'secondary' | 'warning' | 'danger' }> = {
  blocked: { label: 'cmtVerifyBlocked', hint: 'cmtVerifyBlockedHint', type: 'success' },
  quiet: { label: 'cmtVerifyQuiet', hint: 'cmtVerifyQuietHint', type: 'secondary' },
  answered: { label: 'cmtVerifyAnswered', hint: 'cmtVerifyAnsweredHint', type: 'danger' },
  elsewhere: { label: 'cmtVerifyElsewhere', hint: 'cmtVerifyElsewhereHint', type: 'warning' },
  unknown: { label: 'cmtVerifyUnknown', hint: 'cmtVerifyUnknownHint', type: 'secondary' },
}

const whereText = (v: NonNullable<Containment['verify']>, t: T) => {
  if (v.result !== 'unknown') return v.note ?? ''
  return REASONS[v.note ?? ''] ? t(REASONS[v.note ?? ''].key) : t('trafficReasonUnknown', { reason: v.note ?? '' })
}

// 离当前还剩多久，页面 15 秒刷新一次
function remaining(expiresAt: string, t: ReturnType<typeof useI18n>['t']) {
  const minutes = Math.max(0, Math.ceil((Date.parse(expiresAt) - Date.now()) / 60_000))
  return t('cmtRemaining', { h: Math.floor(minutes / 60), m: minutes % 60 })
}

// 自主响应：平台自己做了什么、什么还在生效、为什么动或没动；人在这里事后审计、一键撤回
export function ContainmentPage() {
  const { t } = useI18n()
  const wideTable = useWideTable()
  const roomy = useRoomyTable()
  const signal = (c: Containment) => (c.incidentId ? <Link to={`/incidents/${c.incidentId}`}>{c.signal}</Link> : c.signal)
  const command = (c: Containment) => c.commandStatus && <Tooltip title={c.commandDetail}><span><CommandStatusTag value={c.commandStatus} /></span></Tooltip>
  const { message } = App.useApp()
  const client = useQueryClient()
  const { canWrite, isAdmin, groups } = useSession()
  const canAct = useCanAct()
  // 批准/驳回需要平台 admin 或资产所在组 admin（未分组资产仅平台 admin），与后端 decideContainment 一致
  const canAdmin = (groupId: string | null | undefined) =>
    isAdmin || (canWrite && !!groupId && groups.find(g => g.id === groupId)?.role === 'admin')
  const canActAny = isAdmin || (canWrite && groups.some(g => g.role === 'admin' || g.role === 'analyst'))
  const [state, setState] = useState('')
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [why, setWhy] = useState('')
  const actingRef = useRef(false)
  const [actingId, setActingId] = useState<string | null>(null)
  const savingRef = useRef(false)
  const [saving, setSaving] = useState(false)
  const { data: assetGroups = {} } = useQuery({
    queryKey: ['assets', 'retired'],
    queryFn: () => fetchAssets(true),
    select: as => Object.fromEntries(as.map(a => [a.id, a.groupId])),
  })
  const status = useQuery({ queryKey: ['containment-status'], queryFn: fetchContainmentStatus, refetchInterval: 15_000 })
  const { data, isPending, isError, error, refetch } = useQuery({
    queryKey: ['containments', page, pageSize, state],
    queryFn: () => fetchContainments(page, pageSize, state),
    refetchInterval: 15_000,
  })

  const lift = async (id: string) => {
    if (actingRef.current) return
    actingRef.current = true
    setActingId(id)
    try {
      const result = await liftContainment(id, why.trim())
      setWhy('')
      await Promise.all([client.invalidateQueries({ queryKey: ['containments'] }), client.invalidateQueries({ queryKey: ['containment-status'] })])
      if (result.executor && result.liftStatus === 'unknown') message.warning(t('cmtLiftNoReceipt'))
      else message.success(t(liftResult(result)))
    } catch (e) {
      message.error(errText(e, t))
    } finally {
      actingRef.current = false
      setActingId(null)
    }
  }

  const decide = async (id: string, approve: boolean) => {
    if (actingRef.current) return
    actingRef.current = true
    setActingId(id)
    try {
      const result = approve ? await approveContainment(id) : (await declineContainment(id, why.trim()), null)
      setWhy('')
      await Promise.all([client.invalidateQueries({ queryKey: ['containments'] }), client.invalidateQueries({ queryKey: ['containment-status'] })])
      // 批准时还会再查一次保护与限额，没下发的要说清楚
      if (result && ['skipped', 'held', 'failed'].includes(result.state)) message.warning(`${t(STATE[result.state].key)}：${result.reason}`)
      else message.success(t(!approve ? 'cmtDeclineDone' : result?.executor ? 'cmtApproveQueued' : 'cmtApproveDone'))
    } catch (e) {
      message.error(errText(e, t))
    } finally {
      actingRef.current = false
      setActingId(null)
    }
  }

  const save = async (enabled: boolean, scope: 'lab' | 'all') => {
    if (savingRef.current) return
    savingRef.current = true
    setSaving(true)
    try {
      client.setQueryData(['containment-status'], await saveContainmentConfig(enabled, scope))
      message.success(t('cmtConfigSaved'))
    } catch (e) {
      message.error(errText(e, t))
    } finally {
      savingRef.current = false
      setSaving(false)
    }
  }

  const st = status.data
  return (
    <Page title={t('navContainment')} subtitle={t('containmentSubtitle')}>
      <Space orientation="vertical" size={16} style={{ width: '100%' }}>
        {st?.unavailable && <Alert type="info" showIcon title={t('cmtUnavailable')} />}
        {st && !st.unavailable && !st.enabled && <Alert type="info" showIcon title={t(isAdmin && !st.enabledLocked ? 'cmtDisabledAdmin' : 'cmtDisabled')} />}
        {st?.tripped && <Alert type="warning" showIcon title={t('cmtTripped', { n: st.executedLastHour, max: st.maxPerHour ?? 0 })} />}
        {st && (
          <Card size="small">
            <Descriptions size="small" column={{ xs: 2, md: 3, xl: 6 }}>
              <Descriptions.Item label={t('cmtStatus')}>{isAdmin && !st.unavailable ? <EnabledSwitch st={st} saving={saving} onSave={save} /> : st.enabled ? <Tag color="green">{t('cmtOn')}</Tag> : <Tag>{t('cmtOff')}</Tag>}</Descriptions.Item>
              <Descriptions.Item label={t('cmtScope')}>
                {isAdmin && !st.unavailable && st.scope ? (
                  <Tooltip title={st.scopeLocked ? t('cmtLocked', { name: 'CONTAINMENT_SCOPE' }) : undefined}>
                    <Select size="small" aria-label={t('cmtScope')} style={{ minWidth: 220 }} value={st.scope} loading={saving} disabled={st.scopeLocked || saving}
                      onChange={v => save(st.enabled, v)}
                      options={[{ value: 'lab', label: t('cmtScopeLab') }, { value: 'all', label: t('cmtScopeAll') }]}
                    />
                  </Tooltip>
                ) : st.scope ? t(st.scope === 'lab' ? 'cmtScopeLab' : 'cmtScopeAll') : '-'}
              </Descriptions.Item>
              <Descriptions.Item label={t('cmtTTL')}>{st.ttlHours ? t('cmtHours', { n: st.ttlHours }) : '-'}</Descriptions.Item>
              <Descriptions.Item label={t('cmtActiveCount')}>{st.active}</Descriptions.Item>
              <Descriptions.Item label={t('cmtLastHour')}>{st.maxPerHour ? `${st.executedLastHour} / ${st.maxPerHour}` : st.executedLastHour}</Descriptions.Item>
              <Descriptions.Item label={t('cmtHeldLastHour')}>{st.heldLastHour}</Descriptions.Item>
            </Descriptions>
          </Card>
        )}
        <FilterCard
          onReset={state ? () => { setState(''); setPage(1) } : undefined}
          filters={
            <Select aria-label={t('thStatus')} style={{ width: 170 }} value={state} onChange={v => { setState(v); setPage(1) }}
              options={[
                { value: '', label: t('allStatuses') },
                { value: 'active,executed', label: t('cmtInEffect') },
                ...(Object.keys(STATE) as ContainmentState[]).map(s => ({ value: s, label: t(STATE[s].key) })),
              ]}
            />
          }
        >
          {isError ? <LoadError error={error} onRetry={() => refetch()} /> : <Table<Containment>
            sticky={STICKY_HEADER}
            rowKey="id"
            loading={isPending}
            dataSource={data?.items}
            pagination={{ current: page, pageSize, total: data?.total, showSizeChanger: true, hideOnSinglePage: true,
              onChange: (p, s) => { setPage(p); setPageSize(s) } }}
            scroll={{ x: roomy ? 1200 : 980 }}
            locale={{ emptyText: <EmptyHint title={t('cmtEmpty')} hint={t('cmtEmptyHint')} /> }}
            columns={[
              { title: t('thTime'), dataIndex: 'createdAt', width: 110, render: fmtTime },
              { title: t('thHostname'), dataIndex: 'assetId', width: 130, render: (v, c) => <><HostLink id={v} fallback={c.assetHostname} />{c.executor && <div><Typography.Text type="secondary" style={{ fontSize: 12 }}>{c.executor.label} </Typography.Text>{c.executor.unavailable !== 'removed' && <ExecutorTags enabled={c.executor.enabled} online={c.executor.online} />}</div>}</> },
              {
                title: t('cmtAction'), dataIndex: 'kind', width: 175,
                render: (v: string, c) => {
                  const arg = v === 'kill_process' ? `pid ${c.pid}` : c.target
                  return <span>{commandKind(v, t)} {arg && <Typography.Text code style={{ fontSize: 12 }}>{arg}</Typography.Text>}</span>
                },
              },
              { title: t('cmtRole'), dataIndex: 'role', width: 80, render: (v: Containment['role'], c) => <Tooltip title={c.sourceHostname ? t('cmtSourceIs', { host: c.sourceHostname }) : undefined}>{t(ROLE[v])}</Tooltip> },
              {
                title: t('thStatus'), dataIndex: 'state', width: 104,
                render: (v: ContainmentState, c) => (
                  <>
                    <Tooltip title={c.decidedBy ? t('cmtDecidedBy', { who: c.decidedBy }) : undefined}><Tag color={STATE[v].color}>{t(stateKey(c))}</Tag></Tooltip>
                    {c.verify && (
                      <Tooltip title={t(VERIFY[c.verify.result].hint, { address: c.target, where: whereText(c.verify, t), time: fmtTime(c.verify.at) })}>
                        <div><Typography.Text type={VERIFY[c.verify.result].type} style={{ fontSize: 12 }}>{t(VERIFY[c.verify.result].label)}</Typography.Text></div>
                      </Tooltip>
                    )}
                  </>
                ),
              },
              { title: t('reason'), dataIndex: 'reason', render: (v, c) => <><Clamp text={v} />{!roomy && <div style={{ fontSize: 12, overflowWrap: 'anywhere' }}>{signal(c)} {command(c)}</div>}</> },
              {
                responsive: ROOMY_ONLY, title: t('cmtCommand'), dataIndex: 'commandStatus', width: 100,
                render: (_, c) => command(c) ?? '-',
              },
              {
                title: t('cmtUntil'), dataIndex: 'expiresAt', width: 110,
                render: (v: string | null, c) => (c.endedAt ? <Tooltip title={c.liftedBy ? t('cmtLiftedBy', { who: c.liftedBy }) : undefined}>{fmtTime(c.endedAt)}</Tooltip> : v ? <>{fmtTime(v)}{c.executor && c.state === 'active' && <div><Typography.Text type="secondary" style={{ fontSize: 12 }}>{remaining(v, t)}</Typography.Text></div>}</> : '-'),
              },
              {
                responsive: ROOMY_ONLY, title: t('cmtSignal'), dataIndex: 'signal', width: 170,
                render: (_, c) => signal(c),
              },
              ...(canActAny
                ? [{
                    title: t('actions'), width: 124,
                    fixed: wideTable ? 'right' as const : undefined,
                    render: (_: unknown, c: Containment) => {
                      const groupId = assetGroups[c.assetId]
                      const blocked = c.executor?.unavailable && t(c.executor.unavailable === 'offline' && !onWAF(c) ? 'cmtGatewayOffline' : UNAVAILABLE[c.executor.unavailable])
                      if (c.state === 'proposed') {
                        return canAdmin(groupId) ? (
                          <TableActions>
                            <Tooltip title={blocked}>
                              <Popconfirm title={t('cmtApproveConfirm')} disabled={actingId !== null || !!blocked} onConfirm={() => decide(c.id, true)}
                                description={c.executor && (
                                  <div style={{ maxWidth: 360 }}>
                                    {t(onWAF(c) ? 'cmtApproveBlock' : 'cmtApproveGateway', { address: c.target, site: c.executor.label, hours: c.blockHours ?? 0 })}
                                    <Typography.Paragraph type="secondary" style={{ margin: '8px 0 0', maxHeight: 160, overflow: 'auto' }}>{c.reason}</Typography.Paragraph>
                                    {c.addressOwner && <Alert type="warning" showIcon style={{ marginTop: 8 }} title={t('cmtAddressOwner', { owner: c.addressOwner })} />}
                                  </div>
                                )}
                              >
                                <Button type="link" size="small" loading={actingId === c.id} disabled={actingId !== null || !!blocked}>{t('cmtApprove')}</Button>
                              </Popconfirm>
                            </Tooltip>
                            <Popconfirm
                              title={t('cmtDeclineConfirm')}
                              disabled={actingId !== null}
                              description={<Input size="small" placeholder={t('cmtDeclineReason')} value={why} onChange={e => setWhy(e.target.value)} />}
                              onConfirm={() => decide(c.id, false)}
                            >
                              <Button type="link" danger size="small" loading={actingId === c.id} disabled={actingId !== null}>{t('cmtDecline')}</Button>
                            </Popconfirm>
                          </TableActions>
                        ) : null
                      }
                      return c.liftable && canAct(groupId) ? (
                        <TableActions>
                          <Popconfirm
                            title={t(cancellable(c) ? 'cmtCancelConfirm' : c.executor || c.state === 'active' ? 'cmtLiftConfirm' : 'cmtRestoreConfirm')}
                            disabled={actingId !== null}
                            description={<Input size="small" placeholder={t('cmtLiftReason')} value={why} onChange={e => setWhy(e.target.value)} />}
                            onConfirm={() => lift(c.id)}
                          >
                            <Button type="link" danger size="small" loading={actingId === c.id} disabled={actingId !== null}>{t(cancellable(c) ? 'cmtCancelBlock' : c.executor || c.state === 'active' ? 'cmtLift' : 'cmtRestore')}</Button>
                          </Popconfirm>
                        </TableActions>
                      ) : null
                    },
                  }]
                : []),
            ]}
          />}
        </FilterCard>
        <Card size="small" title={t('cmtPolicy')}>
          <Typography.Paragraph type="secondary" style={{ fontSize: 12.5 }}>{t('cmtPolicyHint')}</Typography.Paragraph>
          <Table size="small" pagination={false} rowKey="signal" dataSource={POLICY}
            columns={[
              { title: t('cmtSignal'), dataIndex: 'signal', width: 240, render: (v: MsgKey) => t(v) },
              { title: t('cmtAction'), dataIndex: 'action', render: (v: MsgKey) => t(v) },
            ]}
          />
        </Card>
      </Space>
    </Page>
  )
}

// 开启要确认（之后平台会直接动手），关闭立即生效
function EnabledSwitch({ st, saving, onSave }: { st: ContainmentStatus; saving: boolean; onSave: (enabled: boolean, scope: 'lab' | 'all') => Promise<void> }) {
  const { t } = useI18n()
  const scope = st.scope ?? 'lab'
  const sw = <Switch size="small" checked={st.enabled} loading={saving} disabled={st.enabledLocked || saving} checkedChildren={t('cmtOn')} unCheckedChildren={t('cmtOff')}
    onChange={on => { if (!on) void onSave(false, scope) }} />
  if (st.enabledLocked) return <Tooltip title={t('cmtLocked', { name: 'CONTAINMENT_ENABLED' })}>{sw}</Tooltip>
  if (st.enabled) return sw
  return (
    <Popconfirm title={t('cmtEnableConfirm')} disabled={saving} description={<div style={{ maxWidth: 360 }}>{t('cmtEnableConfirmDesc')}</div>} onConfirm={() => onSave(true, scope)}>
      {sw}
    </Popconfirm>
  )
}
