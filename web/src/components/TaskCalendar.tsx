import { CaretRightOutlined, LeftOutlined, RightOutlined } from '@ant-design/icons'
import { useQuery } from '@tanstack/react-query'
import { Alert, Button, Card, Checkbox, Empty, Modal, Segmented, Space, Spin, Tag, Tooltip, Typography, theme } from 'antd'
import { useEffect, useMemo, useRef, useState } from 'react'
import { SessionRecordLink } from './SessionRecordLink'
import { fetchTaskCalendar, type TaskCalendar as Calendar, type TaskCalendarSlot, type TaskCategory, type TaskSlotStatus } from '../api'
import { useSession } from '../app/session'
import { useI18n, type MsgKey } from '../i18n'
import { LoadError } from './LoadError'

// 定时任务日历：只读。过去的格子是真实运行，未来的是按周期与错峰推算的计划；点开看详情、立即执行
type View = 'day' | 'week' | 'month'
type Color = { fg: string; bg: string }

const HOUR = 44
const MIN_HEIGHT = 18
const HOUR_MS = 3_600_000
const TZ = Intl.DateTimeFormat().resolvedOptions().timeZone
// 时间轴上方的短标签，如 GMT+8；完整时区名放在悬停提示里
const OFFSET = new Intl.DateTimeFormat('en', { timeZoneName: 'shortOffset' }).formatToParts(new Date()).find(x => x.type === 'timeZoneName')?.value ?? ''
const STATUSES: [TaskSlotStatus, MsgKey][] = [
  ['planned', 'calStatusPlanned'], ['running', 'calStatusRunning'], ['succeeded', 'calStatusSucceeded'],
  ['failed', 'calStatusFailed'], ['interrupted', 'calStatusInterrupted'], ['skipped', 'calStatusSkipped'],
]

const pad = (n: number) => String(n).padStart(2, '0')
const hhmm = (d: Date) => `${pad(d.getHours())}:${pad(d.getMinutes())}`
const dayKey = (d: Date) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
const startOfDay = (d: Date) => new Date(d.getFullYear(), d.getMonth(), d.getDate())
const addDays = (d: Date, n: number) => new Date(d.getFullYear(), d.getMonth(), d.getDate() + n)
const monday = (d: Date) => addDays(startOfDay(d), -((d.getDay() + 6) % 7))

function rangeOf(view: View, anchor: Date): [Date, Date] {
  const from = view === 'day' ? startOfDay(anchor) : view === 'week' ? monday(anchor) : monday(new Date(anchor.getFullYear(), anchor.getMonth(), 1))
  return [from, addDays(from, { day: 1, week: 7, month: 42 }[view])]
}

function step(view: View, anchor: Date, dir: number): Date {
  if (view === 'month') return new Date(anchor.getFullYear(), anchor.getMonth() + dir, 1)
  return addDays(anchor, view === 'day' ? dir : 7 * dir)
}

function span(ms: number): string {
  const m = Math.max(0, Math.round(ms / 60_000))
  if (m < 60) return `${m}m`
  if (m < 48 * 60) return `${Math.floor(m / 60)}h${m % 60 ? `${m % 60}m` : ''}`
  return `${Math.round(m / 1440)}d`
}

function useColors(): (s: TaskCalendarSlot) => Color {
  const { token } = theme.useToken()
  const map: Record<TaskSlotStatus, Color> = {
    planned: { fg: token.colorPrimary, bg: token.colorPrimaryBg },
    running: { fg: token.colorSuccess, bg: token.colorSuccessBgHover },
    succeeded: { fg: token.colorSuccess, bg: token.colorSuccessBg },
    failed: { fg: token.colorError, bg: token.colorErrorBg },
    interrupted: { fg: token.colorWarning, bg: token.colorWarningBg },
    skipped: { fg: token.colorTextQuaternary, bg: token.colorFillTertiary },
  }
  return s => (s.partial ? map.interrupted : map[s.status])
}

type Placed = { slot: TaskCalendarSlot; top: number; height: number; col: number; cols: number }

// 一天里的格子：截到当天，重叠的并排分列
function place(slots: TaskCalendarSlot[], day: Date): Placed[] {
  const lo = day.getTime(), hi = addDays(day, 1).getTime()
  const minMs = (MIN_HEIGHT / HOUR) * HOUR_MS
  const items = slots
    .map(slot => ({ slot, a: Math.max(Date.parse(slot.start), lo), b: Math.min(Date.parse(slot.end), hi) }))
    .filter(x => x.a < hi && (Date.parse(x.slot.end) > lo || Date.parse(x.slot.start) >= lo))
    .sort((x, y) => x.a - y.a || y.b - x.b)
  const out: Placed[] = []
  let group: Placed[] = [], ends: number[] = [], groupEnd = 0
  const flush = () => { group.forEach(p => { p.cols = ends.length }); group = []; ends = [] }
  for (const x of items) {
    const bottom = Math.max(x.b, x.a + minMs)
    if (group.length && x.a >= groupEnd) flush()
    let col = ends.findIndex(e => e <= x.a)
    if (col < 0) col = ends.push(bottom) - 1
    else ends[col] = bottom
    groupEnd = group.length ? Math.max(groupEnd, bottom) : bottom
    const p = { slot: x.slot, top: ((x.a - lo) / HOUR_MS) * HOUR, height: Math.max(((x.b - x.a) / HOUR_MS) * HOUR, MIN_HEIGHT), col, cols: 1 }
    group.push(p)
    out.push(p)
  }
  flush()
  return out
}

type Ctx = {
  data: Calendar
  slots: TaskCalendarSlot[]
  nameOf: (id: string) => string
  groupOf: (id: string) => string
  color: (s: TaskCalendarSlot) => Color
  onPick: (s: TaskCalendarSlot) => void
  now: number
}

function Block({ p, ctx }: { p: Placed; ctx: Ctx }) {
  const c = ctx.color(p.slot)
  const start = new Date(p.slot.start), end = new Date(p.slot.end)
  const group = ctx.groupOf(p.slot.groupId)
  return (
    <div role="button" tabIndex={0} onClick={() => ctx.onPick(p.slot)} onKeyDown={e => { if (e.key === 'Enter') ctx.onPick(p.slot) }}
      title={`${ctx.nameOf(p.slot.taskId)} ${hhmm(start)}–${hhmm(end)}${group ? ` · ${group}` : ''}`}
      style={{
        position: 'absolute', top: p.top, height: p.height, left: `calc(${(p.col / p.cols) * 100}% + 2px)`, width: `calc(${100 / p.cols}% - 4px)`,
        // 计划用虚线框；已发生的在左侧放一根独立色条，不受圆角影响
        background: c.bg, border: p.slot.status === 'planned' ? `1px dashed ${c.fg}` : 'none', borderRadius: 6, padding: '0 6px 0 9px',
        overflow: 'hidden', fontSize: 12, lineHeight: '17px', cursor: 'pointer', zIndex: 2,
      }}>
      {p.slot.status !== 'planned' && <span style={{ position: 'absolute', left: 3, top: 3, bottom: 3, width: 3, borderRadius: 2, background: c.fg }} />}
      <div style={{ fontWeight: 500, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>{ctx.nameOf(p.slot.taskId)}</div>
      {p.height >= 36 && <div style={{ opacity: 0.75, whiteSpace: 'nowrap' }}>{hhmm(start)}–{hhmm(end)}{group && ` · ${group}`}</div>}
    </div>
  )
}

function Frequent({ day, ctx }: { day: Date; ctx: Ctx }) {
  const { t } = useI18n()
  const { token } = theme.useToken()
  // 同一任务各组的汇总合成一行
  const rows = [...ctx.data.days.filter(d => d.day === dayKey(day)).reduce((m, d) => {
    const x = m.get(d.taskId) ?? { taskId: d.taskId, runs: 0, failed: 0 }
    m.set(d.taskId, { ...x, runs: x.runs + d.runs, failed: x.failed + d.failed })
    return m
  }, new Map<string, { taskId: string; runs: number; failed: number }>()).values()]
  return (
    <Space orientation="vertical" size={2} style={{ width: '100%' }}>
      {rows.map(d => (
        <Tooltip key={d.taskId} title={ctx.nameOf(d.taskId)}>
          <div style={{ fontSize: 12, padding: '0 6px', borderRadius: 6, background: d.failed ? token.colorErrorBg : token.colorFillTertiary, display: 'flex', gap: 4, whiteSpace: 'nowrap' }}>
            <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', minWidth: 0 }}>{ctx.nameOf(d.taskId)}</span>
            <span style={{ flexShrink: 0, color: token.colorTextSecondary }}>{t('calFrequentRuns', { n: d.runs })}</span>
            {d.failed > 0 && <span style={{ flexShrink: 0, color: token.colorError }}>{t('calFrequentFailed', { n: d.failed })}</span>}
          </div>
        </Tooltip>
      ))}
    </Space>
  )
}

function TimeGrid({ days, ctx }: { days: Date[]; ctx: Ctx }) {
  const { t, locale } = useI18n()
  const { token } = theme.useToken()
  const scroller = useRef<HTMLDivElement>(null)
  const today = dayKey(new Date(ctx.now))
  const showsToday = days.some(d => dayKey(d) === today)
  const first = days[0]?.getTime()
  // 换了日期范围才滚动：有今天就滚到现在前两小时，没有就从早上 8 点看起
  useEffect(() => {
    const hour = showsToday ? new Date().getHours() - 2 : 8
    scroller.current?.scrollTo({ top: Math.max(0, hour) * HOUR })
  }, [first, showsToday])
  const weekday = new Intl.DateTimeFormat(locale === 'zh' ? 'zh-CN' : 'en', { weekday: 'short' })
  const cols = `56px repeat(${days.length}, minmax(0, 1fr))`
  const line = `1px solid ${token.colorBorderSecondary}`
  const hasFrequent = days.some(d => ctx.data.days.some(x => x.day === dayKey(d)))
  return (
    <div style={{ border: line, borderRadius: 12, overflow: 'hidden', background: token.colorBgContainer }}>
      <div style={{ display: 'grid', gridTemplateColumns: cols, borderBottom: line }}>
        <Tooltip title={t('calTimezone', { tz: TZ })}><div style={{ fontSize: 11, color: token.colorTextTertiary, padding: 6, alignSelf: 'end' }}>{OFFSET}</div></Tooltip>
        {days.map(d => {
          const isToday = dayKey(d) === today
          return (
            <div key={d.getTime()} style={{ textAlign: 'center', padding: '8px 0', borderLeft: line, color: isToday ? token.colorPrimary : undefined }}>
              <span style={{ fontSize: 12, marginRight: 6 }}>{weekday.format(d)}</span>
              <span style={{ fontSize: 18, fontWeight: 600, ...(isToday ? { background: token.colorPrimary, color: '#fff', borderRadius: 14, padding: '0 8px' } : {}) }}>{d.getDate()}</span>
            </div>
          )
        })}
      </div>
      {hasFrequent && (
        <div style={{ display: 'grid', gridTemplateColumns: cols, borderBottom: line }}>
          <div style={{ fontSize: 11, color: token.colorTextTertiary, padding: 6 }}>{t('calFrequent')}</div>
          {days.map(d => <div key={d.getTime()} style={{ borderLeft: line, padding: 4, minWidth: 0 }}><Frequent day={d} ctx={ctx} /></div>)}
        </div>
      )}
      <div ref={scroller} style={{ maxHeight: 'calc(100vh - 330px)', minHeight: 360, overflowY: 'auto' }}>
        <div style={{ display: 'grid', gridTemplateColumns: cols, height: 24 * HOUR }}>
          <div style={{ position: 'relative' }}>
            {Array.from({ length: 23 }, (_, h) => (
              <span key={h} style={{ position: 'absolute', top: (h + 1) * HOUR - 7, right: 8, fontSize: 11, color: token.colorTextTertiary }}>{pad(h + 1)}:00</span>
            ))}
          </div>
          {days.map(d => {
            const lo = d.getTime(), hi = addDays(d, 1).getTime()
            const nowTop = ((ctx.now - lo) / HOUR_MS) * HOUR
            return (
              <div key={lo} style={{ position: 'relative', borderLeft: line, background: `repeating-linear-gradient(to bottom, transparent 0 ${HOUR - 1}px, ${token.colorBorderSecondary} ${HOUR - 1}px ${HOUR}px)` }}>
                {ctx.data.maintenance.filter(m => Date.parse(m.end) > lo && Date.parse(m.start) < hi).map(m => {
                  const a = Math.max(Date.parse(m.start), lo), b = Math.min(Date.parse(m.end), hi)
                  return (
                    <Tooltip key={m.start} title={`${t('calMaintenance')} ${hhmm(new Date(m.start))}–${hhmm(new Date(m.end))}`}>
                      <div style={{ position: 'absolute', left: 0, right: 0, top: ((a - lo) / HOUR_MS) * HOUR, height: ((b - a) / HOUR_MS) * HOUR, zIndex: 1, background: `repeating-linear-gradient(135deg, ${token.colorFillQuaternary} 0 6px, transparent 6px 12px)` }} />
                    </Tooltip>
                  )
                })}
                {place(ctx.slots, d).map(p => <Block key={`${p.slot.runId ?? ''}${p.slot.taskId}${p.slot.groupId}${p.slot.start}`} p={p} ctx={ctx} />)}
                {ctx.now >= lo && ctx.now < hi && <div style={{ position: 'absolute', left: 0, right: 0, top: nowTop, height: 2, background: token.colorError, zIndex: 3 }} />}
              </div>
            )
          })}
        </div>
      </div>
    </div>
  )
}

function MonthGrid({ from, month, ctx, onDay }: { from: Date; month: number; ctx: Ctx; onDay: (d: Date) => void }) {
  const { t, locale } = useI18n()
  const { token } = theme.useToken()
  const weekday = new Intl.DateTimeFormat(locale === 'zh' ? 'zh-CN' : 'en', { weekday: 'short' })
  const line = `1px solid ${token.colorBorderSecondary}`
  const today = dayKey(new Date(ctx.now))
  const days = Array.from({ length: 42 }, (_, i) => addDays(from, i))
  return (
    <div style={{ border: line, borderRadius: 12, overflow: 'hidden', background: token.colorBgContainer, display: 'grid', gridTemplateColumns: 'repeat(7, minmax(0, 1fr))' }}>
      {days.slice(0, 7).map(d => <div key={d.getTime()} style={{ textAlign: 'center', fontSize: 12, padding: 6, color: token.colorTextTertiary, borderBottom: line }}>{weekday.format(d)}</div>)}
      {days.map((d, i) => {
        const lo = d.getTime(), hi = addDays(d, 1).getTime()
        const items = ctx.slots.filter(s => Date.parse(s.start) >= lo && Date.parse(s.start) < hi).sort((a, b) => Date.parse(a.start) - Date.parse(b.start))
        const isToday = dayKey(d) === today
        return (
          <div key={lo} style={{ minHeight: 112, padding: 4, borderLeft: i % 7 ? line : undefined, borderTop: i >= 7 ? line : undefined, opacity: d.getMonth() === month ? 1 : 0.45, minWidth: 0 }}>
            <Button type="text" size="small" onClick={() => onDay(d)} style={{ fontWeight: 600, padding: '0 6px', ...(isToday ? { background: token.colorPrimary, color: '#fff' } : {}) }}>{d.getDate()}</Button>
            <Frequent day={d} ctx={ctx} />
            {items.slice(0, 3).map(s => {
              const c = ctx.color(s)
              return (
                <div key={`${s.runId ?? ''}${s.taskId}${s.groupId}${s.start}`} role="button" tabIndex={0} onClick={() => ctx.onPick(s)} onKeyDown={e => { if (e.key === 'Enter') ctx.onPick(s) }}
                  style={{ fontSize: 12, display: 'flex', gap: 4, alignItems: 'center', cursor: 'pointer', whiteSpace: 'nowrap', overflow: 'hidden' }}>
                  <span style={{ width: 7, height: 7, borderRadius: 4, flexShrink: 0, background: s.status === 'planned' ? 'transparent' : c.fg, border: `1.5px solid ${c.fg}` }} />
                  <span style={{ color: token.colorTextTertiary }}>{hhmm(new Date(s.start))}</span>
                  <span style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>{ctx.nameOf(s.taskId)}</span>
                </div>
              )
            })}
            {items.length > 3 && <Button type="link" size="small" style={{ padding: 0, height: 'auto', fontSize: 12 }} onClick={() => onDay(d)}>{t('calMore', { n: items.length - 3 })}</Button>}
          </div>
        )
      })}
    </div>
  )
}

function Detail({ slot, ctx, onClose, onRun }: { slot: TaskCalendarSlot | null; ctx: Ctx; onClose: () => void; onRun: (id: string) => void }) {
  const { t } = useI18n()
  const { isAdmin } = useSession()
  if (!slot) return null
  const c = ctx.color(slot)
  const start = new Date(slot.start), end = new Date(slot.end)
  const label = STATUSES.find(([s]) => s === slot.status)?.[1] ?? 'calStatusPlanned'
  return (
    <Modal open title={ctx.nameOf(slot.taskId)} onCancel={onClose} footer={
      <Space>
        {slot.sessionId && <SessionRecordLink sessionId={slot.sessionId} onOpen={onClose} />}
        {isAdmin && <Button icon={<CaretRightOutlined />} onClick={() => { onRun(slot.taskId); onClose() }}>{t('workerRunNow')}</Button>}
      </Space>
    }>
      <Space orientation="vertical" size={8}>
        <Space wrap>
          <Tag color={c.fg} variant="outlined">{t(label)}</Tag>
          {slot.partial && <Tag color="warning">{t('runPartial')}</Tag>}
          {ctx.groupOf(slot.groupId) && <Tag>{ctx.groupOf(slot.groupId)}</Tag>}
        </Space>
        <Typography.Text>{start.toLocaleString()} – {hhmm(end)} · {t('workerTook', { took: span(end.getTime() - start.getTime()) })}</Typography.Text>
        {slot.status === 'planned' && <Typography.Text type="secondary">{t('calPlannedHint')}</Typography.Text>}
        {slot.error && <Typography.Text type="danger">{slot.error}</Typography.Text>}
      </Space>
    </Modal>
  )
}

export function TaskCalendar({ category, onRun }: { category: TaskCategory | 'all'; onRun: (id: string) => void }) {
  const { t, locale } = useI18n()
  const { group, groups } = useSession()
  const [view, setView] = useState<View>('week')
  const [anchor, setAnchor] = useState(() => new Date())
  const [hidden, setHidden] = useState<TaskSlotStatus[]>([])
  const [picked, setPicked] = useState<TaskCalendarSlot | null>(null)
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => { const id = setInterval(() => setNow(Date.now()), 60_000); return () => clearInterval(id) }, [])
  const [from, to] = rangeOf(view, anchor)
  const query = useQuery({
    queryKey: ['taskCalendar', from.toISOString(), to.toISOString()],
    queryFn: () => fetchTaskCalendar(from, to, TZ),
    refetchInterval: 60_000,
    placeholderData: prev => prev,
  })
  const color = useColors()
  const data = query.data
  const tasks = useMemo(() => new Map((data?.tasks ?? []).map(x => [x.id, x])), [data])
  // 分类与当前组先筛，状态勾选再筛：侧栏的计数不随状态勾选变化
  const scoped = (data?.slots ?? []).filter(s => (category === 'all' || tasks.get(s.taskId)?.category === category) && (!group || s.groupId === group.id))
  const ctx: Ctx | null = data ? {
    data: { ...data, days: data.days.filter(d => (category === 'all' || tasks.get(d.taskId)?.category === category) && (!group || d.groupId === group.id)) },
    slots: scoped.filter(s => !hidden.includes(s.status)),
    nameOf: id => { const x = tasks.get(id); return (locale === 'en' && x?.nameEn) || x?.name || id },
    groupOf: id => (!group && groups.length > 1 ? groups.find(g => g.id === id)?.name ?? '' : ''),
    color, onPick: setPicked, now,
  } : null
  const upcoming = scoped.filter(s => s.status === 'planned' && Date.parse(s.start) > now).sort((a, b) => Date.parse(a.start) - Date.parse(b.start)).slice(0, 6)
  const fmt = new Intl.DateTimeFormat(locale === 'zh' ? 'zh-CN' : 'en', view === 'month' ? { year: 'numeric', month: 'long' } : { dateStyle: view === 'day' ? 'full' : 'medium' })
  const title = view === 'week' ? `${fmt.format(from)} – ${fmt.format(addDays(to, -1))}` : fmt.format(view === 'month' ? anchor : from)

  return (
    <div style={{ display: 'flex', gap: 16, alignItems: 'flex-start' }}>
      <Card size="small" style={{ width: 240, flexShrink: 0 }}>
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>{t('thStatus')}</Typography.Text>
        <Space orientation="vertical" size={4} style={{ width: '100%', margin: '6px 0 16px' }}>
          {STATUSES.map(([s, key]) => (
            <Checkbox key={s} checked={!hidden.includes(s)} onChange={e => setHidden(h => e.target.checked ? h.filter(x => x !== s) : [...h, s])} style={{ width: '100%' }}>
              <span style={{ display: 'inline-block', width: 8, height: 8, borderRadius: 4, marginRight: 6, background: color({ status: s } as TaskCalendarSlot).fg }} />
              {t(key)} <Typography.Text type="secondary">{scoped.filter(x => x.status === s).length}</Typography.Text>
            </Checkbox>
          ))}
        </Space>
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>{t('calUpNext')}</Typography.Text>
        {upcoming.length === 0 ? <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t('calNothingNext')} /> : upcoming.map(s => (
          <div key={`${s.taskId}${s.groupId}${s.start}`} role="button" tabIndex={0} onClick={() => setPicked(s)} onKeyDown={e => { if (e.key === 'Enter') setPicked(s) }}
            style={{ cursor: 'pointer', padding: '6px 0', display: 'flex', justifyContent: 'space-between', gap: 8 }}>
            <span style={{ minWidth: 0 }}>
              <div style={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>{ctx?.nameOf(s.taskId)}</div>
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>{hhmm(new Date(s.start))}–{hhmm(new Date(s.end))}{ctx?.groupOf(s.groupId) && ` · ${ctx.groupOf(s.groupId)}`}</Typography.Text>
            </span>
            <Typography.Text type="secondary" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>{t('calIn', { t: span(Date.parse(s.start) - now) })}</Typography.Text>
          </div>
        ))}
      </Card>
      <div style={{ flex: 1, minWidth: 0 }}>
        <Space wrap style={{ marginBottom: 12, width: '100%', justifyContent: 'space-between' }}>
          <Space>
            <Button onClick={() => setAnchor(new Date())}>{t('calToday')}</Button>
            <Button type="text" icon={<LeftOutlined />} aria-label="prev" onClick={() => setAnchor(a => step(view, a, -1))} />
            <Button type="text" icon={<RightOutlined />} aria-label="next" onClick={() => setAnchor(a => step(view, a, 1))} />
            <Typography.Text strong style={{ fontSize: 16 }}>{title}</Typography.Text>
            {query.isFetching && <Spin size="small" />}
          </Space>
          <Segmented value={view} onChange={v => setView(v as View)} options={[{ value: 'day', label: t('calDay') }, { value: 'week', label: t('calWeek') }, { value: 'month', label: t('calMonth') }]} />
        </Space>
        {data?.truncated && <Alert type="warning" showIcon title={t('calTruncated')} style={{ marginBottom: 12 }} />}
        {query.isError ? <LoadError error={query.error} onRetry={() => query.refetch()} />
          : !ctx ? <Card loading />
          : view === 'month' ? <MonthGrid from={from} month={anchor.getMonth()} ctx={ctx} onDay={d => { setAnchor(d); setView('day') }} />
          : <TimeGrid days={Array.from({ length: view === 'day' ? 1 : 7 }, (_, i) => addDays(from, i))} ctx={ctx} />}
        {ctx && <Detail slot={picked} ctx={ctx} onClose={() => setPicked(null)} onRun={onRun} />}
      </div>
    </div>
  )
}
