import { deviceText } from './DeviceInfo'
import { QuestionCircleOutlined, RobotOutlined, UserOutlined } from '@ant-design/icons'
import { Tag, Tooltip, Typography, theme } from 'antd'
import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import type { AttackSurface, ExposedService, SurfacePeer, ZoneKind } from '../api'
import { useTheme } from '../app/theme'
import { useI18n, type MsgKey } from '../i18n'
import { CritTag, useZoneColor } from './AssetProfile'
import { IsoDevice, IsoDeviceBadge, isoGridLines } from './iso/IsoDevice'
import {
  deviceKindForExposedService,
  deviceKindForSurfaceCard,
  deviceLabel,
  type DeviceKind,
} from './iso/deviceKinds'

// 攻击者视角：最左是互联网，往右暴露程度递减
const COLUMNS: { kind: ZoneKind | 'wan'; key: MsgKey }[] = [
  { kind: 'wan', key: 'mapLegendInternet' },
  { kind: 'external', key: 'zoneExternal' },
  { kind: 'dmz', key: 'zoneDmz' },
  { kind: 'cloud', key: 'zoneCloud' },
  { kind: 'internal', key: 'zoneInternal' },
]
const CARD_W = 286
const CALLER_W = 198
const GAP = 92
const HEAD_H = 58
const ROW_H = 32
const PILL_H = 44
const PAD = 16
const TOP = 46

const RISK_KEY: Record<string, MsgKey> = { high: 'riskHigh', medium: 'riskMedium', low: 'riskLow' }
const SOURCE_KEY: Record<string, MsgKey> = { ai: 'noteSourceAi', investigation: 'noteSourceInvestigation', human: 'noteSourceHuman' }

type Box = { x: number; y: number; w: number; h: number; col: number }
type Card = { id: string; label: string; peer?: SurfacePeer; rows: ExposedService[]; deviceKind: DeviceKind; box: Box }

// 低危要有依据才藏：端口表认得出的服务，或调查与人工给了低危
export const knownLowSurface = (e: ExposedService) =>
  e.service.risk === 'low' && (e.service.category !== 'other' || e.note?.risk === 'low')

export function layoutSurface(surface: AttackSurface, hideLow: boolean) {
  const rowsOf = new Map<string, ExposedService[]>()
  for (const e of surface.exposures) {
    if (hideLow && knownLowSurface(e) && !e.fromPublic) continue
    const rows = rowsOf.get(e.assetId)
    if (rows) rows.push(e)
    else rowsOf.set(e.assetId, [e])
  }
  const peerOf = new Map(surface.peers.map(p => [p.id, p]))
  const visibleRows = new Set([...rowsOf.values()].flat().map(e => `${e.assetId}>${e.proto}/${e.port}`))
  const paths = surface.paths.filter(p => visibleRows.has(`${p.assetId}>${p.service}`))

  const colOf = (kind: string | undefined) => {
    const idx = COLUMNS.findIndex(c => c.kind === kind)
    return idx >= 0 ? idx : COLUMNS.length - 1
  }

  const cards: Card[] = []
  for (const [assetId, rows] of rowsOf) {
    rows.sort((a, b) => b.score - a.score)
    cards.push({
      id: assetId,
      label: rows[0].hostname,
      rows,
      deviceKind: deviceKindForSurfaceCard(rows[0].hostname, rows),
      box: { x: 0, y: 0, w: CARD_W, h: 0, col: colOf(rows[0].zone?.kind) },
    })
  }
  for (const id of new Set(paths.map(p => p.from))) {
    if (rowsOf.has(id)) continue
    const peer = peerOf.get(id)
    if (!peer) continue
    const col = peer.kind === 'internet' ? 0 : colOf(peer.zone?.kind)
    cards.push({
      id,
      label: peer.label,
      peer,
      rows: [],
      deviceKind: deviceKindForSurfaceCard(peer.label, [], peer),
      box: { x: 0, y: 0, w: 0, h: PILL_H, col },
    })
  }

  // 只保留有内容的栏，栏内先放资产卡片（按风险）再放访问方标签
  const used = [...new Set(cards.map(c => c.box.col))].sort((a, b) => a - b)
  const top = (c: Card) => Math.max(0, c.rows[0]?.score ?? 0)
  let height = 0
  used.forEach((col, i) => {
    let y = TOP
    for (const c of cards.filter(c => c.box.col === col).sort((a, b) => (b.rows.length ? 1 : 0) - (a.rows.length ? 1 : 0) || top(b) - top(a))) {
      const w = c.rows.length ? CARD_W : CALLER_W
      c.box = { x: i * (CARD_W + GAP) + (CARD_W - w) / 2, y, w, h: c.rows.length ? HEAD_H + c.rows.length * ROW_H + 8 : PILL_H, col: i }
      y += c.box.h + PAD
    }
    height = Math.max(height, y)
  })
  return {
    cards,
    paths,
    columns: used.map(i => COLUMNS[i]),
    width: Math.max(0, used.length * (CARD_W + GAP) - GAP),
    height,
  }
}

export function surfaceDeviceKinds(surface: AttackSurface, hideLow: boolean): DeviceKind[] {
  const { cards } = layoutSurface(surface, hideLow)
  const kinds: DeviceKind[] = []
  for (const c of cards) {
    kinds.push(c.deviceKind)
    for (const r of c.rows) kinds.push(deviceKindForExposedService(r))
  }
  return kinds
}

function routeSurface(cards: Card[], paths: AttackSurface['paths']) {
  const cardOf = new Map(cards.map(c => [c.id, c]))
  const rowOf = new Map<string, number>()
  for (const c of cards) {
    c.rows.forEach((r, i) => rowOf.set(`${c.id}>${r.proto}/${r.port}`, i))
  }
  // 错列直折线（无曲线、不重叠）：同源多边错开出线 Y，同列间隔内为每条边分配独立交错母线 X
  const TAN30 = 1 / Math.sqrt(3)
  const f1 = (n: number) => Math.round(n * 10) / 10
  const resolved = paths.flatMap(p => {
    const src = cardOf.get(p.from)
    const dst = cardOf.get(p.assetId)
    const row = rowOf.get(`${p.assetId}>${p.service}`)
    if (!src || !dst || row === undefined) return []
    return [{ p, src, dst, row, e: dst.rows[row], oShift: 0, gSlot: 0, gCount: 0 }]
  })

  // 统计同一源节点同向出边序号，沿卡片顶栏边缘错开起点 Y
  const outGroups = new Map<string, typeof resolved>()
  const gutterGroups = new Map<string, typeof resolved>()
  for (const item of resolved) {
    const dir = item.src.box.col < item.dst.box.col ? 'R' : item.src.box.col > item.dst.box.col ? 'L' : 'S'
    const oKey = `${item.src.id}:${dir}`
    const oList = outGroups.get(oKey) ?? []
    oList.push(item)
    outGroups.set(oKey, oList)

    const gKey = dir === 'S' ? `S:${item.src.box.col}` : `${Math.min(item.src.box.col, item.dst.box.col)}-${Math.max(item.src.box.col, item.dst.box.col)}`
    const gList = gutterGroups.get(gKey) ?? []
    gList.push(item)
    gutterGroups.set(gKey, gList)
  }
  for (const list of outGroups.values()) {
    list.sort((a, b) => (a.dst.box.y + a.row * ROW_H) - (b.dst.box.y + b.row * ROW_H))
    list.forEach((item, i) => { item.oShift = (i - (list.length - 1) / 2) * 8 })
  }
  for (const list of gutterGroups.values()) {
    list.sort((a, b) => (a.src.box.y + a.dst.box.y + a.row * ROW_H) - (b.src.box.y + b.dst.box.y + b.row * ROW_H))
    list.forEach((item, i) => {
      item.gSlot = i
      item.gCount = list.length
    })
  }

  return resolved.map(({ p, src, dst, row, e, oShift, gSlot, gCount }) => {
    const gNorm = gCount > 1 ? gSlot / (gCount - 1) - 0.5 : 0
    const ty = dst.box.y + HEAD_H + row * ROW_H + ROW_H / 2
    const syBase = src.box.y + (src.rows.length ? HEAD_H / 2 : PILL_H / 2)
    const sy = syBase + oShift
    let d: string
    if (src.box.col < dst.box.col) {
      const sx = src.box.x + src.box.w
      const tx = dst.box.x - 4
      const dy = ty - sy
      const span = tx - sx
      if (Math.abs(dy) < 1.5) {
        d = `M${f1(sx)},${f1(sy)} L${f1(tx)},${f1(ty)}`
      } else {
        const usable = Math.max(24, span - 32)
        const busX = sx + span / 2 + gNorm * Math.min(usable * 0.72, 44)
        const diagDx = Math.abs(dy) / TAN30
        if (diagDx <= span - 30 && gCount <= 2) {
          const x1 = Math.max(sx + 12, Math.min(tx - 12 - diagDx, busX - diagDx / 2))
          const x2 = x1 + diagDx
          d = `M${f1(sx)},${f1(sy)} L${f1(x1)},${f1(sy)} L${f1(x2)},${f1(ty)} L${f1(tx)},${f1(ty)}`
        } else {
          const dirY = dy > 0 ? 1 : -1
          const cx = Math.min(9, Math.abs(busX - sx) - 5, Math.abs(tx - busX) - 5)
          const cy = Math.min(cx * TAN30, Math.abs(dy) / 2 - 2)
          d = `M${f1(sx)},${f1(sy)} L${f1(busX - cx)},${f1(sy)} L${f1(busX)},${f1(sy + dirY * cy)} L${f1(busX)},${f1(ty - dirY * cy)} L${f1(busX + cx)},${f1(ty)} L${f1(tx)},${f1(ty)}`
        }
      }
    } else if (src.box.col > dst.box.col) {
      const sx = src.box.x
      const tx = dst.box.x + dst.box.w + 4
      const dy = ty - sy
      const span = sx - tx
      if (Math.abs(dy) < 1.5) {
        d = `M${f1(sx)},${f1(sy)} L${f1(tx)},${f1(ty)}`
      } else {
        const usable = Math.max(24, span - 32)
        const busX = tx + span / 2 + gNorm * Math.min(usable * 0.72, 44)
        const dirY = dy > 0 ? 1 : -1
        const cx = Math.min(9, Math.abs(sx - busX) - 5, Math.abs(busX - tx) - 5)
        const cy = Math.min(cx * TAN30, Math.abs(dy) / 2 - 2)
        d = `M${f1(sx)},${f1(sy)} L${f1(busX + cx)},${f1(sy)} L${f1(busX)},${f1(sy + dirY * cy)} L${f1(busX)},${f1(ty - dirY * cy)} L${f1(busX - cx)},${f1(ty)} L${f1(tx)},${f1(ty)}`
      }
    } else {
      const sx = src.box.x
      const tx = dst.box.x - 4
      const busX = Math.min(sx, tx) - 18 - gSlot * 10
      d = `M${f1(sx)},${f1(sy)} L${f1(busX)},${f1(sy)} L${f1(busX)},${f1(ty)} L${f1(tx)},${f1(ty)}`
    }
    return { p, src, e, d }
  })
}

export function SurfaceGraph({ surface, hideLow, onPick }: { surface: AttackSurface; hideLow: boolean; onPick: (e: ExposedService) => void }) {
  const { t, locale } = useI18n()
  const { token } = theme.useToken()
  const { dark } = useTheme()
  const zoneColor = useZoneColor()
  const [hover, setHover] = useState<string | null>(null)
  const { cards, paths, columns, width, height } = useMemo(() => layoutSurface(surface, hideLow), [surface, hideLow])
  const routes = useMemo(() => routeSurface(cards, paths), [cards, paths])
  const riskColor = (r: string) => (r === 'high' ? token.colorError : r === 'medium' ? token.colorWarning : token.colorInfo)

  const gridD = useMemo(
    () => (cards.length ? isoGridLines(0, width + 80, 0, height + 24, 56) : ''),
    [cards.length, width, height],
  )

  const lines = routes.map(({ p, src, e, d }) => {
    const key = `${p.from}>${p.assetId}>${p.service}`
    const isHover = hover === key || hover === `${p.assetId}>${p.service}` || hover === p.from
    const on = !hover || isHover
    const kind = p.from === 'internet' ? 'pub' : e.service.risk
    const color = p.from === 'internet' ? token.colorError : riskColor(e.service.risk)
    // 柔化线型：未纳管走细点线，常规内网路径走克制虚线，公网/高危走纤细柔和实线（不再使用厚重粗条）
    const dashed =
      src.peer?.kind === 'discovered'
        ? '2.5 3.5'
        : p.from === 'internet' || e.service.risk === 'high'
          ? '7 2.5'
          : '4.5 3.5'
    const w = Math.min(2.15, 1.3 + Math.log10(p.count + 1) * 0.17) * (isHover ? 1.25 : 1)
    return { key, d, color, kind, dashed, w, on, isHover }
  })

  if (!cards.length) {
    return (
      <Typography.Text type="secondary" style={{ display: 'block', padding: 48, textAlign: 'center' }}>
        {t('surfaceEmpty')}
      </Typography.Text>
    )
  }

  return (
    <div style={{ overflow: 'auto', maxHeight: 'calc(100vh - 250px)', minHeight: 400, borderRadius: 6, background: 'var(--iso-stage-bg)', border: `1px solid ${token.colorBorderSecondary}` }}>
      <div style={{ position: 'relative', width: width + 80, height: height + 28, margin: '0 auto' }}>
        {columns.map((c, i) => {
          const tone = c.kind === 'wan' ? token.colorError : zoneColor(c.kind)
          return (
            <div
              key={c.kind}
              style={{
                position: 'absolute',
                left: 40 + i * (CARD_W + GAP),
                top: 10,
                width: CARD_W,
                textAlign: 'center',
                fontSize: 12,
                fontWeight: 600,
                letterSpacing: 1.2,
                color: tone,
              }}
            >
              {t(c.key)}
            </div>
          )
        })}

        <svg width={width + 80} height={height + 28} style={{ position: 'absolute', left: 0, top: 0, pointerEvents: 'none' }}>
          <defs>
            {(
              [
                ['pub', token.colorError],
                ['high', token.colorError],
                ['medium', token.colorWarning],
                ['low', token.colorInfo],
              ] as const
            ).map(([k, col]) => (
              <marker
                key={k}
                id={`surface-arrow-${k}`}
                viewBox="0 0 10 10"
                refX={8}
                refY={5}
                markerWidth={6.5}
                markerHeight={6.5}
                markerUnits="userSpaceOnUse"
                orient="auto-start-reverse"
              >
                <path d="M1,1.5 L8.5,5 L1,8.5 z" fill={col} fillOpacity={0.82} />
              </marker>
            ))}
          </defs>
          <path
            d={gridD}
            fill="none"
            stroke={dark ? 'rgba(168, 199, 250, 0.065)' : 'rgba(15, 23, 42, 0.055)'}
            strokeWidth={0.75}
          />
          <g transform="translate(40,0)">
            {lines.map(l => (
              <g key={l.key}>
                <path
                  d={l.d}
                  fill="none"
                  stroke="var(--iso-stage-bg)"
                  strokeWidth={l.w + 3}
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  strokeOpacity={l.on ? 0.85 : 0}
                />
                <path
                  d={l.d}
                  fill="none"
                  stroke={l.color}
                  strokeWidth={l.w}
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  strokeDasharray={l.dashed}
                  strokeOpacity={l.on ? (l.isHover ? 0.95 : 0.68) : 0.12}
                  markerEnd={`url(#surface-arrow-${l.kind})`}
                />
              </g>
            ))}
          </g>
        </svg>

        {cards.map(c => {
          const left = 40 + c.box.x
          if (!c.rows.length) {
            const internet = c.peer?.kind === 'internet'
            const tone = internet ? token.colorError : c.peer ? zoneColor(c.peer.zone.kind) : token.colorBorder
            return (
              <div
                key={c.id}
                onMouseEnter={() => setHover(c.id)}
                onMouseLeave={() => setHover(null)}
                style={{
                  position: 'absolute',
                  left,
                  top: c.box.y,
                  width: c.box.w,
                  height: PILL_H,
                  display: 'flex',
                  alignItems: 'center',
                  gap: 8,
                  padding: '0 10px 0 6px',
                  borderRadius: 6,
                  fontSize: 12.5,
                  background: token.colorBgContainer,
                  border: `1px ${c.peer?.kind === 'discovered' ? 'dashed' : 'solid'} ${tone}`,
                  boxShadow: 'var(--sh-card)',
                }}
              >
                <IsoDeviceBadge
                  kind={c.deviceKind}
                  accent={tone}
                  dashed={c.peer?.kind === 'discovered'}
                  size={30}
                  label={deviceLabel(c.deviceKind, locale)}
                />
                <span
                  className={c.peer?.kind === 'asset' || internet ? undefined : 'mono'}
                  style={{ flex: 1, minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', fontWeight: internet ? 600 : 500 }}
                  title={internet ? t('mapLegendInternet') : c.peer?.device ? `${c.label}\n${deviceText(c.peer.device, t)}` : c.label}
                >
                  {internet ? t('mapLegendInternet') : c.peer?.device?.name ? `${c.label} · ${c.peer.device.name}` : c.label}
                </span>
              </div>
            )
          }

          const asset = c.rows[0]
          const tone = zoneColor(asset.zone.kind)
          return (
            <div
              key={c.id}
              style={{
                position: 'absolute',
                left,
                top: c.box.y,
                width: CARD_W,
                height: c.box.h,
                borderRadius: 8,
                overflow: 'hidden',
                background: token.colorBgContainer,
                border: `1px solid ${token.colorBorder}`,
                boxShadow: 'var(--sh-card)',
                borderTop: `2.5px solid ${tone}`,
              }}
            >
              <div
                style={{
                  height: HEAD_H - 3,
                  padding: '6px 10px 6px 8px',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 8,
                  borderBottom: `1px solid ${token.colorBorderSecondary}`,
                }}
                onMouseEnter={() => setHover(c.id)}
                onMouseLeave={() => setHover(null)}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0, flex: 1 }}>
                  <IsoDeviceBadge
                    kind={c.deviceKind}
                    accent={tone}
                    size={34}
                    label={deviceLabel(c.deviceKind, locale)}
                  />
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <Link
                      to={`/assets/${c.id}`}
                      style={{
                        display: 'block',
                        fontWeight: 600,
                        fontSize: 13,
                        lineHeight: 1.3,
                        overflowWrap: 'anywhere',
                      }}
                    >
                      {c.label}
                    </Link>
                    <Typography.Text
                      type="secondary"
                      style={{ display: 'block', fontSize: 11, lineHeight: 1.3, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
                    >
                      {deviceLabel(c.deviceKind, locale)}
                    </Typography.Text>
                  </div>
                </div>
                <CritTag value={asset.criticality} />
              </div>

              {c.rows.map(e => {
                const key = `${e.assetId}>${e.proto}/${e.port}`
                const unknown = !e.service.name
                const svcKind = deviceKindForExposedService(e)
                const svcColor = riskColor(e.service.risk)
                return (
                  <div
                    key={key}
                    role="button"
                    tabIndex={0}
                    onClick={() => onPick(e)}
                    onKeyDown={ev => ev.key === 'Enter' && onPick(e)}
                    onMouseEnter={() => setHover(key)}
                    onMouseLeave={() => setHover(null)}
                    style={{
                      height: ROW_H,
                      display: 'flex',
                      alignItems: 'center',
                      gap: 6,
                      padding: '0 10px',
                      cursor: 'pointer',
                      fontSize: 12,
                      background: hover === key ? token.colorFillTertiary : undefined,
                      borderLeft: `2.5px solid ${svcColor}`,
                    }}
                  >
                    <Tooltip title={deviceLabel(svcKind, locale)}>
                      <svg
                        viewBox="-38 -48 76 68"
                        width={20}
                        height={18}
                        aria-hidden="true"
                        style={{ flexShrink: 0, overflow: 'visible' }}
                      >
                        <IsoDevice kind={svcKind} scale={0.92} accent={svcColor} />
                      </svg>
                    </Tooltip>
                    <span className="mono" style={{ width: 66, flexShrink: 0 }}>{e.proto}/{e.port}</span>
                    <span title={e.service.name || e.process} style={{ flex: 1, minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', color: unknown ? token.colorWarning : undefined }}>
                      {unknown ? <><QuestionCircleOutlined /> {e.process || t('serviceUnknown')}</> : e.service.name}
                    </span>
                    {e.note && (
                      <Tooltip title={`${t(SOURCE_KEY[e.note.source])}: ${e.note.note}`}>
                        <Tag aria-label={t(SOURCE_KEY[e.note.source])} style={{ marginInlineEnd: 0, fontSize: 11, paddingInline: 5 }} variant="filled" color={e.note.source === 'ai' ? 'purple' : 'cyan'}
                          icon={e.note.source === 'ai' ? <RobotOutlined /> : <UserOutlined />} />
                      </Tooltip>
                    )}
                    <Tag style={{ marginInlineEnd: 0, fontSize: 11 }} variant="filled" color={e.service.risk === 'high' ? 'orange' : e.service.risk === 'medium' ? 'gold' : 'blue'}>
                      {t(RISK_KEY[e.service.risk])}
                    </Tag>
                  </div>
                )
              })}
            </div>
          )
        })}
      </div>
    </div>
  )
}
