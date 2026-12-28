import { deviceText } from './DeviceInfo'
import { CompressOutlined, ZoomInOutlined, ZoomOutOutlined } from '@ant-design/icons'
import { Button, Space, Tooltip, theme } from 'antd'
import { forceCollide, forceLink, forceManyBody, forceSimulation, forceX, forceY, type SimulationNodeDatum } from 'd3-force'
import { useEffect, useId, useMemo, useRef, useState, type CSSProperties, type MouseEvent, type PointerEvent } from 'react'
import type { AssetMap, MapEdge, MapNode, ZoneKind } from '../api'
import { useTheme } from '../app/theme'
import { useI18n, type MsgKey } from '../i18n'
import { useZoneColor, zoneName } from './AssetProfile'
import { IsoDevice, isoGridLines } from './iso/IsoDevice'
import { deviceKindForMapNode, deviceLabel, type DeviceKind } from './iso/deviceKinds'

// 泳道：从左到右暴露程度递减，一眼看出哪些暴露在边界最外侧
const LANES: { kind: ZoneKind | 'wan'; key: MsgKey }[] = [
  { kind: 'wan', key: 'mapLegendInternet' },
  { kind: 'external', key: 'zoneExternal' },
  { kind: 'dmz', key: 'zoneDmz' },
  { kind: 'cloud', key: 'zoneCloud' },
  { kind: 'internal', key: 'zoneInternal' },
]

export type EdgeKind = 'ns' | 'annotated' | 'ew'

type SimNode = SimulationNodeDatum & {
  node: MapNode
  deviceKind: DeviceKind
  padScale: number
  deviceScale: number
  px: number
  py: number
  lane: number
}

type SimLink = { source: SimNode; target: SimNode; edge: MapEdge; kind: EdgeKind }
type Lane = { kind: ZoneKind | 'wan'; key: MsgKey; x: number; w: number; count: number }

export type Selection = { node: MapNode } | { edge: MapEdge; from: MapNode; to: MapNode } | null

const KNOWN_LANE_KINDS = new Set<string>(LANES.map(l => l.kind))

function laneKind(n: MapNode): ZoneKind | 'wan' {
  if (n.kind === 'internet') return 'wan'
  const k = n.zone?.kind
  return k && KNOWN_LANE_KINDS.has(k) ? k : 'internal'
}

export function classifyMapEdge(a: MapNode, b: MapNode, edge: MapEdge): EdgeKind {
  if (a.kind === 'internet' || b.kind === 'internet' || a.zone.kind === 'external' || b.zone.kind === 'external') {
    return 'ns'
  }
  if (edge.note) return 'annotated'
  return 'ew'
}

function nodeScales(n: MapNode): { padScale: number; deviceScale: number } {
  if (n.kind === 'internet') return { padScale: 1.08, deviceScale: 0.94 }
  if (n.kind === 'asset') {
    const c = Math.min(5, Math.max(1, n.criticality ?? 2))
    return { padScale: 0.84 + c * 0.068, deviceScale: 0.82 + c * 0.04 }
  }
  if (n.kind === 'managed') return { padScale: 0.86, deviceScale: 0.78 }
  return { padScale: 0.8, deviceScale: 0.72 }
}

function clipText(s: string, max: number) {
  let w = 0
  for (let i = 0; i < s.length; i++) {
    w += s.charCodeAt(i) > 0x2e80 ? 2 : 1
    if (w > max) return s.slice(0, i) + '…'
  }
  return s
}

function bounds(nodes: SimNode[], lanes: Lane[]) {
  if (!nodes.length) return { x: 0, y: 0, w: 1, h: 1 }
  const xs = nodes.map(n => n.x!)
  const ys = nodes.map(n => n.y!)
  const laneMinX = lanes.length ? Math.min(...lanes.map(l => l.x - l.w / 2)) : Math.min(...xs) - 110
  const laneMaxX = lanes.length ? Math.max(...lanes.map(l => l.x + l.w / 2)) : Math.max(...xs) + 110
  const x = Math.min(laneMinX - 24, Math.min(...xs) - 110)
  const y = Math.min(...ys) - 126
  const maxX = Math.max(laneMaxX + 24, Math.max(...xs) + 110)
  const maxY = Math.max(...ys) + 92
  return { x, y, w: maxX - x, h: maxY - y }
}

type IsoSide = 'u+' | 'u-' | 'v+' | 'v-'
type IsoPoint = { u: number; v: number }
type Pt = { x: number; y: number }

// 与 isoGridLines 完全一致的 30° 等轴坐标轴单位（x / y = √3）
const ISO_X = 56
const ISO_Y = 56 / Math.sqrt(3)
const ISO_SIDES: IsoSide[] = ['u+', 'u-', 'v+', 'v-']
const ISO_DIR: Record<IsoSide, IsoPoint> = {
  'u+': { u: 1, v: 0 },
  'u-': { u: -1, v: 0 },
  'v+': { u: 0, v: 1 },
  'v-': { u: 0, v: -1 },
}

function toIso(p: Pt): IsoPoint {
  const rx = p.x / ISO_X
  const ry = p.y / ISO_Y
  return { u: (rx + ry) / 2, v: (ry - rx) / 2 }
}

function fromIso(p: IsoPoint): Pt {
  return { x: (p.u - p.v) * ISO_X, y: (p.u + p.v) * ISO_Y }
}

function isoPort(node: SimNode, side: IsoSide, extraScreen = 0, tangentShift = 0): IsoPoint {
  const c = toIso({ x: node.x!, y: node.y! })
  // 等轴菱形底座四个边中点在 (u, v) 空间恰好距离中心 h = px / (2 * ISO_X)
  const h = node.px / (2 * ISO_X) + extraScreen / (2 * ISO_Y)
  const d = ISO_DIR[side]
  // 同一端口多条连线沿底座边线切向错开，避免起终点堆叠
  const alongU = d.u !== 0
  return {
    u: c.u + d.u * h + (alongU ? 0 : tangentShift),
    v: c.v + d.v * h + (alongU ? tangentShift : 0),
  }
}

function simplifyIso(pts: IsoPoint[]): IsoPoint[] {
  const out: IsoPoint[] = []
  const eps = 1e-4
  for (const p of pts) {
    const prev = out[out.length - 1]
    if (prev && Math.abs(prev.u - p.u) < eps && Math.abs(prev.v - p.v) < eps) continue
    const before = out[out.length - 2]
    if (
      before &&
      prev &&
      ((Math.abs(before.u - prev.u) < eps && Math.abs(prev.u - p.u) < eps) ||
        (Math.abs(before.v - prev.v) < eps && Math.abs(prev.v - p.v) < eps))
    ) {
      out.pop()
    }
    out.push(p)
  }
  return out
}

function segIntersectsBox(a: Pt, b: Pt, x0: number, y0: number, x1: number, y1: number): boolean {
  let t0 = 0
  let t1 = 1
  const dx = b.x - a.x
  const dy = b.y - a.y
  const checks: [number, number][] = [
    [-dx, a.x - x0],
    [dx, x1 - a.x],
    [-dy, a.y - y0],
    [dy, y1 - a.y],
  ]
  for (const [p, q] of checks) {
    if (Math.abs(p) < 1e-6) {
      if (q < 0) return false
    } else {
      const r = q / p
      if (p < 0) {
        if (r > t1) return false
        if (r > t0) t0 = r
      } else {
        if (r < t0) return false
        if (r < t1) t1 = r
      }
    }
  }
  return t0 <= t1
}

function segsCross(a: Pt, b: Pt, c: Pt, d: Pt): boolean {
  const cross = (o: Pt, p: Pt, q: Pt) => (p.x - o.x) * (q.y - o.y) - (p.y - o.y) * (q.x - o.x)
  const d1 = cross(a, b, c)
  const d2 = cross(a, b, d)
  const d3 = cross(c, d, a)
  const d4 = cross(c, d, b)
  return ((d1 > 1e-3 && d2 < -1e-3) || (d1 < -1e-3 && d2 > 1e-3)) &&
    ((d3 > 1e-3 && d4 < -1e-3) || (d3 < -1e-3 && d4 > 1e-3))
}

// 严格沿 30° 等轴矩形 u / v 轴向的直折线，仅在折角处做 4.5px 微圆角（参考 FireBreak roundedPath），保持直线感同时避免生硬尖刺
function isoPolylinePath(isoPoints: IsoPoint[], cornerRadius = 4.5): string {
  const pts = isoPoints.map(fromIso)
  const f = (n: number) => Math.round(n * 10) / 10
  if (pts.length < 3) {
    return pts.map((p, i) => `${i === 0 ? 'M' : 'L'}${f(p.x)},${f(p.y)}`).join(' ')
  }
  let d = `M${f(pts[0].x)},${f(pts[0].y)}`
  for (let i = 1; i < pts.length - 1; i++) {
    const prev = pts[i - 1]
    const curr = pts[i]
    const next = pts[i + 1]
    const lin = Math.hypot(curr.x - prev.x, curr.y - prev.y)
    const lout = Math.hypot(next.x - curr.x, next.y - curr.y)
    const r = Math.min(cornerRadius, lin * 0.38, lout * 0.38)
    if (r < 0.8) {
      d += ` L${f(curr.x)},${f(curr.y)}`
      continue
    }
    const ax = curr.x - ((curr.x - prev.x) / lin) * r
    const ay = curr.y - ((curr.y - prev.y) / lin) * r
    const bx = curr.x + ((next.x - curr.x) / lout) * r
    const by = curr.y + ((next.y - curr.y) / lout) * r
    // 用短切角直线段（M/L）过渡折角，不产生大弧度曲线同时柔化尖角
    d += ` L${f(ax)},${f(ay)} L${f(bx)},${f(by)}`
  }
  const last = pts[pts.length - 1]
  return `${d} L${f(last.x)},${f(last.y)}`
}

// 检测同轴重合线段并将平行线沿正交等轴方向推开交错排布（参考 FireBreak laneOffsets）
function separateParallelLanes(routes: IsoPoint[][]): IsoPoint[][] {
  type SegRef = { routeIdx: number; segIdx: number; axis: 'u' | 'v'; coord: number; min: number; max: number }
  const segs: SegRef[] = []
  routes.forEach((pts, routeIdx) => {
    for (let i = 1; i < pts.length; i++) {
      const a = pts[i - 1]
      const b = pts[i]
      if (Math.abs(a.v - b.v) < 0.02 && Math.abs(a.u - b.u) > 0.05) {
        segs.push({ routeIdx, segIdx: i - 1, axis: 'u', coord: (a.v + b.v) / 2, min: Math.min(a.u, b.u), max: Math.max(a.u, b.u) })
      } else if (Math.abs(a.u - b.u) < 0.02 && Math.abs(a.v - b.v) > 0.05) {
        segs.push({ routeIdx, segIdx: i - 1, axis: 'v', coord: (a.u + b.u) / 2, min: Math.min(a.v, b.v), max: Math.max(a.v, b.v) })
      }
    }
  })

  // 计算每条中间线段（不移动起止端口，仅推移中间通道）需要让出的正交偏移量
  const laneGap = 0.14
  const segShift = new Map<string, number>()
  const visited = new Set<number>()
  for (let i = 0; i < segs.length; i++) {
    if (visited.has(i)) continue
    const base = segs[i]
    const cluster = [i]
    visited.add(i)
    for (let j = i + 1; j < segs.length; j++) {
      if (visited.has(j)) continue
      const other = segs[j]
      if (other.axis !== base.axis) continue
      if (Math.abs(other.coord - base.coord) > 0.13) continue
      if (Math.min(base.max, other.max) - Math.max(base.min, other.min) > 0.08) {
        cluster.push(j)
        visited.add(j)
      }
    }
    if (cluster.length > 1) {
      cluster.sort((a, b) => segs[a].routeIdx - segs[b].routeIdx)
      cluster.forEach((idx, rank) => {
        const s = segs[idx]
        const delta = (rank - (cluster.length - 1) / 2) * laneGap
        segShift.set(`${s.routeIdx}:${s.segIdx}`, delta)
      })
    }
  }

  return routes.map((pts, rIdx) => {
    if (pts.length <= 2) return pts
    const shifted = pts.map(p => ({ ...p }))
    for (let sIdx = 0; sIdx < pts.length - 1; sIdx++) {
      const delta = segShift.get(`${rIdx}:${sIdx}`)
      if (!delta) continue
      // 首尾端口保持锚定，仅对非端点折点应用平行通道错位
      const a = pts[sIdx]
      const b = pts[sIdx + 1]
      const alongU = Math.abs(a.v - b.v) < 0.02
      if (sIdx > 0) {
        if (alongU) shifted[sIdx].v += delta
        else shifted[sIdx].u += delta
      }
      if (sIdx + 1 < pts.length - 1) {
        if (alongU) shifted[sIdx + 1].v += delta
        else shifted[sIdx + 1].u += delta
      }
    }
    return simplifyIso(shifted)
  })
}

// 为整张拓扑图规划不重叠、避让节点底座/机身/标签并适当交错的等轴直折线路径
function routeIsoLinks(nodes: SimNode[], links: SimLink[]): string[] {
  const bodyObstacles = nodes.map(n => ({
    id: n.node.id,
    x0: n.x! - n.px * 0.84,
    y0: n.y! - 48 * n.deviceScale,
    x1: n.x! + n.px * 0.84,
    y1: n.y! + n.py * 0.9,
  }))
  const labelObstacles = nodes.map(n => ({
    id: n.node.id,
    x0: n.x! - 58,
    y0: n.y! + n.py + 5,
    x1: n.x! + 58,
    y1: n.y! + n.py + 35,
  }))

  const portUse = new Map<string, number>()
  const placedScreenSegs: { a: Pt; b: Pt; src: string; dst: string }[] = []
  const placedIsoSegs: { axis: 'u' | 'v'; coord: number; min: number; max: number }[] = []

  // 短边优先布线，确保相邻节点保持最干净的直连或单折
  const order = links
    .map((l, idx) => ({
      idx,
      dist: Math.hypot(l.target.x! - l.source.x!, l.target.y! - l.source.y!),
    }))
    .sort((a, b) => a.dist - b.dist || a.idx - b.idx)

  const chosenRoutes = new Array<IsoPoint[]>(links.length)

  for (const { idx } of order) {
    const { source, target } = links[idx]
    let bestPts: IsoPoint[] | null = null
    let bestPorts: [IsoSide, IsoSide] = ['u+', 'u-']
    let bestCost = Infinity

    for (const fs of ISO_SIDES) {
      const fd = ISO_DIR[fs]
      const fKey = `${source.node.id}|${fs}`
      const fUsed = portUse.get(fKey) ?? 0
      // 同一端口多条边沿底座边线切向错开 ±0.12 iso 单位，并逐级延长外伸引导段
      const fTangent = fUsed === 0 ? 0 : (fUsed % 2 === 1 ? 1 : -1) * Math.ceil(fUsed / 2) * 0.13
      const fLead = 0.26 + Math.min(fUsed, 3) * 0.14
      const start = isoPort(source, fs, 0, fTangent)
      const p1: IsoPoint = { u: start.u + fd.u * fLead, v: start.v + fd.v * fLead }

      for (const ts of ISO_SIDES) {
        const td = ISO_DIR[ts]
        const tKey = `${target.node.id}|${ts}`
        const tUsed = portUse.get(tKey) ?? 0
        const tTangent = tUsed === 0 ? 0 : (tUsed % 2 === 1 ? 1 : -1) * Math.ceil(tUsed / 2) * 0.13
        const tLead = 0.26 + Math.min(tUsed, 3) * 0.14
        // 终点外退 4px 令箭头尖端精准落于等轴底座端口边线
        const end = isoPort(target, ts, 4, tTangent)
        const p2: IsoPoint = { u: end.u + td.u * tLead, v: end.v + td.v * tLead }

        // 生成沿等轴 u / v 方向的多通道候选折线（L 形 + 5 档交错 Z 形走廊）
        const candidates: IsoPoint[][] = [
          simplifyIso([start, p1, { u: p2.u, v: p1.v }, p2, end]),
          simplifyIso([start, p1, { u: p1.u, v: p2.v }, p2, end]),
        ]
        for (const offset of [0, -0.32, 0.32, -0.62, 0.62]) {
          const um = (p1.u + p2.u) / 2 + offset
          const vm = (p1.v + p2.v) / 2 + offset
          candidates.push(simplifyIso([start, p1, { u: um, v: p1.v }, { u: um, v: p2.v }, p2, end]))
          candidates.push(simplifyIso([start, p1, { u: p1.u, v: vm }, { u: p2.u, v: vm }, p2, end]))
        }

        if (Math.abs(start.u - end.u) < 0.06 || Math.abs(start.v - end.v) < 0.06) {
          candidates.unshift(simplifyIso([start, end]))
        }

        for (const cand of candidates) {
          if (cand.length < 2) continue
          let len = 0
          let bodyHits = 0
          let labelHits = 0
          let overlapLen = 0
          let crossings = 0
          let backtrack = 0

          for (let i = 1; i < cand.length; i++) {
            const a = cand[i - 1]
            const b = cand[i]
            const segLen = Math.abs(b.u - a.u) + Math.abs(b.v - a.v)
            len += segLen
            const sa = fromIso(a)
            const sb = fromIso(b)

            if (i === 1) {
              const dot = (b.u - a.u) * fd.u + (b.v - a.v) * fd.v
              if (dot < -1e-4) backtrack += 14
            }
            if (i === cand.length - 1) {
              const dot = (a.u - b.u) * td.u + (a.v - b.v) * td.v
              if (dot < -1e-4) backtrack += 14
            }

            for (const ob of bodyObstacles) {
              if (ob.id === source.node.id || ob.id === target.node.id) continue
              if (segIntersectsBox(sa, sb, ob.x0, ob.y0, ob.x1, ob.y1)) bodyHits += 1
            }
            for (const lb of labelObstacles) {
              if (lb.id === source.node.id || lb.id === target.node.id) continue
              if (segIntersectsBox(sa, sb, lb.x0, lb.y0, lb.x1, lb.y1)) labelHits += 1
            }

            // 检测同轴重合与贴近冲突，强力惩罚线段重叠
            const alongU = Math.abs(a.v - b.v) < 0.02
            const axis: 'u' | 'v' = alongU ? 'u' : 'v'
            const coord = alongU ? (a.v + b.v) / 2 : (a.u + b.u) / 2
            const sMin = alongU ? Math.min(a.u, b.u) : Math.min(a.v, b.v)
            const sMax = alongU ? Math.max(a.u, b.u) : Math.max(a.v, b.v)
            for (const ps of placedIsoSegs) {
              if (ps.axis !== axis) continue
              if (Math.abs(ps.coord - coord) < 0.14) {
                const ov = Math.min(sMax, ps.max) - Math.max(sMin, ps.min)
                if (ov > 0.04) overlapLen += ov + 0.5
              }
            }

            for (const prevSeg of placedScreenSegs) {
              if (
                prevSeg.src === source.node.id ||
                prevSeg.dst === target.node.id ||
                prevSeg.src === target.node.id ||
                prevSeg.dst === source.node.id
              ) {
                continue
              }
              if (segsCross(sa, sb, prevSeg.a, prevSeg.b)) crossings += 1
            }
          }

          const turns = Math.max(0, cand.length - 2)
          const cost =
            len * 1.2 +
            turns * 0.7 +
            bodyHits * 42 +
            labelHits * 10 +
            overlapLen * 11 +
            crossings * 4.5 +
            (fUsed + tUsed) * 2.2 +
            backtrack
          if (cost < bestCost) {
            bestCost = cost
            bestPts = cand
            bestPorts = [fs, ts]
          }
        }
      }
    }

    const chosen = bestPts ?? [isoPort(source, 'u+'), isoPort(target, 'u-')]
    portUse.set(`${source.node.id}|${bestPorts[0]}`, (portUse.get(`${source.node.id}|${bestPorts[0]}`) ?? 0) + 1)
    portUse.set(`${target.node.id}|${bestPorts[1]}`, (portUse.get(`${target.node.id}|${bestPorts[1]}`) ?? 0) + 1)
    for (let i = 1; i < chosen.length; i++) {
      const a = chosen[i - 1]
      const b = chosen[i]
      placedScreenSegs.push({ a: fromIso(a), b: fromIso(b), src: source.node.id, dst: target.node.id })
      const alongU = Math.abs(a.v - b.v) < 0.02
      placedIsoSegs.push({
        axis: alongU ? 'u' : 'v',
        coord: alongU ? (a.v + b.v) / 2 : (a.u + b.u) / 2,
        min: alongU ? Math.min(a.u, b.u) : Math.min(a.v, b.v),
        max: alongU ? Math.max(a.u, b.u) : Math.max(a.v, b.v),
      })
    }
    chosenRoutes[idx] = chosen
  }

  return separateParallelLanes(chosenRoutes).map(pts => isoPolylinePath(pts, 4.5))
}

// 避障布线每条边都要和全部节点、已布线段逐一比对，开销约随 边数 ×（节点数 + 边数）增长；
// 超过预算的大图退回简单弧线，避免主线程卡死（40 节点 / 60 边约在预算边界）
const ROUTE_BUDGET = 6000

// 简单有向弧线（改版前的画法）：不做避障，终点收在目标底座边外，箭头不被盖住
function curveLink(a: SimNode, b: SimNode): string {
  const dx = b.x! - a.x!
  const dy = b.y! - a.y!
  const d = Math.hypot(dx, dy) || 1
  const bend = Math.min(80, d * 0.18)
  const cx = (a.x! + b.x!) / 2 - (dy / d) * bend
  const cy = (a.y! + b.y!) / 2 + (dx / d) * bend
  const ex = b.x! - cx
  const ey = b.y! - cy
  const el = Math.hypot(ex, ey) || 1
  const r = b.px * 0.6 + 4
  const f = (n: number) => Math.round(n * 10) / 10
  return `M${f(a.x!)},${f(a.y!)} Q${f(cx)},${f(cy)} ${f(b.x! - (ex / el) * r)},${f(b.y! - (ey / el) * r)}`
}

// 由 id 得到稳定的 [-0.5, 0.5) 抖动：同一份数据每次布局一致，刷新时节点不跳
function jitter(id: string, salt: number) {
  let h = salt
  for (let i = 0; i < id.length; i++) h = Math.imul(h ^ id.charCodeAt(i), 2654435761)
  return ((h >>> 0) % 1000) / 1000 - 0.5
}

// 静态布局：一次跑完模拟再渲染，等轴底座精确采用 √3 比例并与 30° 网格及直折线同向
function layout(graph: AssetMap) {
  const lanes: Lane[] = []
  let x = 0
  for (const l of LANES) {
    const count = graph.nodes.filter(node => laneKind(node) === l.kind).length
    if (!count) continue
    const w = Math.max(256, 162 * Math.ceil(Math.sqrt(count)))
    lanes.push({ ...l, x: x + w / 2, w, count })
    x += w + 20
  }
  const laneIndex = new Map(lanes.map((l, i) => [l.kind, i]))
  const fallbackLane: Lane = lanes[0] ?? { kind: 'internal', key: 'zoneInternal', x: 128, w: 256, count: 0 }
  const nodes: SimNode[] = graph.nodes.map(node => {
    const lane = laneIndex.get(laneKind(node)) ?? 0
    const target = lanes[lane] ?? fallbackLane
    const { padScale, deviceScale } = nodeScales(node)
    const px = Math.round(42 * padScale * 10) / 10
    const py = Math.round((px / Math.sqrt(3)) * 10) / 10
    return {
      node,
      deviceKind: deviceKindForMapNode(node),
      padScale,
      deviceScale,
      px,
      py,
      lane,
      x: target.x + jitter(node.id, 1) * target.w * 0.58,
      y: jitter(node.id, 7) * 420,
    }
  })
  const byId = new Map(nodes.map(n => [n.node.id, n]))
  const links: SimLink[] = graph.edges.flatMap(edge => {
    const source = byId.get(edge.from)
    const target = byId.get(edge.to)
    return source && target ? [{ source, target, edge, kind: classifyMapEdge(source.node, target.node, edge) }] : []
  })
  const sim = forceSimulation(nodes)
    .force('link', forceLink<SimNode, SimLink>(links).distance(156).strength(0.16))
    .force('charge', forceManyBody<SimNode>().strength(n => -150 - n.px * 4))
    .force('x', forceX<SimNode>(n => (lanes[n.lane] ?? fallbackLane).x).strength(0.55))
    .force('y', forceY<SimNode>(0).strength(0.06))
    .force('collide', forceCollide<SimNode>(n => (n.node.kind === 'asset' || n.node.kind === 'internet' ? 76 : 62)).strength(1))
    .stop()
  for (let i = 0; i < 400; i++) sim.tick()
  for (const n of nodes) {
    const l = lanes[n.lane] ?? fallbackLane
    const pad = Math.min(n.px + 34, l.w / 2)
    n.x = Math.min(l.x + l.w / 2 - pad, Math.max(l.x - l.w / 2 + pad, n.x ?? l.x))
  }
  const linkPaths =
    links.length * (nodes.length + links.length) <= ROUTE_BUDGET
      ? routeIsoLinks(nodes, links)
      : links.map(l => curveLink(l.source, l.target))
  return { nodes, links, linkPaths, lanes, box: bounds(nodes, lanes) }
}

// 布局只取决于拓扑：节点 id、所在泳道与尺寸，边的端点；count / lastSeen 等刷新不触发重新布局
function topologyKey(graph: AssetMap): string {
  const nodes = graph.nodes.map(n => `${n.id}|${laneKind(n)}|${n.kind}|${n.criticality ?? ''}`)
  const edges = graph.edges.map(e => `${e.from}>${e.to}`)
  return `${nodes.join(',')}#${edges.join(',')}`
}

// 把复用的布局换上最新的节点与边数据，几何位置与连线路径保持不变
function withLatestData(geo: ReturnType<typeof layout>, graph: AssetMap) {
  const freshNodes = new Map(graph.nodes.map(n => [n.id, n]))
  const freshEdges = new Map(graph.edges.map(e => [`${e.from}>${e.to}`, e]))
  const nodes = geo.nodes.map(n => {
    const node = freshNodes.get(n.node.id) ?? n.node
    return { ...n, node, deviceKind: deviceKindForMapNode(node) }
  })
  const byId = new Map(nodes.map(n => [n.node.id, n]))
  const links = geo.links.map(l => {
    const source = byId.get(l.source.node.id)!
    const target = byId.get(l.target.node.id)!
    const edge = freshEdges.get(`${l.edge.from}>${l.edge.to}`) ?? l.edge
    return { source, target, edge, kind: classifyMapEdge(source.node, target.node, edge) }
  })
  return { ...geo, nodes, links }
}

export function AssetGraph({
  graph,
  search,
  selected,
  onSelect,
  height = 640,
}: {
  graph: AssetMap
  search: string
  selected: Selection
  onSelect: (s: Selection) => void
  height?: number
}) {
  const { t, locale } = useI18n()
  const { token } = theme.useToken()
  const { dark } = useTheme()
  const zoneColor = useZoneColor()
  const uid = useId().replace(/:/g, '')
  const glowId = `iso-glow-${uid}`
  const gridRevealId = `iso-reveal-${uid}`
  const gridMaskId = `iso-mask-${uid}`

  const box = useRef<HTMLDivElement>(null)
  const topology = useMemo(() => topologyKey(graph), [graph])
  const geo = useMemo(() => layout(graph), [topology]) // eslint-disable-line react-hooks/exhaustive-deps
  const { nodes, links, linkPaths, lanes, box: area } = useMemo(() => withLatestData(geo, graph), [geo, graph])
  const sortedNodes = useMemo(
    () => [...nodes].sort((a, b) => (a.y! - b.y!) || (a.x! - b.x!)),
    [nodes],
  )
  const gridPath = useMemo(
    () => isoGridLines(area.x - 160, area.x + area.w + 160, area.y - 120, area.y + area.h + 120, 56),
    [area],
  )

  const [view, setView] = useState({ k: 1, x: 0, y: 0 })
  const [hover, setHover] = useState<string | null>(null)
  const drag = useRef<{ x: number; y: number; vx: number; vy: number; moved: boolean } | null>(null)

  const fit = () => {
    const el = box.current
    if (!el || el.clientWidth <= 0 || height <= 0) return
    const k = Math.max(0.22, Math.min(el.clientWidth / area.w, height / area.h, 1.32))
    setView({ k, x: (el.clientWidth - area.w * k) / 2 - area.x * k, y: (height - area.h * k) / 2 - area.y * k })
  }
  useEffect(fit, [area, height]) // eslint-disable-line react-hooks/exhaustive-deps

  const zoomBy = (factor: number, cx?: number, cy?: number) => {
    const el = box.current
    const px = cx ?? (el ? el.clientWidth / 2 : 0)
    const py = cy ?? height / 2
    setView(v => {
      const k = Math.min(4, Math.max(0.22, v.k * factor))
      return { k, x: px - ((px - v.x) / v.k) * k, y: py - ((py - v.y) / v.k) * k }
    })
  }
  const zoomRef = useRef(zoomBy)
  zoomRef.current = zoomBy

  // 非被动滚轮缩放：阻止画布缩放时页面跟着滚动
  useEffect(() => {
    const el = box.current
    if (!el) return
    const handleWheel = (e: globalThis.WheelEvent) => {
      e.preventDefault()
      const rect = el.getBoundingClientRect()
      zoomRef.current(e.deltaY < 0 ? 1.12 : 1 / 1.12, e.clientX - rect.left, e.clientY - rect.top)
    }
    el.addEventListener('wheel', handleWheel, { passive: false })
    return () => el.removeEventListener('wheel', handleWheel)
  }, [])

  // 聚焦：悬停或选中的节点及其邻居保持高亮，其余淡出；搜索同理
  const focusId = hover ?? (selected && 'node' in selected ? selected.node.id : null)
  const neighbors = useMemo(() => {
    if (!focusId) return null
    const s = new Set([focusId])
    for (const l of links) {
      if (l.source.node.id === focusId) s.add(l.target.node.id)
      if (l.target.node.id === focusId) s.add(l.source.node.id)
    }
    return s
  }, [focusId, links])

  const q = search.trim().toLowerCase()
  const visible = (n: MapNode, kind: DeviceKind) =>
    (!neighbors || neighbors.has(n.id)) &&
    (!q ||
      n.label.toLowerCase().includes(q) ||
      (n.role ?? '').toLowerCase().includes(q) ||
      (n.device?.name ?? '').toLowerCase().includes(q) ||
      deviceLabel(kind, locale).toLowerCase().includes(q))

  const onPointerDown = (e: PointerEvent) => {
    drag.current = { x: e.clientX, y: e.clientY, vx: view.x, vy: view.y, moved: false }
  }
  const onPointerMove = (e: PointerEvent) => {
    const d = drag.current
    if (!d) return
    if (Math.abs(e.clientX - d.x) + Math.abs(e.clientY - d.y) > 3) d.moved = true
    if (d.moved) setView(v => ({ ...v, x: d.vx + e.clientX - d.x, y: d.vy + e.clientY - d.y }))
  }
  const onPointerUp = () => {
    if (drag.current && !drag.current.moved) onSelect(null)
    drag.current = null
  }
  const click = (s: Selection) => (e: MouseEvent) => {
    e.stopPropagation()
    if (!drag.current?.moved) onSelect(s)
  }

  const laneTop = area.y + 10
  const nsColor = token.colorError
  const annotatedColor = token.colorPrimary
  const ewColor = dark ? '#78909c' : '#5f7287'

  const linkStroke = (kind: EdgeKind, isSel: boolean) => {
    if (isSel) return token.colorPrimary
    if (kind === 'ns') return nsColor
    if (kind === 'annotated') return annotatedColor
    return ewColor
  }

  const presentEdgeKinds = useMemo(() => new Set(links.map(l => l.kind)), [links])

  return (
    <div>
      <div
        ref={box}
        className="iso-topology-stage"
        style={{ height, cursor: 'grab', touchAction: 'none' }}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerLeave={() => { drag.current = null }}
      >
        <div className="iso-stage-coord mono">
          OPENXDR / ASSET TOPOLOGY
          <span>ISO 30° · {nodes.length} NODES</span>
        </div>

        <svg width="100%" height={height} role="img" aria-label={t('navAssetMap')}>
          <defs>
            <radialGradient id={gridRevealId}>
              <stop offset="0%" stopColor="white" stopOpacity="0.82" />
              <stop offset="45%" stopColor="white" stopOpacity="0.38" />
              <stop offset="100%" stopColor="white" stopOpacity="0" />
            </radialGradient>
            <filter id={glowId} x="-80%" y="-80%" width="260%" height="260%">
              <feGaussianBlur stdDeviation="3.2" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
            {(
              [
                ['ns', nsColor],
                ['annotated', annotatedColor],
                ['ew', ewColor],
                ['sel', token.colorPrimary],
              ] as const
            ).map(([k, col]) => (
              <marker
                key={k}
                id={`iso-arrow-${uid}-${k}`}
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

          <g transform={`translate(${view.x},${view.y}) scale(${view.k})`}>
            {/* 区域色域泳道 */}
            {lanes.map(l => {
              const tone = l.kind === 'wan' ? token.colorError : zoneColor(l.kind)
              return (
                <g key={l.kind} pointerEvents="none">
                  <rect
                    x={l.x - l.w / 2}
                    y={laneTop}
                    width={l.w}
                    height={area.h - 16}
                    rx={8}
                    fill={tone}
                    fillOpacity={l.kind === 'wan' ? (dark ? 0.065 : 0.055) : (dark ? 0.055 : 0.048)}
                    stroke={tone}
                    strokeOpacity={dark ? 0.24 : 0.22}
                    strokeDasharray="4 4"
                  />
                  <text
                    x={l.x}
                    y={laneTop + 24}
                    textAnchor="middle"
                    fontSize={12.5}
                    fontWeight={600}
                    fill={tone}
                    letterSpacing={1}
                  >
                    {t(l.key)}
                  </text>
                  <text
                    x={l.x}
                    y={laneTop + 40}
                    textAnchor="middle"
                    fontSize={11}
                    fill={token.colorTextTertiary}
                  >
                    {t('isoLaneNodes', { n: l.count })}
                  </text>
                </g>
              )
            })}

            {/* 节点周围显影的 30° 等轴网格地面 */}
            <mask
              id={gridMaskId}
              maskUnits="userSpaceOnUse"
              x={area.x - 160}
              y={area.y - 120}
              width={area.w + 320}
              height={area.h + 240}
            >
              {nodes.map(n => (
                <ellipse
                  key={n.node.id}
                  cx={n.x}
                  cy={n.y}
                  rx={106}
                  ry={62}
                  fill={`url(#${gridRevealId})`}
                />
              ))}
            </mask>
            <path
              d={gridPath}
              mask={`url(#${gridMaskId})`}
              fill="none"
              stroke={dark ? 'rgba(168, 199, 250, 0.18)' : 'rgba(15, 23, 42, 0.12)'}
              strokeWidth={0.75}
              pointerEvents="none"
            />

            {/* 流量依赖连线（严格沿 30° 等轴矩形 u/v 轴向、错位分离通道、柔化线宽与虚实层次） */}
            {links.map(({ source, target, edge, kind }, idx) => {
              const on = visible(source.node, source.deviceKind) && visible(target.node, target.deviceKind)
              const isSel = !!selected && 'edge' in selected && selected.edge === edge
              const isFocusEdge =
                isSel ||
                (!!focusId && (source.node.id === focusId || target.node.id === focusId))
              const d = linkPaths[idx]
              const stroke = linkStroke(kind, isSel)
              // 纤细克制线宽（1.3~2.0px），避免粗硬实线压迫画面
              const width = Math.min(2.05, 1.25 + Math.log10(edge.count + 1) * 0.16) * (isSel ? 1.3 : 1)
              const isDiscovered = source.node.kind === 'discovered' || target.node.kind === 'discovered'
              const dashed = isDiscovered
                ? '2 3.5'
                : kind === 'ew'
                  ? '4.5 3.5'
                  : kind === 'ns'
                    ? '7 2.5'
                    : '8 2.5'
              return (
                <g key={`${edge.from}>${edge.to}`}>
                  <path
                    d={d}
                    fill="none"
                    stroke="var(--iso-stage-bg)"
                    strokeWidth={width + 3.2}
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    strokeOpacity={on ? 0.9 : 0}
                    pointerEvents="none"
                  />
                  <path
                    d={d}
                    fill="none"
                    stroke={stroke}
                    strokeWidth={width}
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    strokeDasharray={isSel ? undefined : dashed}
                    strokeOpacity={on ? (isFocusEdge ? 0.94 : kind === 'ew' ? 0.56 : 0.68) : 0.1}
                    markerEnd={`url(#iso-arrow-${uid}-${isSel ? 'sel' : kind})`}
                    style={{ cursor: 'pointer', transition: 'stroke-opacity 0.15s' }}
                    onClick={click({ edge, from: source.node, to: target.node })}
                  />
                  {on && isFocusEdge && (
                    <path
                      d={d}
                      className="iso-flow-trace"
                      stroke={stroke}
                      strokeWidth={Math.max(1.5, width * 0.9)}
                      strokeLinecap="round"
                      strokeLinejoin="round"
                      pathLength={100}
                    />
                  )}
                </g>
              )
            })}

            {/* 3D 等轴设备与等轴菱形底座（按 Y 轴从后往前画家算法排序） */}
            {sortedNodes.map(({ node, deviceKind, deviceScale, px, py, x, y }) => {
              const on = visible(node, deviceKind)
              const tone = node.kind === 'internet' ? token.colorError : zoneColor(node.zone.kind)
              const isSel = !!(selected && 'node' in selected && selected.node.id === node.id)
              const isCore = node.kind === 'asset' && (node.criticality ?? 0) >= 4
              const offline = node.kind === 'asset' && node.online === false
              const padPoints = `0,${-py} ${px},0 0,${py} ${-px},0`
              const outerPoints = `0,${-(py + 5)} ${px + 8},0 0,${py + 5} ${-(px + 8)},0`
              const primaryLabel = node.kind === 'internet' ? t('mapLegendInternet') : clipText(node.label, 24)
              const secondaryLabel =
                node.role ||
                (node.kind === 'asset' || node.kind === 'managed'
                  ? deviceLabel(deviceKind, locale)
                  : node.device?.name
                  ? node.device.name
                  : node.ports?.length
                    ? clipText(node.ports.slice(0, 2).join(' '), 20)
                    : '')

              return (
                <g
                  key={node.id}
                  className="iso-node-group"
                  transform={`translate(${x},${y})`}
                  opacity={on ? 1 : 0.16}
                  style={{ cursor: 'pointer', '--iso-accent': isSel ? token.colorPrimary : tone } as CSSProperties}
                  onClick={click({ node })}
                  onPointerEnter={() => setHover(node.id)}
                  onPointerLeave={() => setHover(null)}
                >
                  {/* 覆盖底座、3D 机箱与下方两行标签的点击热区 */}
                  <rect x={-64} y={-58} width={128} height={py + 96} fill="transparent" />

                  {/* 核心资产或选中态外圈等轴光晕 */}
                  {(isCore || isSel) && (
                    <polygon
                      points={outerPoints}
                      fill={isSel ? token.colorPrimary : tone}
                      fillOpacity={isSel ? 0.16 : 0.1}
                      stroke={isSel ? token.colorPrimary : tone}
                      strokeWidth={isSel ? 1.8 : 1.1}
                      strokeOpacity={isSel ? 0.85 : 0.45}
                      filter={`url(#${glowId})`}
                    />
                  )}

                  {/* 等轴菱形底座 */}
                  <polygon
                    className="iso-node-pad"
                    points={padPoints}
                    fill={tone}
                    fillOpacity={
                      node.kind === 'discovered'
                        ? 0.05
                        : node.kind === 'managed'
                          ? 0.08
                          : dark
                            ? 0.16
                            : 0.12
                    }
                    stroke={isSel ? token.colorPrimary : tone}
                    strokeWidth={isSel ? 2.2 : node.kind === 'asset' ? 1.35 : 1.2}
                    strokeOpacity={isSel ? 1 : node.kind === 'discovered' ? 0.65 : 0.72}
                    strokeDasharray={node.kind === 'discovered' ? '4 3' : undefined}
                  />

                  {/* 跨组纳管节点的内嵌双菱形框 */}
                  {node.kind === 'managed' && (
                    <polygon
                      points={`0,${-(py - 4)} ${px - 7},0 0,${py - 4} ${-(px - 7)},0`}
                      fill="none"
                      stroke={tone}
                      strokeWidth={0.8}
                      strokeOpacity={0.45}
                    />
                  )}

                  {/* 纳管节点四角等轴接线端子与在线状态灯 */}
                  {(node.kind === 'asset' || node.kind === 'internet') && (
                    <g opacity={0.65}>
                      {(
                        [
                          [-0.5, -0.5],
                          [0.5, -0.5],
                          [0.5, 0.5],
                          [-0.5, 0.5],
                        ] as const
                      ).map(([sx, sy], idx) => (
                        <circle
                          key={idx}
                          cx={sx * px}
                          cy={sy * py}
                          r={1.6}
                          fill={token.colorBgContainer}
                          stroke={isSel ? token.colorPrimary : tone}
                          strokeWidth={1.1}
                        />
                      ))}
                    </g>
                  )}

                  {/* 3D 等轴设备图标 */}
                  <IsoDevice
                    kind={deviceKind}
                    scale={deviceScale}
                    accent={isSel ? token.colorPrimary : tone}
                    className={offline ? 'is-offline' : node.kind === 'discovered' ? 'is-discovered' : ''}
                  />

                  {/* 纳管主机前端在线指示灯 */}
                  {node.kind === 'asset' && (
                    <circle
                      cx={px * 0.52}
                      cy={py * 0.48}
                      r={2.5}
                      fill={offline ? 'var(--dv-offline)' : token.colorSuccess}
                      stroke="var(--iso-stage-bg)"
                      strokeWidth={1.1}
                    />
                  )}

                  {/* 选中态前缘角标 */}
                  {isSel && (
                    <path
                      d={`M-11 ${py - 4} L0 ${py + 3} L11 ${py - 4}`}
                      fill="none"
                      stroke={token.colorPrimary}
                      strokeWidth={2.2}
                      strokeLinecap="round"
                    />
                  )}

                  {/* 节点主标题与角色副标题（带画布底色描边光晕，防止背景连线干扰阅读） */}
                  <text
                    y={py + 16}
                    textAnchor="middle"
                    fontSize={12}
                    fontWeight={node.kind === 'asset' || node.kind === 'internet' ? 600 : 500}
                    fill={node.kind === 'asset' || node.kind === 'internet' ? token.colorText : token.colorTextSecondary}
                    stroke="var(--iso-stage-bg)"
                    strokeWidth={3.5}
                    style={{ paintOrder: 'stroke' }}
                    className={node.kind === 'asset' || node.kind === 'internet' ? undefined : 'mono'}
                  >
                    {primaryLabel}
                  </text>
                  {secondaryLabel && (
                    <text
                      y={py + 31}
                      textAnchor="middle"
                      fontSize={11}
                      fill={isSel ? token.colorPrimary : token.colorTextTertiary}
                      stroke="var(--iso-stage-bg)"
                      strokeWidth={3}
                      style={{ paintOrder: 'stroke' }}
                    >
                      {clipText(secondaryLabel, 24)}
                    </text>
                  )}

                  <title>
                    {[
                      node.kind === 'internet' ? t('mapLegendInternet') : node.label,
                      `${deviceLabel(deviceKind, locale)}${node.role && node.role !== deviceLabel(deviceKind, locale) ? ` · ${node.role}` : ''}`,
                      node.device ? deviceText(node.device, t) : null,
                      node.kind !== 'internet' ? zoneName(node.zone, t) : null,
                      node.ports?.join(' '),
                    ]
                      .filter(Boolean)
                      .join('\n')}
                  </title>
                </g>
              )
            })}
          </g>
        </svg>

        <Space.Compact
          size="small"
          style={{ position: 'absolute', right: 14, top: 12, zIndex: 3 }}
          onPointerDown={e => e.stopPropagation()}
        >
          <Tooltip title={t('zoomIn')}>
            <Button size="small" icon={<ZoomInOutlined />} onClick={() => zoomBy(1.2)} />
          </Tooltip>
          <Tooltip title={t('zoomOut')}>
            <Button size="small" icon={<ZoomOutOutlined />} onClick={() => zoomBy(1 / 1.2)} />
          </Tooltip>
          <Tooltip title={t('mapFit')}>
            <Button size="small" icon={<CompressOutlined />} onClick={fit} />
          </Tooltip>
        </Space.Compact>
      </div>

      {/* 底栏：南北向 / 东西向流量方向说明与当前出现的连线图例（对标 firebreak 拓扑底栏） */}
      <div className="iso-stage-footer">
        <div className="iso-traffic-items">
          <span className="iso-traffic-tag is-ns">
            <b>N/S</b>
            <strong style={{ color: token.colorText }}>{t('isoTrafficNS')}</strong>
            <span>{t('isoTrafficNSDesc')}</span>
          </span>
          <span className="iso-traffic-tag">
            <b>E/W</b>
            <strong style={{ color: token.colorText }}>{t('isoTrafficEW')}</strong>
            <span>{t('isoTrafficEWDesc')}</span>
          </span>
        </div>
        <div className="iso-line-keys">
          {presentEdgeKinds.has('ns') && (
            <span className="iso-line-key">
              <svg width="24" height="10" viewBox="0 0 24 10" aria-hidden="true">
                <line x1="1" y1="5" x2="23" y2="5" stroke={nsColor} strokeWidth="1.6" strokeDasharray="7 2.5" strokeLinecap="round" />
              </svg>
              {t('isoLinkNS')}
            </span>
          )}
          {presentEdgeKinds.has('annotated') && (
            <span className="iso-line-key">
              <svg width="24" height="10" viewBox="0 0 24 10" aria-hidden="true">
                <line x1="1" y1="5" x2="23" y2="5" stroke={annotatedColor} strokeWidth="1.6" strokeDasharray="8 2.5" strokeLinecap="round" />
              </svg>
              {t('isoLinkAnnotated')}
            </span>
          )}
          {presentEdgeKinds.has('ew') && (
            <span className="iso-line-key">
              <svg width="24" height="10" viewBox="0 0 24 10" aria-hidden="true">
                <line x1="1" y1="5" x2="23" y2="5" stroke={ewColor} strokeWidth="1.5" strokeDasharray="4.5 3.5" strokeLinecap="round" />
              </svg>
              {t('isoLinkEW')}
            </span>
          )}
          <span className="iso-line-key">{t('mapLegendSize')}</span>
        </div>
      </div>
    </div>
  )
}
