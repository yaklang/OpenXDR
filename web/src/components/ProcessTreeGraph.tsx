import {
  AlertOutlined, CloseOutlined, CodeOutlined, CompressOutlined, ExpandOutlined,
  ReloadOutlined, SearchOutlined, StopOutlined, ZoomInOutlined, ZoomOutOutlined,
} from '@ant-design/icons'
import { useQueryClient } from '@tanstack/react-query'
import {
  Alert, App, Button, Collapse, Drawer, Empty, Flex, Modal, Popconfirm, Space,
  Table, Tag, Tooltip, Typography, theme,
} from 'antd'
import { useEffect, useMemo, useRef, useState } from 'react'
import { Link } from 'react-router'
import {
  issueCommand, type ProcessTreeEdge, type ProcessTreeNode, type ProcessTreeResponse,
} from '../api'
import { useI18n } from '../i18n'
import { errText, fmtTime, SeverityTag } from './format'

const NODE_W = 236
const NODE_H = 70
const COL_GAP = 108
const ROW_GAP = 24
const PAD_X = 32
const PAD_Y = 28
const MIN_FIT = 0.35
const MONO = 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace'

function clip(s: string, max: number) {
  let w = 0
  for (let i = 0; i < s.length; i++) {
    w += s.charCodeAt(i) > 0x2e80 ? 2 : 1
    if (w > max) return s.slice(0, i) + '…'
  }
  return s
}

function formatDelta(ms: number | undefined): string {
  if (ms == null || ms < 0) return ''
  if (ms < 1000) return `${ms} ms`
  if (ms < 60_000) return `${(ms / 1000).toFixed(ms < 10_000 ? 1 : 0)} s`
  if (ms < 3_600_000) return `${Math.round(ms / 60_000)} min`
  if (ms < 86_400_000) return `${(ms / 3_600_000).toFixed(ms < 36_000_000 ? 1 : 0)} h`
  return `${Math.round(ms / 86_400_000)} d`
}

interface LayoutResult {
  pos: Map<string, { x: number; y: number }>
  width: number
  height: number
}

// 水平层次树布局：从根节点（最早祖先）向左到右展开，叶子均分纵轴、父节点居中对齐子节点，无重叠。
function computeTreeLayout(nodes: ProcessTreeNode[], edges: ProcessTreeEdge[]): LayoutResult {
  const byId = new Map(nodes.map(n => [n.id, n]))
  const children = new Map<string, string[]>()
  const hasParent = new Set<string>()
  for (const e of edges) {
    if (!byId.has(e.from) || !byId.has(e.to) || e.from === e.to) continue
    hasParent.add(e.to)
    const list = children.get(e.from) ?? []
    list.push(e.to)
    children.set(e.from, list)
  }
  // 服务端时间是 RFC3339Nano（去掉末尾的 0），按字符串比较整秒会排到同秒的小数秒之后；没有启动时间的排最前
  const startOf = (id: string) => {
    const s = byId.get(id)!.startedAt
    return s ? Date.parse(s) : -Infinity
  }
  const sortIds = (ids: string[]) =>
    ids.sort((a, b) => {
      const ta = startOf(a)
      const tb = startOf(b)
      if (ta !== tb) return ta < tb ? -1 : 1
      return a.localeCompare(b)
    })
  for (const list of children.values()) sortIds(list)

  const roots = sortIds(nodes.filter(n => !hasParent.has(n.id)).map(n => n.id))
  const pos = new Map<string, { x: number; y: number }>()
  const visited = new Set<string>()
  let leafIndex = 0
  let maxDepth = 0

  const place = (id: string, depth: number): number => {
    visited.add(id)
    if (depth > maxDepth) maxDepth = depth
    const kids = (children.get(id) ?? []).filter(k => !visited.has(k))
    let y: number
    if (kids.length === 0) {
      y = PAD_Y + leafIndex * (NODE_H + ROW_GAP)
      leafIndex++
    } else {
      const ys = kids.map(k => place(k, depth + 1))
      y = (ys[0] + ys[ys.length - 1]) / 2
    }
    pos.set(id, { x: PAD_X + depth * (NODE_W + COL_GAP), y })
    return y
  }

  for (const root of roots) {
    if (!visited.has(root)) place(root, 0)
  }
  for (const n of nodes) {
    if (!visited.has(n.id)) place(n.id, 0)
  }

  const width = PAD_X * 2 + (maxDepth + 1) * NODE_W + maxDepth * COL_GAP
  const height = Math.max(PAD_Y * 2 + Math.max(leafIndex, 1) * (NODE_H + ROW_GAP) - ROW_GAP, 260)
  return { pos, width, height }
}

// 计算选中节点的整条血缘路径（所有祖先 + 所有后代）
function lineageOf(id: string, edges: ProcessTreeEdge[]): Set<string> {
  const parentOf = new Map<string, string>()
  const childrenOf = new Map<string, string[]>()
  for (const e of edges) {
    parentOf.set(e.to, e.from)
    const list = childrenOf.get(e.from) ?? []
    list.push(e.to)
    childrenOf.set(e.from, list)
  }
  const set = new Set<string>([id])
  let cur = parentOf.get(id)
  while (cur && !set.has(cur)) {
    set.add(cur)
    cur = parentOf.get(cur)
  }
  const stack = [...(childrenOf.get(id) ?? [])]
  while (stack.length) {
    const next = stack.pop()!
    if (set.has(next)) continue
    set.add(next)
    for (const k of childrenOf.get(next) ?? []) stack.push(k)
  }
  return set
}

// 节点内部极简矢量图标：告警三角 / 容器方块 / 终端提示符
function NodeGlyph({ kind, color, x, y }: { kind: 'alert' | 'container' | 'process'; color: string; x: number; y: number }) {
  if (kind === 'alert') {
    return (
      <g transform={`translate(${x}, ${y})`}>
        <path d="M8 2.2 L14.4 13.4 H1.6 Z" fill="none" stroke={color} strokeWidth={1.6} strokeLinejoin="round" />
        <line x1={8} y1={6.2} x2={8} y2={9.6} stroke={color} strokeWidth={1.6} strokeLinecap="round" />
        <circle cx={8} cy={11.6} r={0.9} fill={color} />
      </g>
    )
  }
  if (kind === 'container') {
    return (
      <g transform={`translate(${x}, ${y})`}>
        <path d="M8 1.8 L13.8 5 L13.8 11 L8 14.2 L2.2 11 L2.2 5 Z" fill="none" stroke={color} strokeWidth={1.5} strokeLinejoin="round" />
        <path d="M2.2 5 L8 8.2 L13.8 5 M8 8.2 L8 14.2" fill="none" stroke={color} strokeWidth={1.3} strokeLinejoin="round" />
      </g>
    )
  }
  return (
    <g transform={`translate(${x}, ${y})`}>
      <rect x={1.8} y={2.5} width={12.4} height={11} rx={2.5} fill="none" stroke={color} strokeWidth={1.5} />
      <path d="M4.8 6.2 L7.2 8.1 L4.8 10" fill="none" stroke={color} strokeWidth={1.5} strokeLinecap="round" strokeLinejoin="round" />
      <line x1={8.6} y1={10} x2={11.4} y2={10} stroke={color} strokeWidth={1.5} strokeLinecap="round" />
    </g>
  )
}

function ProcessDetailBody({
  node,
  incidentId,
  canAct,
  onClose,
}: {
  node: ProcessTreeNode
  incidentId: string
  canAct?: boolean
  onClose: () => void
}) {
  const { t } = useI18n()
  const { message } = App.useApp()
  const { token } = theme.useToken()
  const client = useQueryClient()
  const [killing, setKilling] = useState(false)

  const fields = useMemo(() => {
    const rows: { key: string; field: string; value: string }[] = []
    const push = (field: string, value?: string | number | null) => {
      if (value === undefined || value === null || value === '') return
      rows.push({ key: `${field}-${rows.length}`, field, value: String(value) })
    }
    if (node.startedAt) push('@timestamp', fmtTime(node.startedAt))
    if (node.endedAt) push('ended_at', fmtTime(node.endedAt))
    push('process.name', node.name)
    push('process.executable', node.executable)
    if (node.pid) push('process.pid', node.pid)
    if (node.ppid) push('process.parent.pid', node.ppid)
    if (!node.synthetic) push('process.entity_id', node.id)
    push('user.name', node.username)
    push('host.name', node.hostname)
    push('container', node.container)
    push('process.cmd_line', node.cmdLine)
    if (node.args && node.args.length > 0) {
      node.args.forEach((arg, idx) => rows.push({ key: `arg-${idx}`, field: 'process.args', value: arg }))
    }
    return rows
  }, [node])

  const kill = async () => {
    if (!node.assetId || !node.pid) return
    setKilling(true)
    try {
      // agent 按 GUID + 启动时间核对进程身份，不带 GUID 一律拒绝
      await issueCommand({ kind: 'kill_process', assetId: node.assetId, incidentId, pid: node.pid, processGuid: node.id })
      message.success(t('commandSent'))
      client.invalidateQueries({ queryKey: ['commands'] })
    } catch (e) {
      message.error(errText(e, t))
    } finally {
      setKilling(false)
    }
  }

  const headerBg = node.alerted
    ? (node.maxSeverity && node.maxSeverity >= 5 ? token.colorErrorBg : token.colorWarningBg)
    : token.colorFillQuaternary

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12, height: '100%' }}>
      <div style={{ padding: '12px 14px', borderRadius: 12, background: headerBg, border: `1px solid ${node.alerted ? token.colorWarningBorder : token.colorBorderSecondary}` }}>
        <Flex justify="space-between" align="flex-start" gap={8}>
          <div style={{ minWidth: 0 }}>
            <Space size={6} wrap>
              <CodeOutlined />
              <Typography.Text strong style={{ fontSize: 15 }} ellipsis={{ tooltip: node.name }}>{node.name}</Typography.Text>
              {node.pid ? <Tag className="mono" style={{ marginInlineEnd: 0 }}>PID {node.pid}</Tag> : null}
            </Space>
            <div style={{ marginTop: 6 }}>
              <Space size={6} wrap>
                <Tag color={node.terminated ? 'default' : 'processing'} style={{ marginInlineEnd: 0 }}>
                  {t(node.terminated ? 'graphProcTerminated' : 'graphProcRunning')}
                </Tag>
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                  {t('graphProcEvents', { n: node.eventCount })}
                </Typography.Text>
                {node.fileCount ? <Tag color="cyan" style={{ marginInlineEnd: 0 }}>file ×{node.fileCount}</Tag> : null}
                {node.networkCount ? <Tag color="green" style={{ marginInlineEnd: 0 }}>net ×{node.networkCount}</Tag> : null}
                {node.dnsCount ? <Tag color="purple" style={{ marginInlineEnd: 0 }}>dns ×{node.dnsCount}</Tag> : null}
              </Space>
            </div>
            {node.synthetic && (
              <Typography.Text type="secondary" style={{ display: 'block', fontSize: 12, marginTop: 4 }}>
                {t('graphProcSynthetic')}
              </Typography.Text>
            )}
          </div>
          <Button size="small" type="text" icon={<CloseOutlined />} onClick={onClose} />
        </Flex>
      </div>

      {node.alerts && node.alerts.length > 0 && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          <Typography.Text type="secondary" style={{ fontSize: 12, fontWeight: 600 }}>
            {t('graphProcAlerts')} ({node.alerts.length})
          </Typography.Text>
          {node.alerts.map(a => (
            <div key={a.id} style={{ padding: '8px 10px', borderRadius: 10, background: token.colorErrorBg, border: `1px solid ${token.colorErrorBorder}` }}>
              <Space size={6} wrap>
                <SeverityTag value={a.severity} />
                <Link to={`/rules?q=${encodeURIComponent(a.ruleId)}`} style={{ fontSize: 12.5, fontWeight: 500 }}>{a.title}</Link>
              </Space>
              <Typography.Text type="secondary" style={{ display: 'block', fontSize: 11.5, marginTop: 3 }}>{fmtTime(a.ts)}</Typography.Text>
            </div>
          ))}
        </div>
      )}

      <Space size={6} wrap>
        {node.assetId && (
          <Link to={`/events?${new URLSearchParams({ assetId: node.assetId, q: node.name })}`}>
            <Button size="small" icon={<SearchOutlined />}>{t('pivotHostEvents')}</Button>
          </Link>
        )}
        <Link to={`/events?${new URLSearchParams({ q: node.name })}`}>
          <Button size="small" icon={<SearchOutlined />}>{t('graphPivotGlobalEvents')}</Button>
        </Link>
        {/* 合成节点只是从 raw 补出的父进程 PID，可能早已退出被复用，不给结束按钮 */}
        {canAct && node.assetId && node.pid && !node.terminated && !node.synthetic && (
          <Popconfirm title={t('killConfirm', { pid: node.pid })} onConfirm={() => void kill()}>
            <Button size="small" danger loading={killing} icon={<StopOutlined />}>{t('killProcess')}</Button>
          </Popconfirm>
        )}
      </Space>

      <Table
        size="small"
        pagination={false}
        rowKey="key"
        dataSource={fields}
        columns={[
          {
            title: t('graphProcField'),
            dataIndex: 'field',
            width: 168,
            render: (v: string) => <Typography.Text type="secondary" className="mono" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>{v}</Typography.Text>,
          },
          {
            title: t('graphProcValue'),
            dataIndex: 'value',
            render: (v: string) => (
              <Typography.Text className="mono" copyable={{ text: v }} style={{ fontSize: 12, wordBreak: 'break-all' }}>
                {v}
              </Typography.Text>
            ),
          },
        ]}
      />

      {node.raw != null && (
        <Collapse
          size="small"
          ghost
          items={[{
            key: 'raw',
            label: <Typography.Text type="secondary" style={{ fontSize: 12 }}>{t('graphProcRawJson')}</Typography.Text>,
            children: <pre className="json-block" style={{ maxHeight: 220, overflow: 'auto', margin: 0 }}>{JSON.stringify(node.raw, null, 2)}</pre>,
          }]}
        />
      )}
    </div>
  )
}

function ProcessTreeCanvas({
  data,
  incidentId,
  canAct,
  fullscreen,
  onOpenFullscreen,
  onRefresh,
  refreshing,
}: {
  data: ProcessTreeResponse
  incidentId: string
  canAct?: boolean
  fullscreen?: boolean
  onOpenFullscreen?: () => void
  onRefresh?: () => void
  refreshing?: boolean
}) {
  const { t } = useI18n()
  const { token } = theme.useToken()
  const nodes = useMemo(() => data.nodes ?? [], [data.nodes])
  const edges = useMemo(() => data.edges ?? [], [data.edges])
  const layout = useMemo(() => computeTreeLayout(nodes, edges), [nodes, edges])

  const defaultSelected = useMemo(() => {
    if (!fullscreen) return null
    const alerted = nodes.find(n => n.alerted)
    return alerted?.id ?? null
  }, [nodes, fullscreen])
  const [selectedId, setSelectedId] = useState<string | null>(defaultSelected)
  const [hoveredId, setHoveredId] = useState<string | null>(null)
  const selectedNode = useMemo(() => nodes.find(n => n.id === selectedId) ?? null, [nodes, selectedId])
  const lineage = useMemo(() => (selectedNode ? lineageOf(selectedNode.id, edges) : null), [selectedNode, edges])

  const box = useRef<HTMLDivElement>(null)
  const [view, setView] = useState({ k: 1, x: 0, y: 0 })
  const drag = useRef<{ x: number; y: number; sx: number; sy: number; moved: boolean } | null>(null)
  // pointerup 先于 click 触发，拖动结果要单独留给节点的 click 判断
  const dragMoved = useRef(false)
  const canvasH = fullscreen ? Math.max(window.innerHeight - 160, 540) : Math.min(Math.max(layout.height + 40, 340), 540)

  const zoom = (f: number, cx?: number, cy?: number) => {
    const w = box.current?.clientWidth ?? layout.width
    const px = cx ?? w / 2
    const py = cy ?? canvasH / 2
    setView(v => {
      const k = Math.min(2.5, Math.max(0.25, v.k * f))
      return { k, x: px - ((px - v.x) * k) / v.k, y: py - ((py - v.y) * k) / v.k }
    })
  }
  const zoomRef = useRef(zoom)
  zoomRef.current = zoom

  const fit = () => {
    const w = box.current?.clientWidth ?? layout.width
    const kw = (w - 24) / Math.max(layout.width, 1)
    const kh = (canvasH - 24) / Math.max(layout.height, 1)
    const k = Math.max(MIN_FIT, Math.min(1, kw, kh))
    setView({
      k,
      x: Math.max(12, (w - layout.width * k) / 2),
      y: Math.max(12, (canvasH - layout.height * k) / 2),
    })
  }

  // 只有全屏内嵌面板会改画布宽度；卡片模式的抽屉不动画布，别把用户的缩放弹回去
  const inlinePanel = Boolean(selectedNode && fullscreen)
  useEffect(fit, [layout.width, layout.height, canvasH, inlinePanel, fullscreen])

  useEffect(() => {
    const el = box.current
    if (!el) return
    const onWheel = (e: WheelEvent) => {
      e.preventDefault()
      const r = el.getBoundingClientRect()
      zoomRef.current(e.deltaY < 0 ? 1.12 : 1 / 1.12, e.clientX - r.left, e.clientY - r.top)
    }
    el.addEventListener('wheel', onWheel, { passive: false })
    return () => el.removeEventListener('wheel', onWheel)
  }, [])

  const sevTone = (sev?: number) => {
    if (!sev) return { accent: token.colorPrimary, bg: token.colorPrimaryBg }
    if (sev >= 5) return { accent: token.colorError, bg: token.colorErrorBg }
    if (sev >= 4) return { accent: token.colorWarning, bg: token.colorWarningBg }
    return { accent: token.colorInfo, bg: token.colorInfoBg }
  }

  const ns = fullscreen ? 'fs' : 'in'

  return (
    <div>
      <Flex justify="space-between" align="center" wrap gap={8} style={{ marginBottom: 10 }}>
        <Space size={14} wrap>
          <Space size={6}><span className="graph-legend" style={{ background: token.colorError }} /><Typography.Text type="secondary" style={{ fontSize: 12 }}>{t('graphProcAlerts')}</Typography.Text></Space>
          <Space size={6}><span className="graph-legend" style={{ background: token.colorPrimary }} /><Typography.Text type="secondary" style={{ fontSize: 12 }}>{t('graphProcRunning')}</Typography.Text></Space>
          <Space size={6}><span className="graph-legend" style={{ background: token.colorTextQuaternary }} /><Typography.Text type="secondary" style={{ fontSize: 12 }}>{t('graphProcTerminated')}</Typography.Text></Space>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>{t('graphTreeHint')}</Typography.Text>
        </Space>
      </Flex>

      <div style={{ display: 'flex', gap: 16, alignItems: 'stretch' }}>
        {inlinePanel && selectedNode && (
          <div style={{
            width: 440,
            flex: 'none',
            maxHeight: canvasH,
            overflow: 'auto',
            padding: 14,
            borderRadius: 14,
            background: token.colorBgContainer,
            border: `1px solid ${token.colorBorderSecondary}`,
          }}>
            <ProcessDetailBody node={selectedNode} incidentId={incidentId} canAct={canAct} onClose={() => setSelectedId(null)} />
          </div>
        )}

        <div
          ref={box}
          style={{
            position: 'relative',
            flex: 1,
            minWidth: 0,
            height: canvasH,
            overflow: 'hidden',
            cursor: drag.current ? 'grabbing' : 'grab',
            touchAction: 'none',
            borderRadius: 16,
            background: token.colorFillQuaternary,
            border: `1px solid ${token.colorBorderSecondary}`,
          }}
          onPointerDown={e => {
            drag.current = { x: e.clientX - view.x, y: e.clientY - view.y, sx: e.clientX, sy: e.clientY, moved: false }
            e.currentTarget.setPointerCapture(e.pointerId)
          }}
          onPointerMove={e => {
            const d = drag.current
            if (!d) return
            if (Math.hypot(e.clientX - d.sx, e.clientY - d.sy) > 4) d.moved = true
            if (d.moved) setView(v => ({ ...v, x: e.clientX - d.x, y: e.clientY - d.y }))
          }}
          onPointerUp={() => { dragMoved.current = drag.current?.moved ?? false; drag.current = null }}
        >
          {/* 悬浮画布控制条 */}
          <div
            onPointerDown={e => e.stopPropagation()}
            style={{
              position: 'absolute', top: 12, right: 12, zIndex: 2,
              padding: 3, borderRadius: 10,
              background: token.colorBgElevated,
              border: `1px solid ${token.colorBorderSecondary}`,
              boxShadow: '0 4px 12px rgba(0,0,0,0.08)',
              display: 'flex', alignItems: 'center', gap: 2,
            }}
          >
            <Tooltip title={t('zoomOut')}><Button size="small" type="text" icon={<ZoomOutOutlined />} onClick={() => zoom(0.8)} /></Tooltip>
            <Typography.Text type="secondary" style={{ fontSize: 11.5, minWidth: 38, textAlign: 'center', fontVariantNumeric: 'tabular-nums' }}>
              {Math.round(view.k * 100)}%
            </Typography.Text>
            <Tooltip title={t('zoomIn')}><Button size="small" type="text" icon={<ZoomInOutlined />} onClick={() => zoom(1.25)} /></Tooltip>
            <Tooltip title={t('zoomFit')}><Button size="small" type="text" icon={<CompressOutlined />} onClick={fit} /></Tooltip>
            {onRefresh && <Tooltip title={t('refresh')}><Button size="small" type="text" icon={<ReloadOutlined spin={refreshing} />} onClick={onRefresh} /></Tooltip>}
            {!fullscreen && onOpenFullscreen && (
              <Tooltip title={t('graphExpand')}><Button size="small" type="text" icon={<ExpandOutlined />} onClick={onOpenFullscreen} /></Tooltip>
            )}
          </div>

          <svg width="100%" height={canvasH}>
            <defs>
              <pattern id={`pt-grid-${ns}`} width="22" height="22" patternUnits="userSpaceOnUse">
                <circle cx="1.5" cy="1.5" r="1" fill={token.colorBorder} opacity="0.38" />
              </pattern>
              <filter id={`pt-shadow-${ns}`} x="-12%" y="-18%" width="124%" height="145%">
                <feDropShadow dx="0" dy="3" stdDeviation="4" floodColor="#0f172a" floodOpacity="0.09" />
              </filter>
              <filter id={`pt-glow-${ns}`} x="-14%" y="-22%" width="128%" height="154%">
                <feDropShadow dx="0" dy="4" stdDeviation="6" floodColor={token.colorPrimary} floodOpacity="0.22" />
              </filter>
              <marker id={`pt-arrow-${ns}`} viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto">
                <path d="M1 1.2 L7 4 L1 6.8 Z" fill={token.colorBorder} />
              </marker>
              <marker id={`pt-arrow-active-${ns}`} viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6.5" markerHeight="6.5" orient="auto">
                <path d="M1 1.2 L7 4 L1 6.8 Z" fill={token.colorPrimary} />
              </marker>
            </defs>
            <rect width="100%" height="100%" fill={`url(#pt-grid-${ns})`} />
            <g transform={`translate(${view.x} ${view.y}) scale(${view.k})`}>
              {edges.map((e, idx) => {
                const from = layout.pos.get(e.from)
                const to = layout.pos.get(e.to)
                if (!from || !to) return null
                const x1 = from.x + NODE_W
                const y1 = from.y + NODE_H / 2
                const x2 = to.x - 2
                const y2 = to.y + NODE_H / 2
                const mx = (x1 + x2) / 2
                const my = (y1 + y2) / 2
                const onPath = lineage ? lineage.has(e.from) && lineage.has(e.to) : false
                const dimmed = Boolean(lineage && !onPath)
                const label = formatDelta(e.deltaMs)
                const pillW = Math.max(label.length * 6.4 + 16, 40)
                return (
                  <g key={`${e.from}-${e.to}-${idx}`} opacity={dimmed ? 0.2 : 1} style={{ transition: 'opacity 0.18s ease' }}>
                    {onPath && (
                      <path
                        d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                        fill="none"
                        stroke={token.colorPrimary}
                        strokeOpacity={0.18}
                        strokeWidth={6}
                      />
                    )}
                    <path
                      d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                      fill="none"
                      stroke={onPath ? token.colorPrimary : token.colorBorder}
                      strokeWidth={onPath ? 2.2 : 1.5}
                      markerEnd={`url(#${onPath ? `pt-arrow-active-${ns}` : `pt-arrow-${ns}`})`}
                    />
                    {label && (
                      <g transform={`translate(${mx - pillW / 2}, ${my - 10})`}>
                        <rect
                          width={pillW}
                          height={20}
                          rx={10}
                          fill={onPath ? token.colorPrimaryBg : token.colorBgContainer}
                          stroke={onPath ? token.colorPrimaryBorder : token.colorBorderSecondary}
                          strokeWidth={1}
                        />
                        <text
                          x={pillW / 2}
                          y={13.5}
                          textAnchor="middle"
                          fontSize={10.5}
                          fontWeight={onPath ? 600 : 500}
                          fontFamily={MONO}
                          fill={onPath ? token.colorPrimaryText : token.colorTextSecondary}
                        >
                          {label}
                        </text>
                      </g>
                    )}
                  </g>
                )
              })}

              {nodes.map(node => {
                const p = layout.pos.get(node.id)
                if (!p) return null
                const isSelected = selectedNode?.id === node.id
                const isHovered = hoveredId === node.id
                const dimmed = Boolean(lineage && !lineage.has(node.id))
                const tone = node.alerted
                  ? sevTone(node.maxSeverity)
                  : node.terminated
                    ? { accent: token.colorTextTertiary, bg: token.colorFillTertiary }
                    : { accent: token.colorPrimary, bg: token.colorPrimaryBg }
                const glyphKind: 'alert' | 'container' | 'process' = node.alerted ? 'alert' : node.container ? 'container' : 'process'
                const sub = node.cmdLine
                  ? clip(node.cmdLine, 24)
                  : node.executable
                    ? clip(node.executable, 24)
                    : (node.terminated ? t('graphProcTerminated') : t('graphProcRunning'))
                const alertCount = node.alerts?.length ?? 0
                const activityBits = [
                  node.fileCount ? `F:${node.fileCount}` : '',
                  node.networkCount ? `N:${node.networkCount}` : '',
                  node.dnsCount ? `D:${node.dnsCount}` : '',
                ].filter(Boolean).join(' ')
                const footerLeft = [
                  node.username ? `@${node.username}` : '',
                  node.terminated ? t('graphProcTerminated') : t('graphProcRunning'),
                ].filter(Boolean).join(' · ')
                const pidLabel = node.pid ? String(node.pid) : ''
                const pidW = pidLabel ? Math.max(pidLabel.length * 6.2 + 12, 34) : 0

                return (
                  <g
                    key={node.id}
                    style={{ cursor: 'pointer', opacity: dimmed ? 0.28 : 1, transition: 'opacity 0.18s ease' }}
                    onMouseEnter={() => setHoveredId(node.id)}
                    onMouseLeave={() => setHoveredId(cur => (cur === node.id ? null : cur))}
                    onClick={e => {
                      e.stopPropagation()
                      if (dragMoved.current) { dragMoved.current = false; return }
                      setSelectedId(prev => (prev === node.id ? null : node.id))
                    }}
                  >
                    {isSelected && (
                      <rect
                        x={p.x - 4}
                        y={p.y - 4}
                        width={NODE_W + 8}
                        height={NODE_H + 8}
                        rx={15}
                        fill="none"
                        stroke={token.colorPrimary}
                        strokeOpacity={0.35}
                        strokeWidth={3}
                      />
                    )}
                    <rect
                      x={p.x}
                      y={p.y}
                      width={NODE_W}
                      height={NODE_H}
                      rx={12}
                      fill={token.colorBgContainer}
                      stroke={isSelected ? token.colorPrimary : isHovered ? token.colorPrimaryBorderHover : node.alerted ? tone.accent : token.colorBorderSecondary}
                      strokeWidth={isSelected ? 2 : node.alerted ? 1.6 : 1.1}
                      strokeDasharray={node.synthetic ? '4 3' : undefined}
                      filter={`url(#${isSelected ? `pt-glow-${ns}` : `pt-shadow-${ns}`})`}
                    />
                    {/* 左侧图标圆角徽章 */}
                    <rect x={p.x + 10} y={p.y + 11} width={28} height={28} rx={8} fill={tone.bg} />
                    <NodeGlyph kind={glyphKind} color={tone.accent} x={p.x + 16} y={p.y + 17} />

                    {/* 顶行：进程名 + PID 胶囊 */}
                    <text x={p.x + 46} y={p.y + 23} fontSize={13.5} fontWeight={600} fill={token.colorText}>
                      <title>{`${node.name}${node.pid ? ` (PID ${node.pid})` : ''}\n${node.cmdLine || node.executable || ''}`}</title>
                      {clip(node.container ? `${node.container}/${node.name}` : node.name, 14)}
                    </text>
                    {pidLabel && (
                      <g transform={`translate(${p.x + NODE_W - pidW - 10}, ${p.y + 10})`}>
                        <rect width={pidW} height={18} rx={6} fill={token.colorFillQuaternary} stroke={token.colorBorderSecondary} strokeWidth={0.8} />
                        <text x={pidW / 2} y={12.5} textAnchor="middle" fontSize={10} fontFamily={MONO} fill={token.colorTextSecondary}>
                          {pidLabel}
                        </text>
                      </g>
                    )}

                    {/* 中行：等宽命令行摘要 */}
                    <text x={p.x + 46} y={p.y + 40} fontSize={11} fontFamily={MONO} fill={token.colorTextSecondary}>
                      {sub}
                    </text>

                    {/* 底部分隔线 + 状态与活动计数 */}
                    <line x1={p.x + 10} y1={p.y + 48} x2={p.x + NODE_W - 10} y2={p.y + 48} stroke={token.colorBorderSecondary} strokeWidth={0.7} opacity={0.7} />
                    <circle cx={p.x + 15} cy={p.y + 59} r={3} fill={node.alerted ? tone.accent : node.terminated ? token.colorTextQuaternary : token.colorSuccess} />
                    <text x={p.x + 23} y={p.y + 62.5} fontSize={10.5} fill={token.colorTextTertiary}>
                      {clip(footerLeft, 18)}
                    </text>
                    {(activityBits || node.eventCount > 0) && (
                      <text x={p.x + NODE_W - 10} y={p.y + 62.5} textAnchor="end" fontSize={10} fontFamily={MONO} fill={token.colorTextSecondary}>
                        {activityBits || `${node.eventCount} ev`}
                      </text>
                    )}

                    {/* 告警角标 */}
                    {alertCount > 0 && (
                      <g transform={`translate(${p.x + NODE_W - 20}, ${p.y - 9})`}>
                        <rect width={28} height={18} rx={9} fill={tone.accent} stroke={token.colorBgContainer} strokeWidth={1.5} />
                        <text x={14} y={12.5} textAnchor="middle" fontSize={10.5} fontWeight={700} fill="#fff">
                          !{alertCount}
                        </text>
                      </g>
                    )}
                  </g>
                )
              })}
            </g>
          </svg>
        </div>
      </div>

      {data.truncated && (
        <Alert type="info" showIcon style={{ marginTop: 10 }} title={t('graphTreeTruncated', { n: nodes.length })} />
      )}

      {!inlinePanel && (
        <Drawer
          open={Boolean(selectedNode)}
          onClose={() => setSelectedId(null)}
          size="default"
          title={selectedNode ? t('graphProcDetailTitle', { name: selectedNode.name }) : undefined}
        >
          {selectedNode && (
            <ProcessDetailBody node={selectedNode} incidentId={incidentId} canAct={canAct} onClose={() => setSelectedId(null)} />
          )}
        </Drawer>
      )}
    </div>
  )
}

export function ProcessTreeGraph({
  data,
  incidentId,
  incidentTitle,
  canAct,
  onRefresh,
  refreshing,
}: {
  data: ProcessTreeResponse
  incidentId: string
  incidentTitle?: string
  canAct?: boolean
  onRefresh?: () => void
  refreshing?: boolean
}) {
  const { t } = useI18n()
  const [fullscreen, setFullscreen] = useState(false)

  if (!data.nodes || data.nodes.length === 0) {
    return <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t('graphTreeEmpty')} />
  }

  return (
    <>
      <ProcessTreeCanvas
        data={data}
        incidentId={incidentId}
        canAct={canAct}
        onOpenFullscreen={() => setFullscreen(true)}
        onRefresh={onRefresh}
        refreshing={refreshing}
      />
      <Modal
        open={fullscreen}
        onCancel={() => setFullscreen(false)}
        footer={null}
        width="96vw"
        style={{ top: 20 }}
        title={<Space><AlertOutlined /><span>{incidentTitle || t('graphViewTree')}</span></Space>}
        destroyOnHidden
      >
        <ProcessTreeCanvas
          data={data}
          incidentId={incidentId}
          canAct={canAct}
          fullscreen
          onRefresh={onRefresh}
          refreshing={refreshing}
        />
      </Modal>
    </>
  )
}
