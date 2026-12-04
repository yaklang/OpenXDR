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

const NODE_W = 216
const NODE_H = 54
const COL_GAP = 104
const ROW_GAP = 22
const PAD_X = 28
const PAD_Y = 24
const MIN_FIT = 0.55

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
  const sortIds = (ids: string[]) =>
    ids.sort((a, b) => {
      const na = byId.get(a)!
      const nb = byId.get(b)!
      const ta = na.startedAt ?? ''
      const tb = nb.startedAt ?? ''
      if (ta !== tb) return ta.localeCompare(tb)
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
  // 兜底处理环或孤立节点
  for (const n of nodes) {
    if (!visited.has(n.id)) place(n.id, 0)
  }

  const width = PAD_X * 2 + (maxDepth + 1) * NODE_W + maxDepth * COL_GAP
  const height = Math.max(PAD_Y * 2 + Math.max(leafIndex, 1) * (NODE_H + ROW_GAP) - ROW_GAP, 220)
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
      await issueCommand({ kind: 'kill_process', assetId: node.assetId, incidentId, pid: node.pid })
      message.success(t('commandSent'))
      client.invalidateQueries({ queryKey: ['commands'] })
    } catch (e) {
      message.error(errText(e, t))
    } finally {
      setKilling(false)
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12, height: '100%' }}>
      <Flex justify="space-between" align="flex-start" gap={8}>
        <div style={{ minWidth: 0 }}>
          <Space size={6} wrap>
            <CodeOutlined />
            <Typography.Text strong style={{ fontSize: 15 }} ellipsis={{ tooltip: node.name }}>{node.name}</Typography.Text>
            {node.pid ? <Tag className="mono" style={{ marginInlineEnd: 0 }}>PID {node.pid}</Tag> : null}
          </Space>
          <div style={{ marginTop: 4 }}>
            <Space size={6} wrap>
              <Tag color={node.terminated ? 'default' : 'processing'} style={{ marginInlineEnd: 0 }}>
                {t(node.terminated ? 'graphProcTerminated' : 'graphProcRunning')}
              </Tag>
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                {t('graphProcEvents', { n: node.eventCount })}
              </Typography.Text>
              {node.fileCount ? <Tag style={{ marginInlineEnd: 0 }}>file ×{node.fileCount}</Tag> : null}
              {node.networkCount ? <Tag style={{ marginInlineEnd: 0 }}>net ×{node.networkCount}</Tag> : null}
              {node.dnsCount ? <Tag style={{ marginInlineEnd: 0 }}>dns ×{node.dnsCount}</Tag> : null}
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

      {node.alerts && node.alerts.length > 0 && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          <Typography.Text type="secondary" style={{ fontSize: 12, fontWeight: 600 }}>
            {t('graphProcAlerts')} ({node.alerts.length})
          </Typography.Text>
          {node.alerts.map(a => (
            <div key={a.id} style={{ padding: '6px 10px', borderRadius: 8, background: 'rgba(255,77,79,0.08)', border: '1px solid rgba(255,77,79,0.22)' }}>
              <Space size={6} wrap>
                <SeverityTag value={a.severity} />
                <Link to={`/rules?q=${encodeURIComponent(a.ruleId)}`} style={{ fontSize: 12.5 }}>{a.title}</Link>
              </Space>
              <Typography.Text type="secondary" style={{ display: 'block', fontSize: 11.5, marginTop: 2 }}>{fmtTime(a.ts)}</Typography.Text>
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
        {canAct && node.assetId && node.pid && !node.terminated && (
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
        scroll={{ y: 360 }}
        columns={[
          {
            title: t('graphProcField'),
            dataIndex: 'field',
            width: 145,
            render: (v: string) => <Typography.Text type="secondary" className="mono" style={{ fontSize: 12 }}>{v}</Typography.Text>,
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
    const alerted = nodes.find(n => n.alerted)
    return alerted?.id ?? null
  }, [nodes])
  const [selectedId, setSelectedId] = useState<string | null>(defaultSelected)
  const selectedNode = useMemo(() => nodes.find(n => n.id === selectedId) ?? null, [nodes, selectedId])
  const lineage = useMemo(() => (selectedNode ? lineageOf(selectedNode.id, edges) : null), [selectedNode, edges])

  const box = useRef<HTMLDivElement>(null)
  const [view, setView] = useState({ k: 1, x: 0, y: 0 })
  const drag = useRef<{ x: number; y: number; sx: number; sy: number; moved: boolean } | null>(null)
  const canvasH = fullscreen ? Math.max(window.innerHeight - 170, 520) : Math.min(Math.max(layout.height + 24, 300), 540)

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
    const kw = w / Math.max(layout.width, 1)
    const kh = canvasH / Math.max(layout.height, 1)
    const k = Math.max(MIN_FIT, Math.min(1, kw, kh))
    setView({
      k,
      x: Math.max(12, (w - layout.width * k) / 2),
      y: Math.max(12, (canvasH - layout.height * k) / 2),
    })
  }

  const hasSelected = Boolean(selectedNode)
  useEffect(fit, [layout.width, layout.height, canvasH, hasSelected, fullscreen])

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

  const sevColor = (sev?: number) => {
    if (!sev) return token.colorPrimary
    if (sev >= 5) return token.colorError
    if (sev >= 4) return token.colorWarning
    return token.colorInfo
  }

  const inlinePanel = Boolean(selectedNode && (fullscreen || (typeof window !== 'undefined' && window.innerWidth >= 1100)))

  return (
    <div>
      <Flex justify="space-between" align="center" wrap gap={8} style={{ marginBottom: 10 }}>
        <Space size={12} wrap>
          <Space size={6}><span className="graph-legend" style={{ background: token.colorError }} /><Typography.Text type="secondary" style={{ fontSize: 12 }}>{t('graphProcAlerts')}</Typography.Text></Space>
          <Space size={6}><span className="graph-legend" style={{ background: token.colorPrimary }} /><Typography.Text type="secondary" style={{ fontSize: 12 }}>{t('graphProcRunning')}</Typography.Text></Space>
          <Space size={6}><span className="graph-legend" style={{ background: token.colorTextQuaternary }} /><Typography.Text type="secondary" style={{ fontSize: 12 }}>{t('graphProcTerminated')}</Typography.Text></Space>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>{t('graphTreeHint')}</Typography.Text>
        </Space>
        <Space.Compact size="small">
          <Tooltip title={t('zoomIn')}><Button icon={<ZoomInOutlined />} onClick={() => zoom(1.25)} /></Tooltip>
          <Tooltip title={t('zoomOut')}><Button icon={<ZoomOutOutlined />} onClick={() => zoom(0.8)} /></Tooltip>
          <Tooltip title={t('zoomFit')}><Button icon={<CompressOutlined />} onClick={fit} /></Tooltip>
          {onRefresh && <Tooltip title={t('refresh')}><Button icon={<ReloadOutlined spin={refreshing} />} onClick={onRefresh} /></Tooltip>}
          {!fullscreen && onOpenFullscreen && (
            <Tooltip title={t('graphExpand')}><Button icon={<ExpandOutlined />} onClick={onOpenFullscreen} /></Tooltip>
          )}
        </Space.Compact>
      </Flex>

      <div style={{ display: 'flex', gap: 14, alignItems: 'stretch' }}>
        {inlinePanel && selectedNode && (
          <div style={{
            width: fullscreen ? 420 : 340,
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
            flex: 1,
            minWidth: 0,
            height: canvasH,
            overflow: 'hidden',
            cursor: drag.current ? 'grabbing' : 'grab',
            touchAction: 'none',
            borderRadius: 14,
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
          onPointerUp={() => { drag.current = null }}
        >
          <svg width="100%" height={canvasH}>
            <defs>
              <pattern id={`grid-${fullscreen ? 'fs' : 'in'}`} width="24" height="24" patternUnits="userSpaceOnUse">
                <circle cx="1" cy="1" r="1" fill={token.colorBorderSecondary} opacity="0.45" />
              </pattern>
            </defs>
            <rect width="100%" height="100%" fill={`url(#grid-${fullscreen ? 'fs' : 'in'})`} />
            <g transform={`translate(${view.x} ${view.y}) scale(${view.k})`}>
              {edges.map((e, idx) => {
                const from = layout.pos.get(e.from)
                const to = layout.pos.get(e.to)
                if (!from || !to) return null
                const x1 = from.x + NODE_W
                const y1 = from.y + NODE_H / 2
                const x2 = to.x
                const y2 = to.y + NODE_H / 2
                const mx = (x1 + x2) / 2
                const my = (y1 + y2) / 2
                const onPath = lineage ? lineage.has(e.from) && lineage.has(e.to) : false
                const dimmed = Boolean(lineage && !onPath)
                const label = formatDelta(e.deltaMs)
                const pillW = Math.max(label.length * 6.5 + 14, 34)
                return (
                  <g key={`${e.from}-${e.to}-${idx}`} opacity={dimmed ? 0.22 : 1}>
                    <path
                      d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                      fill="none"
                      stroke={onPath ? token.colorPrimary : token.colorBorder}
                      strokeWidth={onPath ? 2.2 : 1.5}
                    />
                    <circle cx={x2} cy={y2} r={3} fill={onPath ? token.colorPrimary : token.colorBorder} />
                    {label && (
                      <g transform={`translate(${mx - pillW / 2}, ${my - 10})`}>
                        <rect width={pillW} height={20} rx={10} fill={token.colorBgContainer} stroke={onPath ? token.colorPrimaryBorder : token.colorBorderSecondary} strokeWidth={1} />
                        <text x={pillW / 2} y={13.5} textAnchor="middle" fontSize={10.5} fill={onPath ? token.colorPrimaryText : token.colorTextSecondary}>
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
                const dimmed = Boolean(lineage && !lineage.has(node.id))
                const accent = node.alerted ? sevColor(node.maxSeverity) : node.terminated ? token.colorTextQuaternary : token.colorPrimary
                const sub = node.cmdLine
                  ? clip(node.cmdLine, 26)
                  : [node.username, node.pid ? `PID ${node.pid}` : ''].filter(Boolean).join(' · ')
                const alertCount = node.alerts?.length ?? 0
                return (
                  <g
                    key={node.id}
                    style={{ cursor: 'pointer', opacity: dimmed ? 0.3 : 1, transition: 'opacity 0.15s ease' }}
                    onClick={e => {
                      e.stopPropagation()
                      if (drag.current?.moved) return
                      setSelectedId(prev => (prev === node.id ? null : node.id))
                    }}
                  >
                    <rect
                      x={p.x}
                      y={p.y}
                      width={NODE_W}
                      height={NODE_H}
                      rx={10}
                      fill={token.colorBgContainer}
                      stroke={isSelected ? token.colorPrimary : node.alerted ? accent : token.colorBorder}
                      strokeWidth={isSelected ? 2.4 : node.alerted ? 1.8 : 1}
                      strokeDasharray={node.synthetic ? '4 3' : undefined}
                    />
                    <rect x={p.x} y={p.y} width={5} height={NODE_H} rx={2.5} fill={accent} />
                    <text x={p.x + 14} y={p.y + 21} fontSize={13} fontWeight={600} fill={token.colorText}>
                      <title>{`${node.name}${node.pid ? ` (${node.pid})` : ''}\n${node.cmdLine || node.executable || ''}`}</title>
                      {clip(node.container ? `${node.container}/${node.name}` : node.name, 20)}
                    </text>
                    {node.pid ? (
                      <text x={p.x + NODE_W - 10} y={p.y + 20} textAnchor="end" fontSize={10.5} fill={token.colorTextTertiary}>
                        {node.pid}
                      </text>
                    ) : null}
                    <text x={p.x + 14} y={p.y + 40} fontSize={11.5} fill={token.colorTextSecondary}>
                      {sub || (node.terminated ? t('graphProcTerminated') : t('graphProcRunning'))}
                    </text>
                    {alertCount > 0 && (
                      <g transform={`translate(${p.x + NODE_W - 22}, ${p.y - 8})`}>
                        <rect width={26} height={18} rx={9} fill={accent} />
                        <text x={13} y={12.5} textAnchor="middle" fontSize={10.5} fontWeight={600} fill="#fff">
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
