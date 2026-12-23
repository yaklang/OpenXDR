import { AimOutlined, CloseOutlined, CompressOutlined, RadarChartOutlined, SearchOutlined, StopOutlined, ZoomInOutlined, ZoomOutOutlined } from '@ant-design/icons'
import { useQueryClient } from '@tanstack/react-query'
import { App, Button, Flex, Popconfirm, Space, Tag, Tooltip, Typography, theme } from 'antd'
import { useEffect, useMemo, useRef, useState } from 'react'
import { Link } from 'react-router'
import { importIntel, issueCommand, type Graph, type GraphNode } from '../api'
import { useTheme } from '../app/theme'
import { useI18n } from '../i18n'
import { errText } from './format'
import { ArchitectureLegend, type LegendLinkItem, type LegendStateItem } from './iso/ArchitectureLegend'
import { IsoDevice, IsoDeviceBadge, isoGridLines } from './iso/IsoDevice'
import { deviceKindForIncidentNode, type DeviceKind } from './iso/deviceKinds'

// 中间一列放进程、连接、文件与外部产品的发现：端点证据和流量证据在同一层
const COLUMNS = ['asset', 'process', 'connection', 'file', 'finding', 'alert'] as const
const COL_X: Record<string, number> = { asset: 14, process: 316, connection: 316, file: 316, finding: 316, alert: 618 }
const NODE_W = 246
const LEGEND = { asset: 'graphAsset', process: 'graphProcess', connection: 'graphConnection', file: 'graphFile', finding: 'graphFinding', alert: 'graphAlert' } as const
const LEGEND_ICON: Record<(typeof COLUMNS)[number], DeviceKind> = {
  asset: 'edr',
  process: 'worker',
  connection: 'internet',
  file: 'storage',
  finding: 'generic',
  alert: 'attacker',
}
// 适配宽度时最多缩到这里：再小字就看不清了，放不下的部分拖动查看
const MIN_FIT = 0.7
const NODE_H = 42
const GAP_Y = 54

// 按显示宽度截断：中日韩字符算两格，免得中文标签冲出节点框
function clip(s: string, max: number) {
  let w = 0
  for (let i = 0; i < s.length; i++) {
    w += s.charCodeAt(i) > 0x2e80 ? 2 : 1
    if (w > max) return s.slice(0, i) + '…'
  }
  return s
}

export function IncidentGraph({
  graph,
  assetId,
  incidentId,
  canAct,
}: {
  graph: Graph
  assetId?: string | null
  incidentId?: string
  canAct?: boolean
}) {
  const { t } = useI18n()
  const { message } = App.useApp()
  const client = useQueryClient()
  const { token } = theme.useToken()
  const { dark } = useTheme()
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [acting, setActing] = useState(false)
  const colors: Record<string, string> = {
    asset: token.colorPrimary,
    process: token.purple,
    connection: token.colorSuccess,
    file: token.cyan,
    finding: token.colorWarning,
    alert: token.colorError,
  }
  const nodes = useMemo(() => graph?.nodes ?? [], [graph?.nodes])
  const edges = useMemo(() => graph?.edges ?? [], [graph?.edges])
  const columns: Record<string, GraphNode[]> = { asset: [], process: [], connection: [], file: [], finding: [], alert: [] }
  for (const node of nodes) (columns[node.type] ?? columns.process).push(node)

  const pos = new Map<string, { x: number; y: number }>()
  let middleRow = 0
  for (const col of COLUMNS) {
    // 中间列几类共用，纵向接着排，不能各自从 0 开始
    const shared = col === 'process' || col === 'connection' || col === 'file' || col === 'finding'
    columns[col].forEach((n, i) => {
      const row = shared ? middleRow++ : i
      pos.set(n.id, { x: COL_X[col], y: 20 + row * GAP_Y })
    })
  }
  const rows = Math.max(columns.asset.length, middleRow, columns.alert.length, 1)
  const contentW = COL_X.alert + NODE_W + 20
  const contentH = 20 + rows * GAP_Y
  // 缩放只按宽度适配，节点多时字不会被压小；高度跟着缩放后的内容走，最高 720，再多靠拖拽
  const [fitK, setFitK] = useState(1)
  const height = Math.min(Math.max(contentH * fitK + 8, 168), 720)

  const gridD = useMemo(() => isoGridLines(-40, contentW + 40, -40, contentH + 40, 56), [contentW, contentH])
  const legendKinds = useMemo(() => nodes.map(deviceKindForIncidentNode), [nodes])
  const hasSpawned = useMemo(() => edges.some(e => e.rel === 'spawned'), [edges])

  const legendLinks: LegendLinkItem[] = [
    {
      key: 'rel',
      label: t('isoLinkEntityRel'),
      description: t('isoLinkEntityRelDesc'),
      color: token.colorTextSecondary,
      arrow: false,
    },
    ...(hasSpawned
      ? [
          {
            key: 'spawn',
            label: t('isoLinkProcSpawn'),
            description: t('isoLinkProcSpawnDesc'),
            color: colors.process,
            dash: '4 3',
            arrow: false,
          },
        ]
      : []),
  ]
  const legendStates: LegendStateItem[] = COLUMNS.filter(k => columns[k].length > 0).map(k => ({
    key: k,
    label: t(LEGEND[k]),
    color: colors[k],
  }))

  // 视图变换：滚轮缩放（以指针为中心）、拖拽平移；节点多时比滚动条好用
  const box = useRef<HTMLDivElement>(null)
  const [view, setView] = useState({ k: 1, x: 0, y: 0 })
  const drag = useRef<{ x: number; y: number; sx: number; sy: number; moved: boolean } | null>(null)
  const dragMoved = useRef(false)
  const selectedNode = nodes.find(n => n.id === selectedId) ?? null
  const connectedIds = new Set<string>()
  if (selectedNode) {
    connectedIds.add(selectedNode.id)
    for (const e of edges) {
      if (e.from === selectedNode.id) connectedIds.add(e.to)
      if (e.to === selectedNode.id) connectedIds.add(e.from)
    }
  }
  const zoom = (f: number, cx = contentW / 2, cy = height / 2) =>
    setView(v => {
      const k = Math.min(3, Math.max(0.3, v.k * f))
      return { k, x: cx - ((cx - v.x) * k) / v.k, y: cy - ((cy - v.y) * k) / v.k }
    })
  const zoomRef = useRef(zoom)
  zoomRef.current = zoom
  const [boxW, setBoxW] = useState(contentW)
  const fit = () => {
    const w = box.current?.clientWidth ?? contentW
    const k = Math.max(MIN_FIT, Math.min(1, w / contentW))
    setFitK(k)
    setBoxW(w)
    // 放得下就居中；放不下（手机）从左边开始，先看到主机与进程
    setView({ k, x: Math.max(0, (w - contentW * k) / 2), y: 0 })
  }
  const overflows = contentW * fitK > boxW + 1
  useEffect(fit, [contentW, contentH, height])
  // React 的 onWheel 是被动监听，阻止不了页面滚动，只能手挂；仅挂载时绑定一次，通过 ref 读取最新缩放回调
  useEffect(() => {
    const el = box.current
    if (!el) return
    const onWheel = (e: WheelEvent) => {
      e.preventDefault()
      const r = el.getBoundingClientRect()
      zoomRef.current(e.deltaY < 0 ? 1.1 : 1 / 1.1, e.clientX - r.left, e.clientY - r.top)
    }
    el.addEventListener('wheel', onWheel, { passive: false })
    return () => el.removeEventListener('wheel', onWheel)
  }, [])

  return (
    <div>
      <Flex justify="space-between" align="center" gap={8} wrap style={{ marginBottom: 10 }}>
        <Space size={12} wrap>
          {COLUMNS.filter(k => columns[k].length).map(k => (
            <Space key={k} size={6}>
              <IsoDeviceBadge kind={LEGEND_ICON[k]} accent={colors[k]} size={24} />
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>{t(LEGEND[k])}</Typography.Text>
            </Space>
          ))}
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>{t('graphClickNodeHint')}</Typography.Text>
        </Space>
        <Space size={8}>
          <ArchitectureLegend
            kinds={legendKinds}
            links={legendLinks}
            states={legendStates}
            directionNote={t('isoDirectionIncident')}
          />
          <Space.Compact size="small">
            <Tooltip title={t('zoomIn')}><Button icon={<ZoomInOutlined />} onClick={() => zoom(1.25)} /></Tooltip>
            <Tooltip title={t('zoomOut')}><Button icon={<ZoomOutOutlined />} onClick={() => zoom(0.8)} /></Tooltip>
            <Tooltip title={t('zoomFit')}><Button icon={<CompressOutlined />} onClick={fit} /></Tooltip>
          </Space.Compact>
        </Space>
      </Flex>
      <div
        ref={box}
        style={{ height, overflow: 'hidden', cursor: drag.current ? 'grabbing' : 'grab', touchAction: 'none', borderRadius: 6, background: 'var(--iso-stage-bg)', border: `1px solid ${token.colorBorderSecondary}` }}
        onPointerDown={e => { dragMoved.current = false; drag.current = { x: e.clientX - view.x, y: e.clientY - view.y, sx: e.clientX, sy: e.clientY, moved: false } }}
        onPointerMove={e => {
          const d = drag.current
          if (!d) return
          if (!d.moved && Math.hypot(e.clientX - d.sx, e.clientY - d.sy) > 4) {
            d.moved = true
            dragMoved.current = true
            try { e.currentTarget.setPointerCapture(e.pointerId) } catch { /* ignore */ }
          }
          if (d.moved) setView(v => ({ ...v, x: e.clientX - d.x, y: e.clientY - d.y }))
        }}
        onPointerUp={() => { drag.current = null }}
        onPointerCancel={() => { drag.current = null }}
      >
        <svg width="100%" height={height}>
          <g transform={`translate(${view.x} ${view.y}) scale(${view.k})`}>
            <path
              d={gridD}
              fill="none"
              stroke={dark ? 'rgba(168, 199, 250, 0.06)' : 'rgba(15, 23, 42, 0.055)'}
              strokeWidth={0.75}
              pointerEvents="none"
            />
            {(() => {
              const tan30 = 1 / Math.sqrt(3)
              const f1 = (n: number) => Math.round(n * 10) / 10
              const valid = edges.flatMap((e, i) => {
                const from = pos.get(e.from)
                const to = pos.get(e.to)
                return from && to ? [{ e, i, from, to }] : []
              })
              const outByFrom = new Map<string, typeof valid>()
              const inByTo = new Map<string, typeof valid>()
              const bySpan = new Map<string, typeof valid>()
              for (const item of valid) {
                const kOut = item.e.from
                outByFrom.set(kOut, [...(outByFrom.get(kOut) ?? []), item])
                const kIn = item.e.to
                inByTo.set(kIn, [...(inByTo.get(kIn) ?? []), item])
                const kSpan = item.e.rel === 'spawned' ? 'spawn' : `${item.from.x}->${item.to.x}`
                bySpan.set(kSpan, [...(bySpan.get(kSpan) ?? []), item])
              }
              for (const list of outByFrom.values()) list.sort((a, b) => a.to.y - b.to.y)
              for (const list of inByTo.values()) list.sort((a, b) => a.from.y - b.from.y)
              for (const list of bySpan.values()) list.sort((a, b) => (a.from.y + a.to.y) - (b.from.y + b.to.y))

              return valid.map(item => {
                const { e, i, from, to } = item
                const spawned = e.rel === 'spawned'
                const oList = outByFrom.get(e.from)!
                const iList = inByTo.get(e.to)!
                const sList = bySpan.get(spawned ? 'spawn' : `${from.x}->${to.x}`)!
                const oRank = oList.indexOf(item) - (oList.length - 1) / 2
                const iRank = iList.indexOf(item) - (iList.length - 1) / 2
                const sNorm = sList.length > 1 ? sList.indexOf(item) / (sList.length - 1) - 0.5 : 0

                const x1 = from.x + NODE_W
                const y1 = from.y + NODE_H / 2 + Math.max(-12, Math.min(12, oRank * 5.5))
                const x2 = to.x
                const y2 = to.y + NODE_H / 2 + Math.max(-12, Math.min(12, iRank * 5.5))
                const activeEdge = selectedNode && (e.from === selectedNode.id || e.to === selectedNode.id)

                let d: string
                if (spawned) {
                  const busX = x1 + 14 + sList.indexOf(item) * 8
                  d = `M ${f1(x1)} ${f1(y1)} L ${f1(busX)} ${f1(y1)} L ${f1(busX)} ${f1(y2)} L ${f1(x2 + NODE_W)} ${f1(y2)}`
                } else {
                  const dy = y2 - y1
                  const span = x2 - x1
                  const busX = x1 + span / 2 + sNorm * Math.min(span - 22, 34)
                  if (Math.abs(dy) < 1.5) {
                    d = `M ${f1(x1)} ${f1(y1)} L ${f1(x2)} ${f1(y2)}`
                  } else {
                    const dirY = dy > 0 ? 1 : -1
                    const cx = Math.min(6, Math.abs(busX - x1) - 3, Math.abs(x2 - busX) - 3)
                    const cy = Math.min(cx * tan30, Math.abs(dy) / 2 - 1.5)
                    d = `M ${f1(x1)} ${f1(y1)} L ${f1(busX - cx)} ${f1(y1)} L ${f1(busX)} ${f1(y1 + dirY * cy)} L ${f1(busX)} ${f1(y2 - dirY * cy)} L ${f1(busX + cx)} ${f1(y2)} L ${f1(x2)} ${f1(y2)}`
                  }
                }
                const stroke = activeEdge ? colors[selectedNode.type] ?? token.colorPrimary : spawned ? colors.process : token.colorTextTertiary
                const width = activeEdge ? 1.9 : 1.3
                return (
                  <g key={i}>
                    <path
                      d={d}
                      fill="none"
                      stroke="var(--iso-stage-bg)"
                      strokeWidth={width + 2.8}
                      strokeLinecap="round"
                      strokeLinejoin="round"
                      opacity={selectedNode && !activeEdge ? 0 : 0.85}
                    />
                    <path
                      d={d}
                      fill="none"
                      stroke={stroke}
                      strokeWidth={width}
                      strokeLinecap="round"
                      strokeLinejoin="round"
                      strokeDasharray={spawned ? '2.5 3.5' : activeEdge ? undefined : '5 3.5'}
                      opacity={selectedNode && !activeEdge ? 0.2 : activeEdge ? 0.92 : 0.62}
                    />
                  </g>
                )
              })
            })()}
            {nodes.map(node => {
              const p = pos.get(node.id)
              if (!p) return null
              const label = clip(node.label, 29)
              const c = colors[node.type] ?? token.colorBorder
              const kind = deviceKindForIncidentNode(node)
              const isSelected = selectedNode?.id === node.id
              const dimmed = selectedNode && !connectedIds.has(node.id)
              return (
                <g
                  key={node.id}
                  style={{ cursor: 'pointer', opacity: dimmed ? 0.42 : 1, transition: 'opacity 0.15s ease' }}
                  onClick={e => {
                    e.stopPropagation()
                    if (dragMoved.current) { dragMoved.current = false; return }
                    setSelectedId(prev => (prev === node.id ? null : node.id))
                  }}
                >
                  <rect x={p.x} y={p.y} width={NODE_W} height={NODE_H} rx={6} fill={token.colorBgContainer} stroke={isSelected ? c : token.colorBorder} strokeWidth={isSelected ? 1.8 : 1} />
                  <rect x={p.x} y={p.y} width={4} height={NODE_H} rx={2} fill={c} />
                  <rect x={p.x + 9} y={p.y + 6} width={30} height={30} rx={5} fill={c} fillOpacity={0.09} />
                  <g transform={`translate(${p.x + 24} ${p.y + 27})`}>
                    <IsoDevice kind={kind} scale={0.5} accent={c} />
                  </g>
                  <text x={p.x + 46} y={p.y + 26} fill={token.colorText} fontSize={12.5} fontWeight={isSelected ? 600 : 450}>
                    <title>{node.label}</title>
                    {label}
                  </text>
                </g>
              )
            })}
          </g>
        </svg>
      </div>
      {selectedNode && (() => {
        const typeKey = LEGEND[selectedNode.type as keyof typeof LEGEND] ?? 'graphProcess'
        const pidMatch = selectedNode.type === 'process' ? /\((\d+)\)$/.exec(selectedNode.label) : null
        const pid = pidMatch ? Number(pidMatch[1]) : undefined
        // agent 按 GUID + 启动时间核对进程身份；没有 GUID 的节点（event:…）结束不了，不给按钮
        const processGuid = selectedNode.id.startsWith('process:') ? selectedNode.id.slice(8) : undefined
        const procName = selectedNode.type === 'process'
          ? selectedNode.label.replace(/\s*\(\d+\)$/, '').replace(/^.*\//, '').trim()
          : ''
        const connTarget = selectedNode.type === 'connection'
          ? (selectedNode.label.startsWith('DNS ')
              ? selectedNode.label.slice(4).trim()
              : selectedNode.label.replace(/:\d+$/, '').trim())
          : ''
        const filePath = selectedNode.type === 'file'
          ? (selectedNode.id.startsWith('file:') ? selectedNode.id.slice(5) : selectedNode.label)
          : ''
        const nodeAssetId = selectedNode.type === 'asset' && selectedNode.id.startsWith('asset:')
          ? selectedNode.id.slice(6)
          : assetId ?? undefined

        const runCmd = async (kind: string, extra: { pid?: number; processGuid?: string; target?: string }) => {
          if (!assetId) return
          setActing(true)
          try {
            await issueCommand({ kind, assetId, incidentId, ...extra })
            message.success(t('commandSent'))
            client.invalidateQueries({ queryKey: ['commands'] })
          } catch (e) {
            message.error(errText(e, t))
          } finally {
            setActing(false)
          }
        }

        const addIntel = async (target: string) => {
          setActing(true)
          try {
            await importIntel({ text: target, source: incidentId ? `incident:${incidentId.slice(0, 8)}` : 'incident', severity: 4 })
            message.success(t('graphIntelAdded', { target }))
          } catch (e) {
            message.error(errText(e, t))
          } finally {
            setActing(false)
          }
        }

        const c = colors[selectedNode.type] ?? token.colorPrimary
        return (
          <div style={{ marginTop: 10, padding: '10px 12px', borderRadius: 6, background: token.colorFillQuaternary, border: `1px solid ${token.colorBorder}`, display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
            <Space size={8} wrap>
              <IsoDeviceBadge kind={deviceKindForIncidentNode(selectedNode)} accent={c} size={28} />
              <Tag variant="filled" style={{ color: c, borderColor: 'transparent' }}>
                {t(typeKey)}
              </Tag>
              <Typography.Text strong className="mono" copyable style={{ fontSize: 12.5 }}>
                {selectedNode.label}
              </Typography.Text>
              {selectedNode.id.startsWith('conn:') && (
                <Typography.Text type="secondary" className="mono" style={{ fontSize: 12 }}>
                  ({selectedNode.id.slice(5)})
                </Typography.Text>
              )}
            </Space>
            <Space size={8} wrap>
              {selectedNode.type === 'asset' && nodeAssetId && (
                <>
                  <Link to={`/assets/${nodeAssetId}`}><Button size="small" icon={<AimOutlined />}>{t('viewAsset')}</Button></Link>
                  <Link to={`/events?assetId=${nodeAssetId}`}><Button size="small" icon={<SearchOutlined />}>{t('pivotHostEvents')}</Button></Link>
                </>
              )}
              {selectedNode.type === 'process' && procName && (
                <>
                  {assetId && (
                    <Link to={`/events?${new URLSearchParams({ assetId, q: procName })}`}>
                      <Button size="small" icon={<SearchOutlined />}>{t('pivotHostEvents')}</Button>
                    </Link>
                  )}
                  <Link to={`/events?${new URLSearchParams({ q: procName })}`}>
                    <Button size="small" icon={<SearchOutlined />}>{t('graphPivotGlobalEvents')}</Button>
                  </Link>
                  {canAct && assetId && pid && processGuid && (
                    <Popconfirm title={t('killConfirm', { pid })} onConfirm={() => runCmd('kill_process', { pid, processGuid })}>
                      <Button size="small" danger loading={acting} icon={<StopOutlined />}>{t('killProcess')} (PID {pid})</Button>
                    </Popconfirm>
                  )}
                </>
              )}
              {selectedNode.type === 'connection' && connTarget && connTarget !== 'connection' && (
                <>
                  <Link to={`/events?${new URLSearchParams({ q: connTarget })}`}>
                    <Button size="small" icon={<SearchOutlined />}>{t('graphPivotGlobalEvents')}</Button>
                  </Link>
                  {canAct && assetId && (
                    <Popconfirm title={t('blockNetworkConfirm', { target: connTarget })} onConfirm={() => runCmd('block_network', { target: connTarget })}>
                      <Button size="small" danger loading={acting} icon={<StopOutlined />}>{t('cmdBlockNetwork')}</Button>
                    </Popconfirm>
                  )}
                  {canAct && (
                    <Button size="small" loading={acting} icon={<RadarChartOutlined />} onClick={() => addIntel(connTarget)}>
                      {t('graphAddToIntel')}
                    </Button>
                  )}
                </>
              )}
              {selectedNode.type === 'file' && filePath && (
                <>
                  <Link to={`/events?${new URLSearchParams({ q: filePath })}`}>
                    <Button size="small" icon={<SearchOutlined />}>{t('graphPivotGlobalEvents')}</Button>
                  </Link>
                  {canAct && assetId && filePath.startsWith('/') && (
                    <Popconfirm title={t('quarantineFileConfirm', { target: filePath })} onConfirm={() => runCmd('quarantine_file', { target: filePath })}>
                      <Button size="small" danger loading={acting} icon={<StopOutlined />}>{t('cmdQuarantineFile')}</Button>
                    </Popconfirm>
                  )}
                </>
              )}
              {selectedNode.type === 'alert' && (
                <Link to={`/rules?${new URLSearchParams({ q: selectedNode.label })}`}>
                  <Button size="small" icon={<SearchOutlined />}>{t('navRules')}</Button>
                </Link>
              )}
              <Button size="small" type="text" icon={<CloseOutlined />} onClick={() => setSelectedId(null)} />
            </Space>
          </div>
        )
      })()}
      {overflows && <Typography.Text type="secondary" style={{ display: 'block', marginTop: 6, fontSize: 12 }}>{t('graphDragHint')}</Typography.Text>}
      {(graph?.overflow ?? 0) > 0 && <Typography.Text type="warning">{t('graphOverflow', { n: graph.overflow })}</Typography.Text>}
    </div>
  )
}
