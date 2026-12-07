import {
  AlertOutlined, CaretDownOutlined, CaretRightOutlined, CodeOutlined,
  ExpandOutlined, ReloadOutlined, SearchOutlined, StopOutlined, WarningFilled,
} from '@ant-design/icons'
import { useQueryClient } from '@tanstack/react-query'
import {
  Alert, App, Button, Collapse, Empty, Flex, Modal, Popconfirm, Space,
  Switch, Table, Tag, Tooltip, Typography, theme,
} from 'antd'
import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router'
import {
  issueCommand, type ProcessTreeEdge, type ProcessTreeNode, type ProcessTreeResponse,
} from '../api'
import { useI18n } from '../i18n'
import { errText, fmtTime, SeverityTag } from './format'

interface TreeRow {
  node: ProcessTreeNode
  depth: number
  isLast: boolean
  /** 每一祖先层是否还有后续兄弟节点（用于绘制垂直延续线） */
  guides: boolean[]
  hasChildren: boolean
  collapsed: boolean
  deltaMs?: number
}

/** 计算给定节点集合的完整祖先链（含自身） */
function ancestorsOf(seeds: string[], edges: ProcessTreeEdge[]): Set<string> {
  const parentOf = new Map<string, string>()
  for (const e of edges) {
    if (e.from !== e.to) parentOf.set(e.to, e.from)
  }
  const set = new Set<string>()
  for (const id of seeds) {
    let cur: string | undefined = id
    while (cur && !set.has(cur)) {
      set.add(cur)
      cur = parentOf.get(cur)
    }
  }
  return set
}

/** 告警链路：告警进程的祖先（怎么来的）加全部后代（它干了什么） */
function alertLineageOf(seeds: string[], edges: ProcessTreeEdge[]): Set<string> {
  const set = ancestorsOf(seeds, edges)
  const childrenOf = new Map<string, string[]>()
  for (const e of edges) {
    if (e.from !== e.to) childrenOf.set(e.from, [...(childrenOf.get(e.from) ?? []), e.to])
  }
  const walked = new Set(seeds)
  const queue = [...seeds]
  for (let id = queue.pop(); id !== undefined; id = queue.pop()) {
    for (const k of childrenOf.get(id) ?? []) {
      if (walked.has(k)) continue
      walked.add(k)
      set.add(k)
      queue.push(k)
    }
  }
  return set
}

/** 选出默认高亮节点：优先最高危告警进程，否则取首个进程 */
function pickDefaultNodeId(nodes: ProcessTreeNode[]): string | null {
  if (!nodes.length) return null
  let best: ProcessTreeNode | null = null
  for (const n of nodes) {
    if (!n.alerted) continue
    if (!best || (n.maxSeverity ?? 0) > (best.maxSeverity ?? 0)) {
      best = n
    }
  }
  return (best ?? nodes[0]).id
}

function buildRows(
  nodes: ProcessTreeNode[],
  edges: ProcessTreeEdge[],
  visibleIds: Set<string> | null,
  collapsedSet: Set<string>,
): TreeRow[] {
  const filtered = visibleIds ? nodes.filter(n => visibleIds.has(n.id)) : nodes
  const byId = new Map(filtered.map(n => [n.id, n]))
  const children = new Map<string, string[]>()
  const edgeDelta = new Map<string, number | undefined>()
  const hasParent = new Set<string>()

  for (const e of edges) {
    if (!byId.has(e.from) || !byId.has(e.to) || e.from === e.to) continue
    hasParent.add(e.to)
    const list = children.get(e.from) ?? []
    list.push(e.to)
    children.set(e.from, list)
    edgeDelta.set(e.to, e.deltaMs)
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
  const roots = sortIds(filtered.filter(n => !hasParent.has(n.id)).map(n => n.id))

  const rows: TreeRow[] = []
  const visited = new Set<string>()

  const walk = (id: string, depth: number, isLast: boolean, guides: boolean[]) => {
    if (visited.has(id)) return
    visited.add(id)
    const node = byId.get(id)!
    const kids = (children.get(id) ?? []).filter(k => !visited.has(k))
    const collapsed = collapsedSet.has(id)
    rows.push({
      node,
      depth,
      isLast,
      guides,
      hasChildren: kids.length > 0,
      collapsed,
      deltaMs: edgeDelta.get(id),
    })
    if (collapsed) return
    const nextGuides = depth === 0 ? [] : [...guides, !isLast]
    kids.forEach((k, idx) => walk(k, depth + 1, idx === kids.length - 1, nextGuides))
  }

  roots.forEach((r, idx) => walk(r, 0, idx === roots.length - 1, []))
  // 防止环路导致的遗漏节点
  for (const n of filtered) {
    if (!visited.has(n.id)) walk(n.id, 0, true, [])
  }
  return rows
}

function formatDelta(ms: number | undefined): string {
  if (ms == null || ms < 0) return ''
  if (ms < 1000) return `+${ms}ms`
  if (ms < 60_000) return `+${(ms / 1000).toFixed(ms < 10_000 ? 1 : 0)}s`
  if (ms < 3_600_000) return `+${Math.round(ms / 60_000)}m`
  if (ms < 86_400_000) return `+${(ms / 3_600_000).toFixed(ms < 36_000_000 ? 1 : 0)}h`
  return `+${Math.round(ms / 86_400_000)}d`
}

function ProcessDetailBody({
  node,
  incidentId,
  canAct,
}: {
  node: ProcessTreeNode
  incidentId: string
  canAct?: boolean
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

  const critical = (node.maxSeverity ?? 0) >= 5
  const headerBg = node.alerted ? (critical ? token.colorErrorBg : token.colorWarningBg) : token.colorFillQuaternary
  const headerBorder = node.alerted ? (critical ? token.colorErrorBorder : token.colorWarningBorder) : token.colorBorderSecondary

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div style={{ padding: '12px 14px', borderRadius: 10, background: headerBg, border: `1px solid ${headerBorder}` }}>
        <Space size={6} wrap align="center">
          <CodeOutlined />
          <Typography.Text strong style={{ fontSize: 15, wordBreak: 'break-all' }}>
            {node.executable || node.name}
          </Typography.Text>
          {node.alerted && <Tag color="error" style={{ marginInlineEnd: 0 }}>{t('graphTreeRootCause')}</Tag>}
          {node.pid ? <Tag className="mono" style={{ marginInlineEnd: 0 }}>PID {node.pid}</Tag> : null}
        </Space>
        {node.cmdLine && (
          <Typography.Paragraph
            className="mono"
            copyable={{ text: node.cmdLine }}
            style={{ fontSize: 12, marginTop: 6, marginBottom: 6, wordBreak: 'break-all', color: token.colorTextSecondary }}
          >
            {node.cmdLine}
          </Typography.Paragraph>
        )}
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
        {node.synthetic && (
          <Typography.Text type="secondary" style={{ display: 'block', fontSize: 12, marginTop: 4 }}>
            {t('graphProcSynthetic')}
          </Typography.Text>
        )}
      </div>

      {node.alerts && node.alerts.length > 0 && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          <Typography.Text type="secondary" style={{ fontSize: 12, fontWeight: 600 }}>
            {t('graphProcAlerts')} ({node.alerts.length})
          </Typography.Text>
          {node.alerts.map(a => (
            <div key={a.id} style={{ padding: '8px 10px', borderRadius: 8, background: token.colorErrorBg, border: `1px solid ${token.colorErrorBorder}` }}>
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
            width: 164,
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

/** 第 depth 层的左缩进：前 8 层每层 22px，更深的每层 10px，深链不把进程名挤没 */
const indentOf = (depth: number) => Math.min(depth, 8) * 22 + Math.max(depth - 8, 0) * 10

function ProcessChainPanel({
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

  const alertedIds = useMemo(() => nodes.filter(n => n.alerted).map(n => n.id), [nodes])
  const alertLineage = useMemo(() => alertLineageOf(alertedIds, edges), [alertedIds, edges])
  const hasNonAlertBranch = alertedIds.length > 0 && alertLineage.size < nodes.length
  const totalAlerts = useMemo(() => nodes.reduce((sum, n) => sum + (n.alerts?.length ?? 0), 0), [nodes])

  const [alertOnly, setAlertOnly] = useState(false)
  const [collapsed, setCollapsed] = useState<Set<string>>(() => new Set())
  const [selectedId, setSelectedId] = useState<string | null>(() => pickDefaultNodeId(nodes))

  useEffect(() => {
    setSelectedId(prev => (prev && nodes.some(n => n.id === prev) ? prev : pickDefaultNodeId(nodes)))
  }, [nodes])

  const rows = useMemo(
    () => buildRows(nodes, edges, alertOnly && hasNonAlertBranch ? alertLineage : null, collapsed),
    [nodes, edges, alertOnly, hasNonAlertBranch, alertLineage, collapsed],
  )

  const selectedNode = useMemo(
    () => {
      const visible = rows.map(r => r.node)
      const id = visible.some(n => n.id === selectedId) ? selectedId : pickDefaultNodeId(visible)
      return visible.find(n => n.id === id) ?? null
    },
    [selectedId, rows],
  )
  const selectedAncestors = useMemo(
    () => (selectedNode ? ancestorsOf([selectedNode.id], edges) : new Set<string>()),
    [selectedNode, edges],
  )

  const toggleCollapse = (id: string) => {
    setCollapsed(prev => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const paneHeight = fullscreen ? 'calc(90vh - 120px)' : 540

  return (
    <div>
      <Flex justify="space-between" align="center" wrap="wrap" gap={8} style={{ marginBottom: 10 }}>
        <Space size={10} wrap>
          <Typography.Text strong style={{ fontSize: 13 }}>{t('graphTreeChainTitle')}</Typography.Text>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {t('graphTreeStats', { procs: nodes.length, alerts: totalAlerts })}
          </Typography.Text>
        </Space>
        <Space size={8} wrap>
          {hasNonAlertBranch && (
            <Space size={6}>
              <Switch size="small" checked={alertOnly} onChange={setAlertOnly} />
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>{t('graphTreeAlertOnly')}</Typography.Text>
            </Space>
          )}
          {onRefresh && (
            <Tooltip title={t('refresh')}>
              <Button size="small" icon={<ReloadOutlined spin={refreshing} />} onClick={onRefresh} />
            </Tooltip>
          )}
          {!fullscreen && onOpenFullscreen && (
            <Tooltip title={t('graphExpand')}>
              <Button size="small" icon={<ExpandOutlined />} onClick={onOpenFullscreen} />
            </Tooltip>
          )}
        </Space>
      </Flex>

      <div
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          gap: 14,
          alignItems: 'stretch',
        }}
      >
        {/* 左侧：2D 自上而下缩进进程链 */}
        <div
          style={{
            flex: '1 1 310px',
            maxWidth: fullscreen ? 460 : 420,
            minHeight: 240,
            maxHeight: paneHeight,
            overflow: 'auto',
            padding: '10px 12px',
            borderRadius: 10,
            border: `1px solid ${token.colorBorderSecondary}`,
            background: token.colorBgContainer,
          }}
        >
          {rows.map(row => {
            const { node, depth, isLast, guides, hasChildren, collapsed: isCollapsed, deltaMs } = row
            const isSelected = selectedNode?.id === node.id
            const onAlertPath = node.alerted || alertLineage.has(node.id)
            const onSelectedPath = selectedAncestors.has(node.id)
            const sev = node.maxSeverity ?? 0
            const tone = sev >= 5
              ? { accent: token.colorError, bg: token.colorErrorBg, bgHover: token.colorErrorBgHover, text: token.colorErrorText }
              : sev >= 4
                ? { accent: token.colorWarning, bg: token.colorWarningBg, bgHover: token.colorWarningBgHover, text: token.colorWarningText }
                : { accent: token.colorInfo, bg: token.colorInfoBg, bgHover: token.colorInfoBgHover, text: token.colorInfoText }
            const lineColor = node.alerted
              ? tone.accent
              : onSelectedPath
                ? token.colorPrimary
                : token.colorBorder

            return (
              <div
                key={node.id}
                style={{
                  position: 'relative',
                  display: 'flex',
                  alignItems: 'center',
                  minHeight: 34,
                  paddingLeft: indentOf(depth),
                }}
              >
                {/* 祖先层延续竖线 */}
                {guides.map((show, lvl) =>
                  show ? (
                    <span
                      key={lvl}
                      aria-hidden
                      style={{
                        position: 'absolute',
                        left: indentOf(lvl) + 9,
                        top: 0,
                        bottom: 0,
                        width: 1,
                        background: token.colorBorderSecondary,
                      }}
                    />
                  ) : null,
                )}

                {/* 当前层直角连线（└─▸） */}
                {depth > 0 && (
                  <>
                    <span
                      aria-hidden
                      style={{
                        position: 'absolute',
                        left: indentOf(depth - 1) + 9,
                        top: 0,
                        height: isLast ? '50%' : '100%',
                        width: 1,
                        background: lineColor,
                      }}
                    />
                    <span
                      aria-hidden
                      style={{
                        position: 'absolute',
                        left: indentOf(depth - 1) + 9,
                        top: '50%',
                        width: indentOf(depth) - indentOf(depth - 1) - 10,
                        height: 1,
                        background: lineColor,
                      }}
                    />
                    <span
                      aria-hidden
                      style={{
                        position: 'absolute',
                        left: indentOf(depth) - 4,
                        top: 'calc(50% - 3px)',
                        width: 0,
                        height: 0,
                        borderTop: '3px solid transparent',
                        borderBottom: '3px solid transparent',
                        borderLeft: `5px solid ${lineColor}`,
                      }}
                    />
                  </>
                )}

                {/* 折叠/展开按钮或占位 */}
                {hasChildren ? (
                  <button
                    type="button"
                    aria-label={t(isCollapsed ? 'graphTreeExpandNode' : 'graphTreeCollapseNode')}
                    aria-expanded={!isCollapsed}
                    onClick={e => { e.stopPropagation(); toggleCollapse(node.id) }}
                    style={{
                      border: 'none',
                      background: 'transparent',
                      padding: 0,
                      width: 16,
                      height: 16,
                      marginRight: 2,
                      cursor: 'pointer',
                      color: token.colorTextTertiary,
                      display: 'inline-flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      flexShrink: 0,
                    }}
                  >
                    {isCollapsed ? <CaretRightOutlined style={{ fontSize: 10 }} /> : <CaretDownOutlined style={{ fontSize: 10 }} />}
                  </button>
                ) : (
                  <span style={{ width: 6, flexShrink: 0 }} />
                )}

                {/* 进程节点块 */}
                <Tooltip
                  title={
                    <div style={{ fontSize: 12 }}>
                      <div className="mono">{node.executable || node.name}{node.pid ? ` (PID ${node.pid})` : ''}</div>
                      {node.cmdLine && <div className="mono" style={{ opacity: 0.85, marginTop: 2 }}>{node.cmdLine}</div>}
                    </div>
                  }
                  mouseEnterDelay={0.4}
                >
                  <button
                    type="button"
                    onClick={() => setSelectedId(node.id)}
                    aria-pressed={isSelected}
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: 6,
                      maxWidth: '100%',
                      padding: node.alerted ? '4px 10px' : '3px 8px',
                      margin: '2px 0',
                      borderRadius: 6,
                      cursor: 'pointer',
                      textAlign: 'left',
                      fontSize: 13,
                      lineHeight: 1.35,
                      border: node.alerted
                        ? `1.5px ${node.synthetic ? 'dashed' : 'solid'} ${tone.accent}`
                        : isSelected
                          ? `1px ${node.synthetic ? 'dashed' : 'solid'} ${token.colorPrimary}`
                          : node.synthetic ? `1px dashed ${token.colorBorder}` : '1px solid transparent',
                      background: node.alerted
                        ? (isSelected ? tone.bgHover : tone.bg)
                        : isSelected
                          ? token.colorPrimaryBg
                          : 'transparent',
                      color: node.alerted
                        ? tone.text
                        : onAlertPath
                          ? token.colorText
                          : token.colorTextSecondary,
                      fontWeight: node.alerted || isSelected ? 600 : 400,
                      fontStyle: node.synthetic ? 'italic' : undefined,
                      opacity: node.terminated && !node.alerted && !isSelected ? 0.6 : undefined,
                      transition: 'background 0.15s, border-color 0.15s',
                    }}
                  >
                    {node.alerted ? (
                      <WarningFilled style={{ color: tone.accent, fontSize: 13, flexShrink: 0 }} />
                    ) : (
                      <span
                        aria-hidden
                        style={{
                          width: 7,
                          height: 7,
                          borderRadius: '50%',
                          border: `1.5px solid ${isSelected ? token.colorPrimary : token.colorTextTertiary}`,
                          background: isSelected ? token.colorPrimary : token.colorBgContainer,
                          flexShrink: 0,
                        }}
                      />
                    )}
                    <span className="mono" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {node.container ? `${node.container}/${node.name}` : node.name}
                    </span>
                    {node.alerts && node.alerts.length > 1 ? (
                      <span style={{ fontSize: 11, color: tone.accent, flexShrink: 0 }}>!{node.alerts.length}</span>
                    ) : null}
                    {node.pid ? (
                      <span className="mono" style={{ fontSize: 11, color: token.colorTextTertiary, flexShrink: 0 }}>
                        {node.pid}
                      </span>
                    ) : null}
                    {deltaMs != null && depth > 0 && (
                      <span className="mono" style={{ fontSize: 11, color: token.colorTextQuaternary, flexShrink: 0 }}>
                        {formatDelta(deltaMs)}
                      </span>
                    )}
                  </button>
                </Tooltip>
              </div>
            )
          })}
        </div>

        {/* 右侧：常驻进程详情面板 */}
        <div
          style={{
            flex: '2 1 420px',
            minWidth: 0,
            minHeight: 240,
            maxHeight: paneHeight,
            overflow: 'auto',
            padding: '12px 14px',
            borderRadius: 10,
            border: `1px solid ${token.colorBorderSecondary}`,
            background: token.colorBgContainer,
          }}
        >
          {selectedNode ? (
            <ProcessDetailBody key={selectedNode.id} node={selectedNode} incidentId={incidentId} canAct={canAct} />
          ) : (
            <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t('graphTreeSelectHint')} />
          )}
        </div>
      </div>

      {data.truncated && (
        <Alert type="info" showIcon style={{ marginTop: 10 }} title={t('graphTreeTruncated', { n: nodes.length })} />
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
      <ProcessChainPanel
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
        <ProcessChainPanel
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
