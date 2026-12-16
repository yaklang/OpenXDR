// 全局实时 AI 运行态的共享 store：数据（快照与连接状态）只由 LiveAgentBar 写入，
// 连接生命周期（HTTP 首屏、SSE 订阅与重连）也由它负责；store 本身只存值、通知订阅者。
import { useSyncExternalStore } from 'react'
import type { LiveAgentsSnapshot, TelemetryRun } from '../api'

export type SegState = 'done' | 'active' | 'pending'

export interface TaskBoardItemLite {
  id?: string
  title?: string
  activeLabel?: string
  status?: string
}

export const EMPTY_LIVE_AGENTS: LiveAgentsSnapshot = {
  status: 'idle',
  activeCount: 0,
  telemetryVersion: 0,
  runs: [],
}

export type LiveConnectionState = 'connecting' | 'live' | 'reconnecting'

let currentSnapshot: LiveAgentsSnapshot = EMPTY_LIVE_AGENTS
let currentConnection: LiveConnectionState = 'connecting'
const runsById = new Map<string, TelemetryRun>()
const listeners = new Set<() => void>()

function notify(): void {
  for (const listener of listeners) listener()
}

export function publishLiveAgentsSnapshot(next: LiveAgentsSnapshot): void {
  currentSnapshot = {
    ...next,
    solarisVersion: next.solarisVersion || currentSnapshot.solarisVersion,
    runs: Array.isArray(next.runs) ? next.runs : [],
  }
  runsById.clear()
  for (const run of currentSnapshot.runs) {
    if (run.entityId) runsById.set(run.entityId, run)
    if (run.sessionId) runsById.set(run.sessionId, run)
  }
  notify()
}

export function publishLiveConnection(next: LiveConnectionState): void {
  if (next === currentConnection) return
  currentConnection = next
  notify()
}

// 登出或订阅方卸载时清空，避免换账号后短暂看到上一个账号的运行态
export function resetLiveAgents(): void {
  currentSnapshot = EMPTY_LIVE_AGENTS
  runsById.clear()
  currentConnection = 'connecting'
  notify()
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}

function getSnapshot(): LiveAgentsSnapshot {
  return currentSnapshot
}

function getConnection(): LiveConnectionState {
  return currentConnection
}

export function useLiveAgentsSnapshot(): LiveAgentsSnapshot {
  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot)
}

export function useLiveConnection(): LiveConnectionState {
  return useSyncExternalStore(subscribe, getConnection, getConnection)
}

// 只有运行中的任务卡片订阅自己的会话。断线时忽略旧快照，让卡片恢复轮询。
export function useLiveTaskRun(sessionId: string | null) {
  const getRun = () => currentConnection === 'live' && sessionId
    ? runsById.get(sessionId) ?? runsById.get(`chat-${sessionId}`)
    : undefined
  return useSyncExternalStore(subscribe, getRun, getRun)
}

export function isScheduledTaskRun(run: TelemetryRun): boolean {
  return run.kind === 'task' || run.entityKind === 'task_run'
}

export function shortModel(model?: string): string {
  const raw = (model || '').trim()
  if (!raw) return ''
  const parts = raw.split('/').filter(Boolean)
  return parts[parts.length - 1] || raw
}

export function buildTelemetrySegments(run: TelemetryRun): {
  segments: SegState[]
  done: number
  total: number
  hasBoard: boolean
  items: TaskBoardItemLite[]
} {
  const items = Array.isArray(run.taskBoard?.items)
    ? (run.taskBoard!.items as TaskBoardItemLite[])
    : []
  if (items.length > 0) {
    const segs: SegState[] = items.map(it =>
      it.status === 'done' || it.status === 'skipped'
        ? 'done'
        : it.status === 'in_progress' || it.status === 'blocked'
          ? 'active'
          : 'pending',
    )
    const done = segs.filter(s => s === 'done').length
    if (!segs.includes('active') && done < segs.length) segs[segs.indexOf('pending')] = 'active'
    return { segments: segs, done, total: segs.length, hasBoard: true, items }
  }
  const steps = run.steps ?? []
  const hasSteps = steps.length > 0
  const allDone = hasSteps && steps.every(s => s.status !== 'running')
  const segs: SegState[] = allDone
    ? ['done', 'done', 'active']
    : hasSteps
      ? ['done', 'active', 'pending']
      : ['active', 'pending', 'pending']
  return {
    segments: segs,
    done: segs.filter(s => s === 'done').length,
    total: segs.length,
    hasBoard: false,
    items: [],
  }
}

export function formatClock(startedAt: number, nowMs: number): string {
  const sec = Math.max(0, Math.floor((nowMs - startedAt) / 1000))
  const m = Math.floor(sec / 60)
  const s = String(sec % 60).padStart(2, '0')
  return `${m}:${s}`
}
