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

let currentSnapshot: LiveAgentsSnapshot = EMPTY_LIVE_AGENTS
const listeners = new Set<() => void>()

export function publishLiveAgentsSnapshot(next: LiveAgentsSnapshot): void {
  currentSnapshot = {
    ...next,
    solarisVersion: next.solarisVersion || currentSnapshot.solarisVersion,
    runs: Array.isArray(next.runs) ? next.runs : [],
  }
  for (const listener of listeners) listener()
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

export function useLiveAgentsSnapshot(): LiveAgentsSnapshot {
  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot)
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
    if (!segs.includes('active') && done < segs.length) segs[done] = 'active'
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
