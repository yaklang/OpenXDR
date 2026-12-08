import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react'
import type { AttachedContext } from '../api'

export interface OpenCopilotOptions {
  prompt?: string
  attached?: AttachedContext | null
  fullscreen?: boolean
  sessionId?: string | null
}

interface CopilotContextValue {
  open: boolean
  fullscreen: boolean
  viewSessionId: string | null
  attached: AttachedContext | null
  pageContext: AttachedContext | null
  detachedByUser: boolean
  draft: string
  focusNonce: number
  openCopilot: (opts?: OpenCopilotOptions) => void
  openSession: (sessionId: string, opts?: Omit<OpenCopilotOptions, 'sessionId'>) => void
  closeCopilot: () => void
  setFullscreen: (v: boolean) => void
  toggleFullscreen: () => void
  setDraft: (v: string) => void
  clearViewSession: () => void
  registerPageContext: (ctx: AttachedContext | null) => void
  detachContext: () => void
  reattachContext: () => void
}

const CopilotCtx = createContext<CopilotContextValue | null>(null)

export function CopilotProvider({ children }: { children: ReactNode }) {
  const [open, setOpen] = useState(false)
  const [fullscreen, setFullscreen] = useState(false)
  const [viewSessionId, setViewSessionId] = useState<string | null>(null)
  const [pageContext, setPageContext] = useState<AttachedContext | null>(null)
  const [explicitAttached, setExplicitAttached] = useState<AttachedContext | null>(null)
  const [detachedByUser, setDetachedByUser] = useState(false)
  const [draft, setDraft] = useState('')
  const [focusNonce, setFocusNonce] = useState(0)

  const registerPageContext = useCallback((ctx: AttachedContext | null) => {
    setPageContext(prev => {
      if (prev?.kind === ctx?.kind && prev?.id === ctx?.id && prev?.label === ctx?.label) return prev
      const identityChanged = prev?.kind !== ctx?.kind || prev?.id !== ctx?.id
      if (identityChanged) {
        setExplicitAttached(null)
        setDetachedByUser(false)
      }
      return ctx
    })
  }, [])

  // 任何外部入口只能唤起 Copilot 并预填可编辑草稿，严禁静默自动发送，最终由人工决定是否发出
  const openCopilot = useCallback((opts?: OpenCopilotOptions) => {
    setOpen(true)
    if (opts?.fullscreen !== undefined) setFullscreen(opts.fullscreen)
    if (opts?.sessionId !== undefined) setViewSessionId(opts.sessionId)
    else if (opts?.prompt !== undefined || opts?.attached !== undefined) setViewSessionId(null)
    if (opts?.attached !== undefined) {
      setExplicitAttached(opts.attached)
      setDetachedByUser(opts.attached === null)
    }
    if (opts?.prompt !== undefined) {
      setDraft(opts.prompt)
      setFocusNonce(n => n + 1)
    }
  }, [])

  const openSession = useCallback((sessionId: string, opts?: Omit<OpenCopilotOptions, 'sessionId'>) => {
    openCopilot({ ...opts, sessionId })
  }, [openCopilot])

  const closeCopilot = useCallback(() => {
    setOpen(false)
  }, [])

  const toggleFullscreen = useCallback(() => {
    setFullscreen(f => !f)
  }, [])

  const clearViewSession = useCallback(() => setViewSessionId(null), [])
  const detachContext = useCallback(() => {
    setExplicitAttached(null)
    setDetachedByUser(true)
  }, [])
  const reattachContext = useCallback(() => setDetachedByUser(false), [])

  // 全局事件监听：方便 LiveAgentBar、快捷键（N）与遗留路由跳转唤起悬浮 Copilot
  useEffect(() => {
    const onEvent = (e: Event) => {
      const detail = (e as CustomEvent<OpenCopilotOptions>).detail
      openCopilot(detail)
    }
    window.addEventListener('openxdr:open-copilot', onEvent)
    return () => window.removeEventListener('openxdr:open-copilot', onEvent)
  }, [openCopilot])

  const attached = detachedByUser ? null : (explicitAttached ?? pageContext)

  const value = useMemo<CopilotContextValue>(() => ({
    open,
    fullscreen,
    viewSessionId,
    attached,
    pageContext,
    detachedByUser,
    draft,
    focusNonce,
    openCopilot,
    openSession,
    closeCopilot,
    setFullscreen,
    toggleFullscreen,
    setDraft,
    clearViewSession,
    registerPageContext,
    detachContext,
    reattachContext,
  }), [
    open, fullscreen, viewSessionId, attached, pageContext, detachedByUser, draft, focusNonce,
    openCopilot, openSession, closeCopilot, toggleFullscreen, clearViewSession,
    registerPageContext, detachContext, reattachContext,
  ])

  return <CopilotCtx.Provider value={value}>{children}</CopilotCtx.Provider>
}

export function useCopilot() {
  const ctx = useContext(CopilotCtx)
  if (!ctx) throw new Error('useCopilot must be used inside CopilotProvider')
  return ctx
}

// 业务页面调用：在进入详情页/选中实体时自动登记当前焦点，离开时自动清空。
export function useCopilotContext(ctx: AttachedContext | null) {
  const { registerPageContext } = useCopilot()
  const kind = ctx?.kind
  const id = ctx?.id
  const label = ctx?.label
  useEffect(() => {
    if (kind && id) registerPageContext({ kind, id, label })
    else registerPageContext(null)
    return () => registerPageContext(null)
  }, [kind, id, label, registerPageContext])
}
