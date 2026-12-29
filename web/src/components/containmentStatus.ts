import type { BlockVerify, Containment, ContainmentState } from '../api'
import type { MsgKey } from '../i18n'

export const STATE: Record<ContainmentState, { key: MsgKey; color: string }> = {
  pending: { key: 'cmtPending', color: 'processing' },
  active: { key: 'cmtActive', color: 'red' },
  executed: { key: 'cmtExecuted', color: 'volcano' },
  expired: { key: 'cmtExpired', color: 'default' },
  lifted: { key: 'cmtLifted', color: 'default' },
  held: { key: 'cmtHeld', color: 'gold' },
  skipped: { key: 'cmtSkipped', color: 'default' },
  failed: { key: 'cmtFailed', color: 'warning' },
  proposed: { key: 'cmtProposed', color: 'orange' },
  declined: { key: 'cmtDeclined', color: 'default' },
}

// 封在 WAF 上，而不是网关主机的 agent 上
export const onWAF = (c: Containment) => !!c.executor && c.kind !== 'block_network'
// WAF 还没取走的封锁，解除就是直接取消
export const cancellable = (c: Containment) => onWAF(c) && c.state === 'pending' && c.commandStatus === 'pending'

const LIFT_PROGRESS: Record<string, MsgKey> = { pending: 'cmtLiftWaiting', sent: 'cmtLiftTaken', unknown: 'cmtLiftNoReceipt' }

// 交给 AI 审批的 WAF、网关封锁；人也可以抢先批准或驳回
const AI_REVIEW = 'ai:review'

// WAF 上的封锁与解封都要等对方来取，按指令状态细分；其余处置照旧
export const stateKey = (c: Containment): MsgKey => {
  if (c.state === 'proposed' && c.signal === AI_REVIEW) return 'cmtAIReviewing'
  if (!onWAF(c) || (c.state !== 'pending' && c.state !== 'active')) return STATE[c.state].key
  if (c.liftStatus && LIFT_PROGRESS[c.liftStatus]) return LIFT_PROGRESS[c.liftStatus]
  if (c.state === 'active') return STATE.active.key
  return c.commandStatus === 'sent' ? 'cmtTaken' : c.commandStatus === 'unknown' ? 'cmtNoReceipt' : c.commandStatus === 'pending' ? 'cmtWaiting' : STATE.pending.key
}

// 解除之后按服务端返回的最新状态说话：任务作废了才算取消
export const liftResult = (c: Containment): MsgKey => {
  if (!onWAF(c)) return 'cmtLiftDone'
  if (c.state === 'lifted') return c.commandStatus === 'failed' ? 'cmtCancelDone' : 'cmtLiftConfirmed'
  return LIFT_PROGRESS[c.liftStatus ?? ''] ?? 'cmtLiftDone'
}

// 网关封锁生效后回查流量的结果
export const VERIFY: Record<BlockVerify, { label: MsgKey; hint: MsgKey; type: 'success' | 'secondary' | 'warning' | 'danger' }> = {
  blocked: { label: 'cmtVerifyBlocked', hint: 'cmtVerifyBlockedHint', type: 'success' },
  quiet: { label: 'cmtVerifyQuiet', hint: 'cmtVerifyQuietHint', type: 'secondary' },
  answered: { label: 'cmtVerifyAnswered', hint: 'cmtVerifyAnsweredHint', type: 'danger' },
  elsewhere: { label: 'cmtVerifyElsewhere', hint: 'cmtVerifyElsewhereHint', type: 'warning' },
  unknown: { label: 'cmtVerifyUnknown', hint: 'cmtVerifyUnknownHint', type: 'secondary' },
}
