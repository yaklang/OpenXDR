import { AlertOutlined, ToolOutlined } from '@ant-design/icons'
import { useQueries, useQuery, useQueryClient } from '@tanstack/react-query'
import { App, Button, Collapse, Space, Tag, Typography } from 'antd'
import { useState } from 'react'
import { Link } from 'react-router'
import { fetchFindingsByID, fetchIncident, setFindingStatus, setIncidentStatus, type AttachedContext } from '../api'
import { useCopilot } from '../app/copilot'
import { useCanAct, useSession } from '../app/session'
import { useI18n, type MsgKey } from '../i18n'
import { ResolveModal } from './ResolveModal'
import { LoadError } from './LoadError'
import { IncidentStatusTag, SeverityTag, errText } from './format'
import { agreesWithAI, proposalNote, verdictStatus } from './verdict'

// 对话只看组内角色（后端同口径）
export function useCanChat() {
  const { groups } = useSession()
  return (groupId: string | null | undefined) => {
    const role = groups.find(g => g.id === groupId)?.role
    return role === 'admin' || role === 'analyst'
  }
}

// 统一唤起 Orchestrator Copilot 并填充可编辑草稿：
// 绝不静默自动发送，也绝不直连后台细分任务会话；由人工审阅/调整草稿后决定是否发出。
export function useHandoff() {
  const { setGroupId } = useSession()
  const copilot = useCopilot()
  const start = (
    groupId: string,
    subjects: string[],
    title: string,
    prompt: string,
    explicitAttached?: AttachedContext | null,
  ) => {
    setGroupId(groupId)
    let attached: AttachedContext | null | undefined = explicitAttached
    if (attached === undefined) {
      if (subjects.length === 1) {
        const [kind, id] = subjects[0].split(':')
        if ((kind === 'incident' || kind === 'finding' || kind === 'asset') && id) {
          attached = { kind, id, label: title }
        }
      } else if (subjects.length > 1) {
        // 多选对象时取消单个页面焦点，避免草稿清单与旧单对象胶囊冲突
        attached = null
      }
    }
    copilot.openCopilot({
      sessionId: null,
      attached,
      prompt,
    })
  }
  return { start, busy: false }
}

// 对话页顶部：本会话在处理的事件与待办，当前状态一眼可见，处理完就地结案或标记
export function SubjectsBar({ subjects, groupId }: { subjects: string[]; groupId: string }) {
  const { t } = useI18n()
  const { message } = App.useApp()
  const client = useQueryClient()
  const canAct = useCanAct()(groupId)
  const [resolving, setResolving] = useState<{ kind: 'incident' | 'finding'; id: string; next: string; title: string } | null>(null)
  const parsed = subjects.map(s => s.split(':') as ['incident' | 'finding', string])
  const incidents = useQueries({
    queries: parsed.filter(([k]) => k === 'incident').map(([, id]) => ({ queryKey: ['incident', id], queryFn: () => fetchIncident(id), refetchInterval: 15_000 })),
  })
  const findingIds = parsed.filter(([k]) => k === 'finding').map(([, id]) => id)
  const findings = useQuery({ queryKey: ['findings', 'subjects', findingIds], queryFn: () => fetchFindingsByID(findingIds), enabled: findingIds.length > 0, refetchInterval: 15_000 })
  const failed = [...incidents, findings].filter(q => q.isError)
  // 结案弹窗与事件页同口径：预填结论相同的 AI 结案建议，与研判一致时理由选填、相反时提示
  const incident = resolving?.kind === 'incident' ? incidents.find(q => q.data?.id === resolving.id)?.data : undefined
  const next = incident ? (resolving?.next as 'closed' | 'authorized' | 'false_positive') : null

  const submit = async (note: string) => {
    if (!resolving) return
    try {
      if (resolving.kind === 'incident') await setIncidentStatus(resolving.id, resolving.next, note)
      else await setFindingStatus(resolving.id, resolving.next, note)
    } catch (e) {
      message.error(errText(e, t))
      throw e
    }
    client.invalidateQueries({ queryKey: [resolving.kind, resolving.id] })
    client.invalidateQueries({ queryKey: ['incidents'] })
    client.invalidateQueries({ queryKey: ['findings'] })
    setResolving(null)
  }

  const rows = [
    ...incidents.map(q => q.data).filter(i => !!i).map(i => {
      const done = i.status === 'closed' || i.status === 'authorized' || i.status === 'false_positive'
      const title = i.title ?? i.id
      return (
        <div key={i.id} className="subject-row">
          <AlertOutlined />
          <SeverityTag value={i.severity} />
          <Link to={`/incidents/${i.id}`} className="subject-title"><Typography.Text ellipsis>{title}</Typography.Text></Link>
          <IncidentStatusTag value={i.status} retriage={i.retriage} triageStartedAt={i.triageStartedAt} />
          {canAct && !done && (
            <Space size={0}>
              <Button type="link" size="small" onClick={() => setResolving({ kind: 'incident', id: i.id, next: 'closed', title })}>{t('markTrue')}</Button>
              <Button type="link" size="small" onClick={() => setResolving({ kind: 'incident', id: i.id, next: 'authorized', title })}>{t('markAuthorizedShort')}</Button>
              <Button type="link" size="small" danger onClick={() => setResolving({ kind: 'incident', id: i.id, next: 'false_positive', title })}>{t('markFpShort')}</Button>
            </Space>
          )}
        </div>
      )
    }),
    ...(findings.data ?? []).filter(f => findingIds.includes(f.id)).map(f => (
      <div key={f.id} className="subject-row">
        <ToolOutlined />
        <Typography.Text type="secondary">{f.hostname}</Typography.Text>
        <Link to={`/findings?${new URLSearchParams({ ids: f.id, status: 'all' })}`} className="subject-title"><Typography.Text ellipsis>{f.title}</Typography.Text></Link>
        <Tag>{t(FINDING_STATUS[f.status])}</Tag>
        {canAct && f.status === 'open' && (
          <Space size={0}>
            <Button type="link" size="small" onClick={() => setResolving({ kind: 'finding', id: f.id, next: 'resolved', title: f.title })}>{t('markResolved')}</Button>
            <Button type="link" size="small" onClick={() => setResolving({ kind: 'finding', id: f.id, next: 'ignored', title: f.title })}>{t('markIgnored')}</Button>
          </Space>
        )}
      </div>
    )),
  ]

  return (
    <>
      <Collapse size="small" defaultActiveKey={['s']} className="subjects-bar" bordered={false}
        items={[{ key: 's', label: t('subjectsTitle', { n: subjects.length }), children: <>{failed.length > 0 && <LoadError error={failed[0].error} onRetry={() => failed.forEach(q => q.refetch())} />}{rows}</> }]} />
      <ResolveModal
        open={!!resolving}
        title={`${t(resolving ? RESOLVE_TITLE[resolving.next] : 'resolveClosedTitle')} · ${resolving?.title ?? ''}`}
        hint={t(resolving?.kind === 'finding' ? (resolving.next === 'ignored' ? 'findingIgnoreHint' : 'findingResolveHint') : 'resolveHint')}
        initialNote={incident ? proposalNote([incident], next) : undefined}
        optional={!!incident && agreesWithAI(incident.aiVerdict, next)}
        contradicts={!!incident && !!verdictStatus(incident.aiVerdict) && !agreesWithAI(incident.aiVerdict, next)}
        onCancel={() => setResolving(null)}
        onSubmit={submit}
      />
    </>
  )
}

const FINDING_STATUS: Record<string, MsgKey> = { open: 'findingOpen', resolved: 'findingResolved', ignored: 'findingIgnored' }
const RESOLVE_TITLE: Record<string, MsgKey> = {
  closed: 'resolveClosedTitle', authorized: 'resolveAuthorizedTitle', false_positive: 'resolveFpTitle', resolved: 'findingResolveTitle', ignored: 'findingIgnoreTitle',
}
