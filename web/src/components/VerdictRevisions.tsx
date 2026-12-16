import { DiffOutlined, HistoryOutlined } from '@ant-design/icons'
import { useQuery } from '@tanstack/react-query'
import { Button, Col, Collapse, Empty, Modal, Row, Skeleton, Space, Tag } from 'antd'
import { useState } from 'react'
import { fetchIncidentRevisions, type VerdictRevisionRow } from '../api'
import { useI18n, type MsgKey } from '../i18n'
import { LoadError } from './LoadError'
import { normalizeVerdictText } from './VerdictCard'
import { fmtTime } from './format'
import styles from './AIWorkspaces.module.css'

const SOURCE_LABEL: Record<VerdictRevisionRow['source'], { key: MsgKey; color: string }> = {
  triage: { key: 'revSourceTriage', color: 'blue' },
  retriage: { key: 'revSourceRetriage', color: 'cyan' },
  enrichment: { key: 'revSourceEnrichment', color: 'purple' },
  copilot_followup: { key: 'revSourceFollowup', color: 'gold' },
}

const VERDICT_LABEL: Record<string, { key: MsgKey; color: string }> = {
  malicious: { key: 'verdictMalicious', color: 'error' },
  suspicious: { key: 'verdictSuspicious', color: 'warning' },
  benign: { key: 'verdictBenign', color: 'success' },
}

export function VerdictRevisions({ incidentId }: { incidentId: string }) {
  const { t } = useI18n()
  const [diffPair, setDiffPair] = useState<{ cur: VerdictRevisionRow; prev: VerdictRevisionRow } | null>(null)
  const query = useQuery({
    queryKey: ['incident-revisions', incidentId],
    queryFn: () => fetchIncidentRevisions(incidentId),
  })

  if (query.isPending) return <Skeleton active paragraph={{ rows: 6 }} />
  if (query.isError) return <LoadError error={query.error} onRetry={() => void query.refetch()} />

  const rows = query.data ?? []
  if (rows.length === 0) {
    return (
      <div className={styles.panel}>
        <div className={styles.panelBody}>
          <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t('revEmpty')} />
        </div>
      </div>
    )
  }

  return (
    <>
      <div className={styles.panel}>
        <div className={styles.panelHead}>
          <div className={styles.panelHeadLeft}>
            <HistoryOutlined style={{ color: 'var(--ant-color-text-secondary)' }} />
            <span className={styles.panelTitle}>{t('incTabRevisions')}</span>
            <span className={styles.monoPill}>{t('revTotal', { n: rows.length })}</span>
          </div>
        </div>
        <div className={styles.panelBody}>
          <div className={styles.revList}>
            {rows.map((row, idx) => {
              const prev = rows[idx + 1]
              const src = SOURCE_LABEL[row.source] ?? { key: 'revSourceTriage', color: 'default' }
              const vm = VERDICT_LABEL[row.verdict]
              const conf = Math.round(row.confidence ?? 0)
              const prevConf = prev ? Math.round(prev.confidence ?? 0) : null
              const confDelta = prevConf !== null ? conf - prevConf : 0
              return (
                <div key={row.id} className={styles.revItem} data-current={idx === 0 ? 'true' : undefined}>
                  <div className={styles.revHead}>
                    <div className={styles.revHeadLeft}>
                      <span className={styles.revNo}>v{row.revision_no}</span>
                      {idx === 0 && <Tag color="blue" style={{ margin: 0 }}>{t('revCurrentBadge')}</Tag>}
                      <Tag color={src.color} style={{ margin: 0 }}>{t(src.key)}</Tag>
                      {row.verdict && (
                        <Tag color={vm?.color ?? 'default'} style={{ margin: 0 }}>
                          {vm ? t(vm.key) : row.verdict} · {conf}%
                        </Tag>
                      )}
                      {confDelta !== 0 && prevConf !== null && (
                        <span className={styles.monoPill}>
                          {prevConf} → {conf}
                        </span>
                      )}
                      {row.downgrade_source && (
                        <Tag color="warning" style={{ margin: 0 }}>{t('revDowngrade')} ({row.downgrade_source})</Tag>
                      )}
                    </div>
                    <Space size={10} wrap>
                      <span className={styles.revMeta}>{row.actor} · {fmtTime(row.created_at)}</span>
                      {prev && (
                        <Button size="small" icon={<DiffOutlined />} onClick={() => setDiffPair({ cur: row, prev })}>
                          {t('revCompareWithPrev')}
                        </Button>
                      )}
                    </Space>
                  </div>

                  {row.change_summary && <div className={styles.revChangeNote}>{row.change_summary}</div>}
                  <div className={styles.revSummary}>{normalizeVerdictText(row.summary)}</div>
                </div>
              )
            })}
          </div>
        </div>
      </div>

      <Modal
        open={!!diffPair}
        title={diffPair ? `${t('revCompareTitle')}：v${diffPair.prev.revision_no} → v${diffPair.cur.revision_no}` : t('revCompareTitle')}
        width={940}
        footer={null}
        onCancel={() => setDiffPair(null)}
      >
        {diffPair && (
          <Space orientation="vertical" size={14} style={{ width: '100%' }}>
            <Row gutter={[14, 14]}>
              {[diffPair.prev, diffPair.cur].map((item, i) => {
                const vm = VERDICT_LABEL[item.verdict]
                return (
                  <Col xs={24} md={12} key={item.id}>
                    <div className={styles.revItem} data-current={i === 1 ? 'true' : undefined}>
                      <div className={styles.revHead}>
                        <div className={styles.revHeadLeft}>
                          <span className={styles.revNo}>v{item.revision_no}</span>
                          <Tag color={vm?.color ?? 'default'} style={{ margin: 0 }}>{vm ? t(vm.key) : item.verdict} · {Math.round(item.confidence ?? 0)}%</Tag>
                        </div>
                        <span className={styles.revMeta}>{fmtTime(item.created_at)}</span>
                      </div>
                      <div className={styles.revSummary}>{normalizeVerdictText(item.summary)}</div>
                    </div>
                  </Col>
                )
              })}
            </Row>
            <Collapse
              size="small"
              items={[{
                key: 'raw-json',
                label: t('revFullJson'),
                children: (
                  <Row gutter={[12, 12]}>
                    <Col xs={24} md={12}>
                      <pre className="json-block" style={{ maxHeight: 340, margin: 0 }}>
                        {JSON.stringify(diffPair.prev.verdict_json, null, 2)}
                      </pre>
                    </Col>
                    <Col xs={24} md={12}>
                      <pre className="json-block" style={{ maxHeight: 340, margin: 0 }}>
                        {JSON.stringify(diffPair.cur.verdict_json, null, 2)}
                      </pre>
                    </Col>
                  </Row>
                ),
              }]}
            />
          </Space>
        )}
      </Modal>
    </>
  )
}
