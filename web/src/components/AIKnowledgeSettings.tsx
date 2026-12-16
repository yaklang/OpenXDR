import {
  CheckCircleOutlined,
  DeleteOutlined,
  PlusOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
  SaveOutlined,
  SearchOutlined,
  UploadOutlined,
} from '@ant-design/icons'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Alert,
  App,
  Button,
  Form,
  Input,
  Modal,
  Popconfirm,
  Segmented,
  Skeleton,
  Space,
  Switch,
  Tag,
  Typography,
} from 'antd'
import { useEffect, useMemo, useRef, useState } from 'react'
import {
  createAISkill,
  deleteAISkill,
  fetchAIPolicies,
  fetchAISkills,
  resetAISkill,
  saveAIPolicy,
  updateAISkill,
  type AISkillRow,
} from '../api'
import { useI18n } from '../i18n'
import { LoadError } from './LoadError'
import { Markdown } from './Markdown'
import { errText, fmtTime } from './format'
import styles from './AIWorkspaces.module.css'

export function AIKnowledgeSettings() {
  const { t } = useI18n()
  const { message } = App.useApp()
  const client = useQueryClient()

  // L1' Defense Scope Policy
  const policiesQuery = useQuery({ queryKey: ['ai-policies'], queryFn: fetchAIPolicies })
  const globalPolicy = policiesQuery.data?.find(p => p.scope_key === 'global')
  const [policyContent, setPolicyContent] = useState('')
  const [policyMode, setPolicyMode] = useState<'edit' | 'preview'>('edit')
  const syncedPolicyKeyRef = useRef<string | null>(null)
  const fileInputRef = useRef<HTMLInputElement | null>(null)

  useEffect(() => {
    if (!globalPolicy) return
    const key = `${globalPolicy.id}:${globalPolicy.version}`
    if (syncedPolicyKeyRef.current !== key) {
      syncedPolicyKeyRef.current = key
      setPolicyContent(globalPolicy.content ?? '')
    }
  }, [globalPolicy])

  const policyDirty = policyContent !== (globalPolicy?.content ?? '')

  const savePolicyMut = useMutation({
    mutationFn: () => saveAIPolicy('global', { title: globalPolicy?.title || '全局组织防御策略', content: policyContent }),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['ai-policies'] })
      message.success(t('policySaved'))
    },
    onError: e => message.error(errText(e, t)),
  })

  // L2/L3 Skills (Sentinel Master-Detail Workbench)
  const skillsQuery = useQuery({ queryKey: ['ai-skills'], queryFn: fetchAISkills })
  const allSkills = useMemo(() => skillsQuery.data?.items ?? [], [skillsQuery.data?.items])
  const [search, setSearch] = useState('')
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [skillViewMode, setSkillViewMode] = useState<'edit' | 'preview'>('edit')
  const [draftName, setDraftName] = useState('')
  const [draftDesc, setDraftDesc] = useState('')
  const [draftWhen, setDraftWhen] = useState('')
  const [draftMarkdown, setDraftMarkdown] = useState('')

  const [createOpen, setCreateOpen] = useState(false)
  const [createForm] = Form.useForm<{ skillId: string; name: string; description: string; whenToUse: string; markdown: string }>()

  const filteredSkills = useMemo(() => {
    const q = search.trim().toLowerCase()
    if (!q) return allSkills
    return allSkills.filter(
      s =>
        (s.skill_id ?? '').toLowerCase().includes(q) ||
        (s.name ?? '').toLowerCase().includes(q) ||
        (s.description ?? '').toLowerCase().includes(q),
    )
  }, [allSkills, search])

  const builtinSkills = useMemo(() => filteredSkills.filter(s => s.builtin), [filteredSkills])
  const customSkills = useMemo(() => filteredSkills.filter(s => !s.builtin), [filteredSkills])

  const activeSkill: AISkillRow | null = useMemo(() => {
    if (selectedId) {
      const hit = allSkills.find(s => s.id === selectedId)
      if (hit) return hit
    }
    return allSkills[0] ?? null
  }, [allSkills, selectedId])

  const syncedSkillKeyRef = useRef<string | null>(null)
  useEffect(() => {
    if (!activeSkill) return
    const key = `${activeSkill.id}:${activeSkill.version}`
    if (syncedSkillKeyRef.current !== key) {
      syncedSkillKeyRef.current = key
      setDraftName(activeSkill.name ?? '')
      setDraftDesc(activeSkill.description ?? '')
      setDraftWhen(activeSkill.when_to_use ?? '')
      setDraftMarkdown(activeSkill.markdown ?? '')
    }
  }, [activeSkill])

  const skillDirty = !!activeSkill && (
    draftName !== (activeSkill.name ?? '') ||
    draftDesc !== (activeSkill.description ?? '') ||
    draftWhen !== (activeSkill.when_to_use ?? '') ||
    draftMarkdown !== (activeSkill.markdown ?? '')
  )

  const saveSkillMut = useMutation({
    mutationFn: async () => {
      if (!activeSkill) return
      return updateAISkill(activeSkill.id, {
        name: (draftName ?? '').trim(),
        description: (draftDesc ?? '').trim(),
        whenToUse: (draftWhen ?? '').trim(),
        markdown: draftMarkdown ?? '',
      })
    },
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['ai-skills'] })
      message.success(t('skillSaved'))
    },
    onError: e => message.error(errText(e, t)),
  })

  const createSkillMut = useMutation({
    mutationFn: (vals: { skillId: string; name: string; description: string; whenToUse: string; markdown: string }) =>
      createAISkill(vals),
    onSuccess: created => {
      void client.invalidateQueries({ queryKey: ['ai-skills'] })
      setCreateOpen(false)
      if (created?.id) setSelectedId(created.id)
      message.success(t('skillSaved'))
    },
    onError: e => message.error(errText(e, t)),
  })

  const toggleSkillMut = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) => updateAISkill(id, { enabled }),
    onSuccess: updated => {
      if (updated && activeSkill && updated.id === activeSkill.id) {
        syncedSkillKeyRef.current = `${updated.id}:${updated.version}`
      }
      void client.invalidateQueries({ queryKey: ['ai-skills'] })
      message.success(t('skillSaved'))
    },
    onError: e => message.error(errText(e, t)),
  })

  const resetSkillMut = useMutation({
    mutationFn: (id: string) => resetAISkill(id),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['ai-skills'] })
      message.success(t('skillResetDone'))
    },
    onError: e => message.error(errText(e, t)),
  })

  const deleteSkillMut = useMutation({
    mutationFn: (id: string) => deleteAISkill(id),
    onSuccess: () => {
      setSelectedId(null)
      void client.invalidateQueries({ queryKey: ['ai-skills'] })
      message.success(t('skillDeleted'))
    },
    onError: e => message.error(errText(e, t)),
  })

  const importMarkdownInto = (target: 'active' | 'create', file: File) => {
    const reader = new FileReader()
    reader.onload = () => {
      const txt = typeof reader.result === 'string' ? reader.result : ''
      if (!txt) return
      if (target === 'active') setDraftMarkdown(txt)
      else createForm.setFieldValue('markdown', txt)
    }
    reader.readAsText(file)
  }

  return (
    <div className={styles.stack}>
      {/* L1' 组织防御策略工作区 */}
      <div className={styles.panel}>
        <div className={styles.panelHead}>
          <div className={styles.panelHeadLeft}>
            <SafetyCertificateOutlined style={{ color: 'var(--ant-color-text-secondary)' }} />
            <span className={styles.panelTitle}>{t('policyTitle')}</span>
            <span className={styles.monoPill}>defense-scope.md</span>
            {globalPolicy && <span className={styles.monoPill}>v{globalPolicy.version}</span>}
          </div>
          <Space size={8}>
            <Segmented
              size="small"
              value={policyMode}
              onChange={v => setPolicyMode(v as 'edit' | 'preview')}
              options={[{ value: 'edit', label: 'Markdown' }, { value: 'preview', label: t('skillPreview') }]}
            />
            <Button
              type="primary"
              size="small"
              icon={<SaveOutlined />}
              loading={savePolicyMut.isPending}
              disabled={!policyContent.trim() || !policyDirty}
              onClick={() => savePolicyMut.mutate()}
            >
              {t('save')}
            </Button>
          </Space>
        </div>

        {policiesQuery.isPending ? (
          <div className={styles.panelBody}><Skeleton active paragraph={{ rows: 6 }} /></div>
        ) : policiesQuery.isError ? (
          <div className={styles.panelBody}><LoadError error={policiesQuery.error} onRetry={() => void policiesQuery.refetch()} /></div>
        ) : policyMode === 'edit' ? (
          <textarea
            className={styles.kbTextarea}
            style={{ minHeight: 240 }}
            value={policyContent}
            onChange={e => setPolicyContent(e.target.value)}
            spellCheck={false}
          />
        ) : (
          <div className={styles.kbPreview} style={{ minHeight: 240 }}>
            <Markdown text={policyContent} />
          </div>
        )}

        <div className={styles.kbEditorFoot}>
          <span>{t('policyL0Notice')}</span>
          {globalPolicy && <span>{t('skillUpdatedBy')} {globalPolicy.updated_by} · {fmtTime(globalPolicy.updated_at)}</span>}
        </div>
      </div>

      {/* L2 / L3 Skill 库：Sentinel 双栏主从工作台 */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
          <div className={styles.panelHeadLeft}>
            <span className={styles.panelTitle} style={{ fontSize: 15 }}>{t('skillsTitle')}</span>
            {skillsQuery.data && (
              <Tag color="success" icon={<CheckCircleOutlined />} style={{ margin: 0 }}>
                {t('skillLoadedBadge', { n: skillsQuery.data.loadedCount })}
              </Tag>
            )}
          </div>
          <Button
            type="primary"
            size="small"
            icon={<PlusOutlined />}
            onClick={() => {
              createForm.setFieldsValue({
                skillId: 'custom/',
                name: '',
                description: '',
                whenToUse: '',
                markdown: t('skillExampleBody'),
              })
              setCreateOpen(true)
            }}
          >
            {t('skillAdd')}
          </Button>
        </div>

        {!!skillsQuery.data?.diagnostics?.length && (
          <Alert
            type="warning"
            showIcon
            title={t('skillDiagnostics', { n: skillsQuery.data.diagnostics.length })}
            description={skillsQuery.data.diagnostics.map((d, i) => <div key={i}>{d.skillId}: {d.message}</div>)}
          />
        )}

        {skillsQuery.isPending ? (
          <div className={styles.panel}><div className={styles.panelBody}><Skeleton active paragraph={{ rows: 8 }} /></div></div>
        ) : skillsQuery.isError ? (
          <div className={styles.panel}><div className={styles.panelBody}><LoadError error={skillsQuery.error} onRetry={() => void skillsQuery.refetch()} /></div></div>
        ) : (
          <div className={styles.kbWorkspace}>
            {/* 左侧 Skill 索引目录 */}
            <aside className={styles.kbSidebar}>
              <div className={styles.kbSearchWrap}>
                <Input
                  size="small"
                  allowClear
                  prefix={<SearchOutlined style={{ color: 'var(--ant-color-text-tertiary)' }} />}
                  placeholder={t('skillFilter')}
                  value={search}
                  onChange={e => setSearch(e.target.value)}
                />
              </div>
              <div className={styles.kbListScroll}>
                {builtinSkills.length > 0 && (
                  <>
                    <div className={styles.kbGroupLabel}>{t('skillBuiltins', { n: builtinSkills.length })}</div>
                    {builtinSkills.map(s => (
                      <button
                        key={s.id}
                        type="button"
                        className={styles.kbListItem}
                        data-active={activeSkill?.id === s.id ? 'true' : undefined}
                        onClick={() => setSelectedId(s.id)}
                      >
                        <div className={styles.kbItemTop}>
                          <span className={styles.kbItemName}>{s.name}</span>
                          <span className={styles.kbItemDot} data-enabled={s.enabled ? 'true' : 'false'} />
                        </div>
                        <span className={styles.kbItemSlug}>{s.skill_id} · v{s.version}</span>
                      </button>
                    ))}
                  </>
                )}
                {customSkills.length > 0 && (
                  <>
                    <div className={styles.kbGroupLabel}>{t('skillCustoms', { n: customSkills.length })}</div>
                    {customSkills.map(s => (
                      <button
                        key={s.id}
                        type="button"
                        className={styles.kbListItem}
                        data-active={activeSkill?.id === s.id ? 'true' : undefined}
                        onClick={() => setSelectedId(s.id)}
                      >
                        <div className={styles.kbItemTop}>
                          <span className={styles.kbItemName}>{s.name}</span>
                          <span className={styles.kbItemDot} data-enabled={s.enabled ? 'true' : 'false'} />
                        </div>
                        <span className={styles.kbItemSlug}>{s.skill_id} · v{s.version}</span>
                      </button>
                    ))}
                  </>
                )}
              </div>
            </aside>

            {/* 右侧在线编辑器与预览 */}
            <section className={styles.kbEditorCol}>
              {activeSkill ? (
                <>
                  <div className={styles.kbEditorHead}>
                    <div className={styles.panelHeadLeft}>
                      <Tag color={activeSkill.builtin ? 'blue' : 'purple'} style={{ margin: 0 }}>
                        {t(activeSkill.builtin ? 'skillBuiltinTag' : 'skillCustomTag')}
                      </Tag>
                      <span className={styles.monoPill}>{activeSkill.skill_id}</span>
                      <span className={styles.monoPill}>v{activeSkill.version}</span>
                    </div>
                    <Space size={8} wrap>
                      <Space size={6}>
                        <Typography.Text type="secondary" style={{ fontSize: 12 }}>{t('skillEnabled')}</Typography.Text>
                        <Switch
                          size="small"
                          checked={!!activeSkill.enabled}
                          loading={toggleSkillMut.isPending}
                          onChange={checked => toggleSkillMut.mutate({ id: activeSkill.id, enabled: checked })}
                        />
                      </Space>
                      <Segmented
                        size="small"
                        value={skillViewMode}
                        onChange={v => setSkillViewMode(v as 'edit' | 'preview')}
                        options={[{ value: 'edit', label: 'Markdown' }, { value: 'preview', label: t('skillPreview') }]}
                      />
                      <Button size="small" icon={<UploadOutlined />} onClick={() => fileInputRef.current?.click()}>
                        {t('skillImportFile')}
                      </Button>
                      <input
                        ref={fileInputRef}
                        type="file"
                        accept=".md,.markdown,.txt"
                        style={{ display: 'none' }}
                        onChange={e => {
                          const f = e.target.files?.[0]
                          if (f) importMarkdownInto('active', f)
                          e.target.value = ''
                        }}
                      />
                      {activeSkill.builtin ? (
                        <Popconfirm title={t('skillRestoreAsk')} onConfirm={() => resetSkillMut.mutate(activeSkill.id)}>
                          <Button size="small" icon={<ReloadOutlined />} loading={resetSkillMut.isPending}>{t('skillRestore')}</Button>
                        </Popconfirm>
                      ) : (
                        <Popconfirm title={t('skillDeleteAsk', { id: activeSkill.skill_id })} onConfirm={() => deleteSkillMut.mutate(activeSkill.id)}>
                          <Button size="small" danger icon={<DeleteOutlined />} loading={deleteSkillMut.isPending}>{t('del')}</Button>
                        </Popconfirm>
                      )}
                      <Button
                        type="primary"
                        size="small"
                        icon={<SaveOutlined />}
                        loading={saveSkillMut.isPending}
                        disabled={!skillDirty || !draftName.trim()}
                        onClick={() => saveSkillMut.mutate()}
                      >
                        {t('save')}
                      </Button>
                    </Space>
                  </div>

                  <div className={styles.kbMetaBar}>
                    <div className={styles.kbMetaField}>
                      <span className={styles.kbMetaLabel}>{t('skillDisplay')}</span>
                      <Input size="small" value={draftName} onChange={e => setDraftName(e.target.value)} />
                    </div>
                    <div className={styles.kbMetaField}>
                      <span className={styles.kbMetaLabel}>{t('skillPurpose')}</span>
                      <Input size="small" value={draftDesc} onChange={e => setDraftDesc(e.target.value)} />
                    </div>
                    <div className={styles.kbMetaField}>
                      <span className={styles.kbMetaLabel}>{t('skillWhen')}</span>
                      <Input size="small" value={draftWhen} onChange={e => setDraftWhen(e.target.value)} />
                    </div>
                  </div>

                  {skillViewMode === 'edit' ? (
                    <textarea
                      className={styles.kbTextarea}
                      value={draftMarkdown}
                      onChange={e => setDraftMarkdown(e.target.value)}
                      spellCheck={false}
                    />
                  ) : (
                    <div className={styles.kbPreview}>
                      <Markdown text={draftMarkdown} />
                    </div>
                  )}

                  <div className={styles.kbEditorFoot}>
                    <span>{t('skillsHint')}</span>
                    <span>{t('skillUpdatedBy')} {activeSkill.updated_by} · {fmtTime(activeSkill.updated_at)}</span>
                  </div>
                </>
              ) : (
                <div className={styles.panelBody} style={{ margin: 'auto' }}>
                  <Typography.Text type="secondary">{t('skillSelect')}</Typography.Text>
                </div>
              )}
            </section>
          </div>
        )}
      </div>

      {/* 新建自定义 L3 Skill 弹窗 */}
      <Modal
        open={createOpen}
        title={t('skillAdd')}
        width={760}
        confirmLoading={createSkillMut.isPending}
        onCancel={() => setCreateOpen(false)}
        onOk={() => void createForm.validateFields().then(vals => createSkillMut.mutate(vals)).catch(() => {})}
      >
        <Form form={createForm} layout="vertical">
          <Form.Item
            name="skillId"
            label="Skill ID"
            rules={[{ required: true, message: t('skillPathHint') }]}
          >
            <Input placeholder="custom/internal-bastion" />
          </Form.Item>
          <Form.Item name="name" label={t('skillName')} rules={[{ required: true }]}>
            <Input placeholder={t('skillExample')} />
          </Form.Item>
          <Form.Item name="description" label={t('skillDescription')}>
            <Input placeholder={t('skillDescriptionHint')} />
          </Form.Item>
          <Form.Item name="whenToUse" label={t('skillWhen')}>
            <Input placeholder={t('skillWhenHint')} />
          </Form.Item>
          <Form.Item
            name="markdown"
            label={
              <Space size={8}>
                <span>{t('skillBody')}</span>
                <label style={{ cursor: 'pointer', fontWeight: 400 }}>
                  <Tag icon={<UploadOutlined />} color="processing">{t('skillImportFile')}</Tag>
                  <input
                    type="file"
                    accept=".md,.markdown,.txt"
                    style={{ display: 'none' }}
                    onChange={e => {
                      const f = e.target.files?.[0]
                      if (f) importMarkdownInto('create', f)
                      e.target.value = ''
                    }}
                  />
                </label>
              </Space>
            }
            rules={[{ required: true, message: t('skillBodyRequired') }]}
          >
            <Input.TextArea autoSize={{ minRows: 10, maxRows: 20 }} className="mono" />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}
