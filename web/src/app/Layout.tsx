import {
  AlertOutlined, BellOutlined, CheckCircleOutlined, CheckOutlined, CompassOutlined, ControlOutlined, DeploymentUnitOutlined,
  DownOutlined, LogoutOutlined, MenuFoldOutlined, MenuUnfoldOutlined, MoonOutlined, PlayCircleOutlined, QuestionCircleOutlined,
  RightOutlined, RobotOutlined, SafetyCertificateOutlined, SearchOutlined, SettingOutlined, SunOutlined, TeamOutlined,
  TranslationOutlined,
} from '@ant-design/icons'
import { useQuery } from '@tanstack/react-query'
import { App, Badge, Button, Drawer, Dropdown, Grid, Layout as AntLayout, Select, Tooltip, theme } from 'antd'
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { Link, Outlet, useLocation, useNavigate } from 'react-router'
import { fetchAgentReports, fetchApprovals, fetchDeceptionConfig, fetchFindingsPage, fetchQuestions, fetchStats, fetchSuppressions } from '../api'
import { compact as compactNum } from '../components/charts'
import { errText, ROLE_KEY } from '../components/format'
import { GeminiSparkle, Logo } from '../components/Logo'
import { NotifyBanner } from '../components/NotifyBanner'
import { useI18n, type MsgKey } from '../i18n'
import { CommandPalette } from './CommandPalette'
import { NAV, crumbsOf, type NavGroup, type NavItem } from './nav'
import { useSession } from './session'
import { ShortcutHelp, useGlobalKeys } from './shortcuts'
import { useTheme, type ThemeMode } from './theme'
import { TourProvider, useTour } from './tour'
import { LiveAgentBar } from '../components/LiveAgentBar'
import { CopilotDrawer } from '../components/CopilotDrawer'
import { CopilotProvider } from './copilot'

// 菜单上的待办计数：与态势总览共用同一份查询缓存，不额外打接口
function useNavCounts() {
  const { group } = useSession()
  const stats = useQuery({ queryKey: ['stats'], queryFn: fetchStats, refetchInterval: 30_000 })
  const findings = useQuery({ queryKey: ['findings', 'count', 'open'], queryFn: () => fetchFindingsPage({ status: 'open', limit: 1 }), refetchInterval: 60_000 })
  const approvals = useQuery({
    queryKey: ['approvals', group?.id],
    queryFn: () => fetchApprovals(group!.id),
    enabled: group?.role === 'admin',
    refetchInterval: 10_000,
  })
  const suppressions = useQuery({ queryKey: ['suppressions'], queryFn: fetchSuppressions, refetchInterval: 60_000 })
  const questions = useQuery({ queryKey: ['questions', 'open'], queryFn: () => fetchQuestions('open'), refetchInterval: 60_000 })
  // 未读报告：只算需要处理的，「无异常」只存档的不催
  const reports = useQuery({ queryKey: ['reports', group?.id], queryFn: () => fetchAgentReports(group!.id), enabled: !!group, refetchInterval: 30_000 })
  const counts: Record<string, number | undefined> = {
    '/reports': reports.data?.filter(r => !r.read && r.level !== 'ok').length || undefined,
    '/suppressions': suppressions.data?.filter(s => s.status === 'proposed').length || undefined,
    '/control': questions.data?.length || undefined,
    '/incidents': stats.data?.reviewIncidents,
    '/findings': findings.data?.total,
    '/approvals': approvals.data?.filter(a => a.status === 'pending').length,
  }
  return { counts, stats: stats.data }
}

// 桌面通知：用户在账号菜单里自己开。标签页不在前台时，待复核事件或待审批变多就弹系统通知，点一下回到对应页面
const notifySupported = 'Notification' in window
const notifyOn = () => notifySupported && localStorage.getItem('desktopNotify') === '1' && Notification.permission === 'granted'

function useDesktopAlerts(counts: Record<string, number | undefined>) {
  const { t } = useI18n()
  const navigate = useNavigate()
  const incidents = counts['/incidents']
  const approvals = counts['/approvals']
  const last = useRef<{ incidents: number | undefined; approvals: number | undefined }>({ incidents, approvals })
  useEffect(() => {
    const prev = last.current
    last.current = { incidents, approvals }
    if (!notifyOn() || !document.hidden) return
    const fire = (title: string, to: string) => {
      const n = new Notification(title, { icon: '/favicon.svg', tag: to })
      n.onclick = () => { window.focus(); navigate(to); n.close() }
    }
    if (prev.incidents !== undefined && (incidents ?? 0) > prev.incidents) {
      fire(t('notifyReview', { n: incidents! }), '/incidents')
    }
    if (prev.approvals !== undefined && (approvals ?? 0) > prev.approvals) {
      fire(t('notifyApprovals', { n: approvals! }), '/approvals')
    }
  }, [incidents, approvals, navigate, t])
}

// 待审批数：只有组 admin 能看审批，Pi 正阻塞等着人，所以挂在顶栏
function ApprovalBell() {
  const { t } = useI18n()
  const { group } = useSession()
  const navigate = useNavigate()
  const isGroupAdmin = group?.role === 'admin'
  const { data } = useQuery({
    queryKey: ['approvals', group?.id],
    queryFn: () => fetchApprovals(group!.id),
    enabled: !!group && isGroupAdmin,
    refetchInterval: 10_000,
  })
  if (!isGroupAdmin) return null
  const pending = data?.filter(a => a.status === 'pending').length ?? 0
  return (
    <Tooltip title={t('pendingApprovals', { n: pending })}>
      <Badge count={pending} size="small">
        <Button size="small" type="text" className="topbar-icon-btn" aria-label={t('pendingApprovals', { n: pending })} icon={<CheckCircleOutlined />} onClick={() => navigate('/approvals')} />
      </Badge>
    </Tooltip>
  )
}

// 侧栏底部账号入口：主题、语言、桌面通知、导览、快捷键与退出登录
function UserMenu({ compact, onHelp }: { compact: boolean; onHelp: () => void }) {
  const { t, locale, setLocale } = useI18n()
  const { dark, mode, setMode } = useTheme()
  const { me, signOut } = useSession()
  const { message } = App.useApp()
  const navigate = useNavigate()
  const tour = useTour()
  const [notify, setNotify] = useState(notifyOn)
  const toggleNotify = async () => {
    if (notify) {
      localStorage.setItem('desktopNotify', '0')
      setNotify(false)
    } else if (await Notification.requestPermission() === 'granted') {
      localStorage.setItem('desktopNotify', '1')
      setNotify(true)
    } else message.warning(t('notifyDenied'))
  }
  const initial = (me.username?.[0] ?? 'U').toUpperCase()
  return (
    <Dropdown
      trigger={['click']}
      placement="topLeft"
      menu={{
        items: [
          {
            key: 'theme', icon: dark ? <MoonOutlined /> : <SunOutlined />, label: t('appearance'),
            children: (['system', 'light', 'dark'] as const).map(m => ({
              key: `mode:${m}`, label: t(m === 'system' ? 'modeSystem' : m === 'light' ? 'modeLight' : 'modeDark'),
              icon: mode === m ? <CheckOutlined /> : <span style={{ display: 'inline-block', width: 14 }} />,
            })),
          },
          { key: 'language', icon: <TranslationOutlined />, label: locale === 'zh' ? 'English' : '中文' },
          ...(notifySupported ? [{ key: 'notify', icon: <BellOutlined />, label: t(notify ? 'desktopNotifyOff' : 'desktopNotifyOn') }] : []),
          { type: 'divider' },
          { key: 'tour', icon: <CompassOutlined />, label: t('tourStart') },
          { key: 'welcome', icon: <PlayCircleOutlined />, label: t('welcomeReplay') },
          { key: 'shortcuts', icon: <span className="menu-kbd">?</span>, label: t('shortcutsTitle') },
          { type: 'divider' },
          { key: 'logout', icon: <LogoutOutlined />, label: t('logout') },
        ],
        onClick: ({ key }) => {
          if (key.startsWith('mode:')) setMode(key.slice(5) as ThemeMode)
          else if (key === 'language') setLocale(locale === 'zh' ? 'en' : 'zh')
          else if (key === 'notify') void toggleNotify()
          else if (key === 'tour') tour.start()
          else if (key === 'welcome') navigate('/welcome')
          else if (key === 'shortcuts') onHelp()
          else if (key === 'logout') void signOut().catch(error => message.error(errText(error, t)))
        },
      }}
    >
      <button type="button" className={compact ? 'sider-user is-compact' : 'sider-user'} aria-label={me.username}>
        <span className="account-avatar">{initial}</span>
        {!compact && (
          <span className="sider-user-meta">
            <strong className="sider-user-name">{me.username}</strong>
            <small>{t(ROLE_KEY[me.role])}</small>
          </span>
        )}
      </button>
    </Dropdown>
  )
}

const GROUP_ICONS: Record<string, ReactNode> = {
  workspace: <RobotOutlined />,
  navGroupOps: <AlertOutlined />,
  navGroupAssets: <DeploymentUnitOutlined />,
  navGroupAuto: <ControlOutlined />,
  navGroupDetect: <SafetyCertificateOutlined />,
  navGroupSystem: <SettingOutlined />,
}

interface ResolvedGroup {
  id: string
  titleKey: MsgKey
  icon: ReactNode
  collapsible: boolean
  items: NavItem[]
}

export function Layout() {
  return <TourProvider><CopilotProvider><Shell /></CopilotProvider></TourProvider>
}

function Shell() {
  const { t, locale, setLocale } = useI18n()
  const { me, isAdmin, groups, group, setGroupId, signOut } = useSession()
  const { dark, setMode } = useTheme()
  const { token } = theme.useToken()
  const { message } = App.useApp()
  const wide = !!Grid.useBreakpoint().lg
  const [menuOpen, setMenuOpen] = useState(false)
  const navigate = useNavigate()
  const location = useLocation()
  const [collapsed, setCollapsed] = useState(() => localStorage.getItem('siderCollapsed') === '1')
  const [palette, setPalette] = useState(false)
  const [help, setHelp] = useState(false)
  const { counts, stats } = useNavCounts()
  useDesktopAlerts(counts)
  const mac = /Mac|iPhone|iPad/.test(navigator.platform)
  const compact = collapsed && wide

  // Ctrl/⌘+K 在任何页面打开命令面板
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setPalette(p => !p)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  // 标签页标题带上待复核数，切到别的标签也能看到有没有新事
  const crumbs = crumbsOf(location.pathname)
  const pageKey = crumbs.page?.key
  const review = counts['/incidents']
  useEffect(() => {
    document.title = `${review ? `(${review}) ` : ''}${pageKey ? `${t(pageKey)} · ` : ''}OpenXDR`
  }, [review, pageKey, t])

  const deceptionCfg = useQuery({ queryKey: ['deception-config'], queryFn: fetchDeceptionConfig, staleTime: 60_000 })
  const deceptionEnabled = deceptionCfg.data?.enabled === true
  const isGroupAdmin = isAdmin || groups.some(g => g.role === 'admin')

  const navGroups = useMemo<ResolvedGroup[]>(() => {
    const canSee = (x: { path?: string; admin?: boolean; groupAdmin?: boolean }) =>
      (!x.admin || isAdmin) && (!x.groupAdmin || isGroupAdmin) && (x.path !== '/decoys' || deceptionEnabled)
    const topItems = NAV.filter((n): n is NavItem => !('items' in n) && canSee(n))
    const out: ResolvedGroup[] = []
    if (topItems.length) {
      out.push({
        id: 'workspace',
        titleKey: 'shellWorkspace',
        icon: GROUP_ICONS.workspace,
        collapsible: false,
        items: topItems,
      })
    }
    for (const g of NAV.filter((n): n is NavGroup => 'items' in n && canSee(n))) {
      const children = g.items.filter(canSee)
      if (children.length) {
        out.push({
          id: g.key,
          titleKey: g.key,
          icon: GROUP_ICONS[g.key] ?? <SettingOutlined />,
          collapsible: true,
          items: children,
        })
      }
    }
    return out
  }, [isAdmin, isGroupAdmin, deceptionEnabled])

  const selected = '/' + location.pathname.split('/')[1]
  const currentGroup = useMemo(
    () => navGroups.find(g => g.items.some(i => i.path === selected)) ?? navGroups[0],
    [navGroups, selected],
  )

  const [expanded, setExpanded] = useState<string[]>(() => [
    'navGroupOps',
    'navGroupAssets',
    'navGroupAuto',
    'navGroupDetect',
  ])

  useEffect(() => {
    if (currentGroup?.collapsible) {
      setExpanded(prev => (prev.includes(currentGroup.id) ? prev : [...prev, currentGroup.id]))
    }
  }, [currentGroup])

  const collapse = () => {
    localStorage.setItem('siderCollapsed', collapsed ? '0' : '1')
    setCollapsed(!collapsed)
  }
  useGlobalKeys({ palette: () => setPalette(true), help: () => setHelp(true), sider: wide ? collapse : () => setMenuOpen(o => !o) })

  const groupSelect = (
    <Select
      size="small"
      aria-label={t('currentGroup')}
      showSearch
      optionFilterProp="label"
      style={{ width: compact ? 184 : '100%' }}
      prefix={<TeamOutlined style={{ color: token.colorTextTertiary }} />}
      value={group?.id}
      placeholder={t('noGroups')}
      onChange={setGroupId}
      options={groups.map(g => ({ value: g.id, label: g.name }))}
      notFoundContent={t('noGroups')}
    />
  )

  // 双栏导航壳层（对标 FireBreak ConsoleShell）：左侧深色图标轨 + 右侧分组工作区菜单
  const renderConsoleSidebar = (inDrawer: boolean) => {
    const isCollapsed = !inDrawer && compact
    return (
      <div className={isCollapsed ? 'fb-console-sidebar is-collapsed' : 'fb-console-sidebar'} aria-label={t('navigation')}>
        <div className="fb-console-brand">
          <Link className="fb-brand-mark" to="/overview" aria-label="OpenXDR" onClick={() => setMenuOpen(false)}>
            <Logo size={26} />
          </Link>
          {!isCollapsed && (
            <div className="fb-brand-wordmark">
              <div className="fb-brand-row">
                <strong>OpenXDR</strong>
                <span className="fb-edition-badge">{t(ROLE_KEY[me.role])}</span>
              </div>
              <span className="fb-brand-caption">{t('shellSubtitle')}</span>
            </div>
          )}
        </div>

        <div className="fb-console-rail">
          {isCollapsed ? (
            // 收起时右侧菜单不在，图标轨逐项列出每个页面，按分组隔开；导览也靠这里的 data-tour 找目标
            <div className="fb-rail-items is-pages">
              {navGroups.map(g => (
                <div key={g.id} className="nav-group fb-rail-group">
                  {g.items.map(item => {
                    const isSelected = selected === item.path
                    return (
                      <Tooltip key={item.path} title={t(item.key)} placement="right">
                        <Link
                          to={item.path}
                          data-tour={item.path}
                          className={isSelected ? 'fb-rail-link active' : 'fb-rail-link'}
                          aria-label={t(item.key)}
                          aria-current={isSelected ? 'page' : undefined}
                        >
                          {item.icon}
                          {!!counts[item.path] && <span className="fb-rail-dot" />}
                        </Link>
                      </Tooltip>
                    )
                  })}
                </div>
              ))}
            </div>
          ) : (
            <div className="fb-rail-items">
              {navGroups.map(g => {
                const active = currentGroup?.id === g.id
                const firstPath = g.items[0]?.path ?? '/overview'
                return (
                  <Tooltip key={g.id} title={t(g.titleKey)} placement="right">
                    <button
                      type="button"
                      className={active ? 'fb-rail-link active' : 'fb-rail-link'}
                      aria-label={t(g.titleKey)}
                      onClick={() => {
                        if (g.collapsible) {
                          setExpanded(prev => (prev.includes(g.id) ? prev : [...prev, g.id]))
                        }
                        if (!g.items.some(i => i.path === selected)) {
                          navigate(firstPath)
                        }
                        setMenuOpen(false)
                      }}
                    >
                      {g.icon}
                    </button>
                  </Tooltip>
                )
              })}
            </div>
          )}
          <div className="fb-rail-footer">
            <Tooltip title={t('shortcutsTitle')} placement="right">
              <button type="button" className="fb-rail-link" aria-label={t('shortcutsTitle')} onClick={() => setHelp(true)}>
                <QuestionCircleOutlined />
              </button>
            </Tooltip>
            {isCollapsed ? (
              <UserMenu compact onHelp={() => setHelp(true)} />
            ) : (
              <div className="fb-rail-engine" title="OpenXDR Engine">X</div>
            )}
          </div>
        </div>

        {!isCollapsed && (
          <div className="fb-console-menu">
            <div className="sider-group app-group">{groupSelect}</div>
            <nav className="fb-grouped-nav" aria-label={t('navigation')}>
              {navGroups.map(g => {
                const open = !g.collapsible || expanded.includes(g.id)
                const groupCount = g.items.reduce((sum, item) => sum + (counts[item.path] ?? 0), 0)
                return (
                  <section key={g.id} className="nav-group ant-menu-item-group">
                    {g.collapsible ? (
                      <button
                        type="button"
                        className={`fb-nav-group-toggle${currentGroup?.id === g.id ? ' selected' : ''}`}
                        aria-expanded={open}
                        onClick={() =>
                          setExpanded(prev =>
                            open ? prev.filter(id => id !== g.id) : [...prev, g.id],
                          )
                        }
                      >
                        <span className="fb-nav-group-icon">{g.icon}</span>
                        <span className="fb-nav-group-title">{t(g.titleKey)}</span>
                        {!open && groupCount > 0 && <span className="nav-count">{groupCount}</span>}
                        <span className="fb-nav-chevron">{open ? <DownOutlined /> : <RightOutlined />}</span>
                      </button>
                    ) : (
                      <div className="fb-nav-section-label">
                        <span>{t(g.titleKey)}</span>
                      </div>
                    )}
                    {open && (
                      <ul className={g.collapsible ? 'fb-console-nav nested' : 'fb-console-nav'}>
                        {g.items.map(item => {
                          const isSelected = selected === item.path
                          const badge = counts[item.path]
                          return (
                            <li key={item.path}>
                              <Link
                                to={item.path}
                                data-tour={item.path}
                                className={isSelected ? 'fb-nav-link active' : 'fb-nav-link'}
                                aria-current={isSelected ? 'page' : undefined}
                                onClick={() => setMenuOpen(false)}
                              >
                                <span className="fb-nav-icon">{item.icon}</span>
                                <span className="fb-nav-text">{t(item.key)}</span>
                                {!!badge && <span className="nav-count">{badge}</span>}
                              </Link>
                            </li>
                          )
                        })}
                      </ul>
                    )}
                  </section>
                )
              })}
            </nav>

            <div className="fb-sidebar-monitor">
              <div className="fb-sidebar-monitor-head">
                <span>{t('shellPosture')}</span>
                <span className={`fb-status-light${review ? ' is-warn' : ''}`} />
              </div>
              <strong className={review ? 'is-warn' : undefined}>
                {review ? t('shellPostureReview', { n: review }) : t('shellPostureOk')}
              </strong>
              <div className="fb-sidebar-monitor-counts mono">
                <span>
                  {t('shellHostsOnline')}
                  <b>{stats ? `${stats.assetsOnline}/${stats.assetsTotal}` : '—'}</b>
                </span>
                <span>
                  {t('shellAlerts24h')}
                  <b>{stats ? compactNum(stats.alerts24h) : '—'}</b>
                </span>
              </div>
            </div>

            <div className="sider-foot">
              <UserMenu compact={false} onHelp={() => setHelp(true)} />
            </div>
          </div>
        )}
      </div>
    )
  }

  return (
    <AntLayout className="app-shell" style={{ minHeight: '100vh' }}>
      {wide ? (
        <AntLayout.Sider theme="light" width={264} collapsedWidth={52} collapsed={collapsed} className="app-sider">
          {renderConsoleSidebar(false)}
        </AntLayout.Sider>
      ) : (
        <Drawer placement="left" size={264} closable={false} open={menuOpen} onClose={() => setMenuOpen(false)} styles={{ body: { padding: 0 } }}>
          {renderConsoleSidebar(true)}
        </Drawer>
      )}
      <AntLayout className="app-main-wrap" style={{ minWidth: 0 }}>
        <AntLayout.Header className="app-header">
          <Button
            size="small"
            type="text"
            className="topbar-icon-btn"
            aria-label={t('navigation')}
            aria-expanded={wide ? !collapsed : menuOpen}
            icon={collapsed || !wide ? <MenuUnfoldOutlined /> : <MenuFoldOutlined />}
            onClick={wide ? collapse : () => setMenuOpen(true)}
          />
          {!wide && <Link to="/overview" aria-label="OpenXDR" style={{ display: 'flex' }}><Logo size={22} /></Link>}
          <div className="topbar-crumb">
            {crumbs.group && (
              <>
                <span>{t(crumbs.group)}</span>
                <i>/</i>
              </>
            )}
            <strong>{crumbs.page ? t(crumbs.page.key) : 'OpenXDR'}</strong>
          </div>
          {compact && <div className="app-group">{groupSelect}</div>}
          <div style={{ flex: 1 }} />
          <LiveAgentBar />
          {wide ? (
            <Button size="small" className="search-trigger app-search" icon={<SearchOutlined />} onClick={() => setPalette(true)}>
              <span>{t('paletteTrigger')}</span><kbd>{mac ? '⌘' : 'Ctrl'} K</kbd>
            </Button>
          ) : (
            <Button size="small" type="text" className="topbar-icon-btn app-search" aria-label={t('paletteTrigger')} icon={<SearchOutlined />} onClick={() => setPalette(true)} />
          )}
          {wide && (
            <Button
              size="small"
              className="topbar-ask-btn"
              data-copilot-trigger
              icon={<GeminiSparkle size={12} />}
              onClick={() => window.dispatchEvent(new CustomEvent('openxdr:open-copilot', { detail: { sessionId: null } }))}
            >
              {t('shellAskAi')}
            </Button>
          )}
          <div className="fb-theme-toggle" role="group" aria-label={t('appearance')}>
            <button
              type="button"
              aria-label={t('lightMode')}
              aria-pressed={!dark}
              onClick={() => setMode('light')}
            >
              <SunOutlined />
            </button>
            <button
              type="button"
              aria-label={t('darkMode')}
              aria-pressed={dark}
              onClick={() => setMode('dark')}
            >
              <MoonOutlined />
            </button>
          </div>
          <Tooltip title={locale === 'zh' ? 'English' : '中文'}>
            <Button
              size="small"
              type="text"
              className="topbar-lang-btn"
              onClick={() => setLocale(locale === 'zh' ? 'en' : 'zh')}
            >
              {locale === 'zh' ? 'EN' : '中'}
            </Button>
          </Tooltip>
          <ApprovalBell />
          {wide && (
            <div className="topbar-account">
              <span className="topbar-username">{me.username}</span>
              <button
                type="button"
                className="topbar-logout"
                onClick={() => void signOut().catch(error => message.error(errText(error, t)))}
              >
                {t('logout')}
              </button>
            </div>
          )}
        </AntLayout.Header>
        <AntLayout.Content className="app-content">
          {isAdmin && <NotifyBanner />}
          <Outlet />
        </AntLayout.Content>
        <CommandPalette open={palette} onClose={() => setPalette(false)} onHelp={() => setHelp(true)} />
        <ShortcutHelp open={help} onClose={() => setHelp(false)} />
        <CopilotDrawer />
      </AntLayout>
    </AntLayout>
  )
}
