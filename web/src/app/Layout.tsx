import {
  BellOutlined, CheckCircleOutlined, CheckOutlined, CompassOutlined, DownOutlined, LogoutOutlined, MenuFoldOutlined,
  MenuUnfoldOutlined, MoonOutlined, PlayCircleOutlined, RightOutlined, SearchOutlined, SettingOutlined, SunOutlined, TeamOutlined,
} from '@ant-design/icons'
import { useQuery } from '@tanstack/react-query'
import { App, Badge, Button, Drawer, Dropdown, Grid, Layout as AntLayout, Select, Tooltip } from 'antd'
import { useEffect, useMemo, useRef, useState } from 'react'
import { Link, Outlet, useLocation, useNavigate } from 'react-router'
import { fetchAgentReports, fetchApprovals, fetchDeceptionConfig, fetchFindingsPage, fetchQuestions, fetchStats, fetchSuppressions } from '../api'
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

// 菜单上的待办计数：与总览共用同一份查询缓存，不额外打接口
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
  return counts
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

// 顶栏最右的头像菜单：账号、外观、桌面通知、导览、快捷键与退出登录
function UserMenu({ onHelp }: { onHelp: () => void }) {
  const { t } = useI18n()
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
      placement="bottomRight"
      menu={{
        items: [
          { key: 'me', type: 'group', label: `${me.username} · ${t(ROLE_KEY[me.role])}` },
          {
            key: 'theme', icon: dark ? <MoonOutlined /> : <SunOutlined />, label: t('appearance'),
            children: (['system', 'light', 'dark'] as const).map(m => ({
              key: `mode:${m}`, label: t(m === 'system' ? 'modeSystem' : m === 'light' ? 'modeLight' : 'modeDark'),
              icon: mode === m ? <CheckOutlined /> : <span style={{ display: 'inline-block', width: 14 }} />,
            })),
          },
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
          else if (key === 'notify') void toggleNotify()
          else if (key === 'tour') tour.start()
          else if (key === 'welcome') navigate('/welcome')
          else if (key === 'shortcuts') onHelp()
          else if (key === 'logout') void signOut().catch(error => message.error(errText(error, t)))
        },
      }}
    >
      <button type="button" className="sider-user" aria-label={me.username}>{initial}</button>
    </Dropdown>
  )
}

interface ResolvedGroup {
  id: string
  titleKey?: MsgKey
  items: NavItem[]
}

export function Layout() {
  return <TourProvider><CopilotProvider><Shell /></CopilotProvider></TourProvider>
}

function Shell() {
  const { t, locale, setLocale } = useI18n()
  const { isAdmin, groups, group, setGroupId } = useSession()
  const { dark, toggle } = useTheme()
  const wide = !!Grid.useBreakpoint().lg
  const [menuOpen, setMenuOpen] = useState(false)
  const location = useLocation()
  const [collapsed, setCollapsed] = useState(() => localStorage.getItem('siderCollapsed') === '1')
  const [palette, setPalette] = useState(false)
  const [help, setHelp] = useState(false)
  const counts = useNavCounts()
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
      out.push({ id: 'top', items: topItems })
    }
    for (const g of NAV.filter((n): n is NavGroup => 'items' in n && canSee(n))) {
      const children = g.items.filter(canSee)
      if (children.length) {
        out.push({ id: g.key, titleKey: g.key, items: children })
      }
    }
    return out
  }, [isAdmin, isGroupAdmin, deceptionEnabled])

  const selected = '/' + location.pathname.split('/')[1]
  const currentGroup = navGroups.find(g => g.items.some(i => i.path === selected))?.id
  const [expanded, setExpanded] = useState<string[]>(['navGroupOps', 'navGroupAssets', 'navGroupAuto', 'navGroupDetect'])
  useEffect(() => {
    if (currentGroup) setExpanded(prev => (prev.includes(currentGroup) ? prev : [...prev, currentGroup]))
  }, [currentGroup])
  const flip = (id: string) => setExpanded(prev => (prev.includes(id) ? prev.filter(x => x !== id) : [...prev, id]))

  const collapse = () => {
    localStorage.setItem('siderCollapsed', collapsed ? '0' : '1')
    setCollapsed(!collapsed)
  }
  useGlobalKeys({ palette: () => setPalette(true), help: () => setHelp(true), sider: wide ? collapse : () => setMenuOpen(o => !o) })

  const groupSelect = (
    <Select
      aria-label={t('currentGroup')}
      showSearch
      optionFilterProp="label"
      style={compact ? { width: 184 } : undefined}
      prefix={<TeamOutlined style={{ color: 'var(--ant-color-text-tertiary)' }} />}
      value={group?.id}
      placeholder={t('noGroups')}
      onChange={setGroupId}
      options={groups.map(g => ({ value: g.id, label: g.name }))}
      notFoundContent={t('noGroups')}
    />
  )

  const navLink = (item: NavItem, iconOnly: boolean) => {
    const active = selected === item.path
    const link = (
      <Link
        to={item.path}
        data-tour={item.path}
        className={active ? 'nav-item active' : 'nav-item'}
        aria-label={iconOnly ? t(item.key) : undefined}
        aria-current={active ? 'page' : undefined}
        onClick={() => setMenuOpen(false)}
      >
        {item.icon}
        {iconOnly ? !!counts[item.path] && <span className="nav-dot" /> : (
          <>
            <span className="nav-text">{t(item.key)}</span>
            {!!counts[item.path] && <span className="nav-count">{counts[item.path]}</span>}
          </>
        )}
      </Link>
    )
    return <li key={item.path}>{iconOnly ? <Tooltip title={t(item.key)} placement="right">{link}</Tooltip> : link}</li>
  }

  // 侧栏：日常分组在上面滚动，系统管理固定在底部；收起时只剩图标，导览靠 data-tour 找目标
  const renderSidebar = (iconOnly: boolean) => {
    const system = navGroups.find(g => g.id === 'navGroupSystem')
    const toggleButton = (
      <Button type="text" className="topbar-icon-btn sidebar-toggle" aria-label={t('navigation')} aria-expanded={!iconOnly}
        icon={iconOnly ? <MenuUnfoldOutlined /> : <MenuFoldOutlined />} onClick={collapse} />
    )
    return (
      <div className={iconOnly ? 'sidebar is-collapsed' : 'sidebar'}>
        <div className="brand-row">
          <Link to="/overview" aria-label="OpenXDR" onClick={() => setMenuOpen(false)}><Logo size={22} />{!iconOnly && 'OpenXDR'}</Link>
          {wide && !iconOnly && toggleButton}
        </div>
        {iconOnly ? toggleButton : <div className="app-group">{groupSelect}</div>}
        <nav className="nav-scroll" aria-label={t('navigation')}>
          {navGroups.filter(g => g !== system).map(g => {
            const open = iconOnly || !g.titleKey || expanded.includes(g.id)
            const total = g.items.reduce((sum, item) => sum + (counts[item.path] ?? 0), 0)
            return (
              <section key={g.id} className="nav-group">
                {g.titleKey && !iconOnly && (
                  <button type="button" className="nav-label" aria-expanded={open} onClick={() => flip(g.id)}>
                    {t(g.titleKey)}
                    {!open && total > 0 && <span className="nav-count">{total}</span>}
                    {open ? <DownOutlined /> : <RightOutlined />}
                  </button>
                )}
                {open && <ul className="nav-list">{g.items.map(item => navLink(item, iconOnly))}</ul>}
              </section>
            )
          })}
        </nav>
        {system && (iconOnly ? (
          <nav className="nav-bottom" aria-label={t('navGroupSystem')}>
            <ul className="nav-list">{navLink({ ...system.items[0], key: 'navGroupSystem' }, true)}</ul>
          </nav>
        ) : (
          <nav className="nav-bottom nav-group" aria-label={t('navGroupSystem')}>
            <button type="button" className="nav-item" aria-expanded={expanded.includes(system.id)} onClick={() => flip(system.id)}>
              <SettingOutlined />
              <span className="nav-text">{t('navGroupSystem')}</span>
              <span className="nav-chevron">{expanded.includes(system.id) ? <DownOutlined /> : <RightOutlined />}</span>
            </button>
            {expanded.includes(system.id) && <ul className="nav-list">{system.items.map(item => navLink(item, false))}</ul>}
          </nav>
        ))}
      </div>
    )
  }

  return (
    <AntLayout className="app-shell" style={{ minHeight: '100vh' }}>
      {wide ? (
        <AntLayout.Sider theme="light" width={240} collapsedWidth={52} collapsed={collapsed} className="app-sider">
          {renderSidebar(compact)}
        </AntLayout.Sider>
      ) : (
        <Drawer placement="left" size={240} closable={false} open={menuOpen} onClose={() => setMenuOpen(false)} styles={{ body: { padding: 0 } }}>
          {renderSidebar(false)}
        </Drawer>
      )}
      <AntLayout className="app-main-wrap" style={{ minWidth: 0 }}>
        <AntLayout.Header className="app-header">
          {wide ? (
            <Button className="search-trigger app-search" icon={<SearchOutlined />} onClick={() => setPalette(true)}>
              <span>{t('paletteTrigger')}</span><kbd>{mac ? '⌘' : 'Ctrl '}K</kbd>
            </Button>
          ) : (
            <>
              <Button type="text" className="topbar-icon-btn" aria-label={t('navigation')} aria-expanded={menuOpen} icon={<MenuUnfoldOutlined />} onClick={() => setMenuOpen(true)} />
              <Link to="/overview" aria-label="OpenXDR" style={{ display: 'flex' }}><Logo size={22} /></Link>
              <Button type="text" className="topbar-icon-btn app-search" aria-label={t('paletteTrigger')} icon={<SearchOutlined />} onClick={() => setPalette(true)} />
            </>
          )}
          {compact && <div className="app-group">{groupSelect}</div>}
          <div style={{ flex: 1 }} />
          <LiveAgentBar />
          <ApprovalBell />
          {wide && (
            <Button
              data-copilot-trigger
              icon={<GeminiSparkle size={14} />}
              onClick={() => window.dispatchEvent(new CustomEvent('openxdr:open-copilot', { detail: { sessionId: null } }))}
            >
              {t('shellAskAi')}
            </Button>
          )}
          <Tooltip title={t(dark ? 'lightMode' : 'darkMode')}>
            <Button type="text" className="topbar-icon-btn" aria-label={t(dark ? 'lightMode' : 'darkMode')} icon={dark ? <MoonOutlined /> : <SunOutlined />} onClick={toggle} />
          </Tooltip>
          <Tooltip title={locale === 'zh' ? 'English' : '中文'}>
            <Button type="text" className="topbar-lang-btn" onClick={() => setLocale(locale === 'zh' ? 'en' : 'zh')}>{locale === 'zh' ? 'EN' : '中'}</Button>
          </Tooltip>
          <UserMenu onHelp={() => setHelp(true)} />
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
