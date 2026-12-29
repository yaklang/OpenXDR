# 管理控制台

`web/` 是 OpenXDR 的 React 单页管理控制台：承载总览、安全事件、日志检索、资产与身份、检测配置、AI 会话与审批、系统管理全部界面。它由 nginx 提供静态产物并同源代理 `/api/`，认证、RBAC、分页与业务规则最终由 Go 服务端判定；前端 `AdminOnly` 只是避免用户点进满屏 403 的便利层。入口为 `web/src/main.tsx` 与 `web/src/App.tsx`，接口与类型集中在 `web/src/api.ts`。`pages/` 是独立的公开项目主页，不属于控制台，改产品时不要动它。

> 基线：v0.7.0（2026-12-16），以当前代码为准。相关文档：[系统架构](../01-overview/architecture.md)、[REST API](api.md)、[认证与安全](security.md)、[AI 运行时](../04-ai/runtime.md)、[Orchestrator Copilot](../04-ai/copilot.md)、[事件研判](../03-detection/triage.md)、[自主响应](../05-response/autonomous-response.md)、[部署](../deployment.md)、[控制台开发约定](../../web/README.md)。

## 1. 技术栈与总体结构

| 层 | 技术 / 版本（`web/package.json`） | 位置与说明 |
|---|---|---|
| UI 框架 | React `^19.2.8`、React DOM `^19.2.8` | `web/package.json:19`；`StrictMode` 挂载于 `web/src/main.tsx:19` |
| 语言 / 构建 | TypeScript `~6.0.2`、Vite `^8.3.5`、`@vitejs/plugin-react ^6.0.4` | `web/package.json:34`、`web/package.json:35`；`build` 为 `tsc -b && vite build`（`web/package.json:8`） |
| 组件库 | antd `^6.6.6`、`@ant-design/icons ^6.3.4` | `web/package.json:16`；中文/英文 locale 与暗色算法由 `ThemeProvider` 统一注入 |
| 路由 | react-router `^8.4.0` | `web/package.json:22`；`createBrowserRouter`（`web/src/App.tsx:84`） |
| 数据请求 | TanStack Query `^5.104.3` | `web/package.json:15`；全局 `QueryClient` 默认值见 `web/src/main.tsx:11` |
| 图谱 / 3D | `d3-force ^3.0.0`、`three ^0.185.1`、`@react-three/fiber ^9.8.2` | `d3-force` 仅用于资产图谱（`web/src/components/AssetGraph.tsx:4`）；three 用于欢迎页黑洞（`web/src/welcome/BlackHole.tsx:3`） |
| 动效 | `motion ^12.43.0` | `web/package.json:18`；Copilot、LiveAgentBar、欢迎流程使用 `motion/react` |
| Markdown | `react-markdown ^10.1.0`、`remark-gfm ^4.0.1` | `web/package.json:21`、`web/package.json:23`；模型输出不渲染原始 HTML（`web/src/components/Markdown.tsx:14`） |
| 质量工具 | `oxlint ^1.75.0`、`@types/*` | `web/package.json:33`；`npm run lint` 即 `oxlint`（`web/package.json:9`） |

启动装配顺序：`web/src/main.tsx:18` 依次包 `I18nProvider` → `ThemeProvider` → `QueryClientProvider` → `App`。`App` 先取 `/api/me`（`web/src/App.tsx:136`）：pending 显示全屏 Spin，失败显示 `LoadError` 可重试，未登录渲染 `LoginPage`；已登录后包 `SessionProvider` 与 `SetupGate`，再挂载 `RouterProvider`（`web/src/App.tsx:140-145`）。`QueryClient` 默认查询失败最多重试 1 次，`Unauthorized` 不重试，窗口重新聚焦不自动刷新（`web/src/main.tsx:12`）；任一 API 返回 401 会派发 `openxdr:session-expired`，由 `web/src/main.tsx:16` 统一清会话。

```text
main.tsx
  I18nProvider → ThemeProvider(ConfigProvider) → QueryClientProvider → App
    ├─ GET /api/me 失败 → LoadError；无会话 → LoginPage
    └─ SessionProvider(GET /api/groups) → SetupGate(GET /api/setup)
         └─ RouterProvider
              └─ Layout → TourProvider → CopilotProvider → Shell
                   ├─ 侧栏（Sider / Drawer）+ 顶栏（LiveAgentBar、搜索、Ask AI、主题、语言、审批铃）
                   ├─ NotifyBanner（管理员）+ <Outlet/> 懒加载页面
                   └─ CommandPalette、ShortcutHelp、CopilotDrawer
```

## 2. 路由全表

页面通过 `page(loader, name, admin)` 按路由懒加载：首屏只带外壳与登录页，其余页面进入时才取模块；加载异常回退 `RouteError`，带「重新加载 / 回首页」两个出口（`web/src/App.tsx:69-82`、`web/src/App.tsx:51-60`）。`AdminOnly` 用 `Result status="403"` 拦截非 admin（`web/src/App.tsx:63-67`），但后端仍独立校验（`web/src/App.tsx:62`）。

| 路径 | 页面 / 行为 | 懒加载 | 权限与说明 |
|---|---|---|---|
| `/` | `Home` | 否 | `?incident=` → `/incidents/:id`；`?session=` → `/chat/:session`；否则 `/overview`（`web/src/App.tsx:12-19`） |
| `/login` | `<Navigate to="/">` | 否 | 已登录再访问直接回首页（`web/src/App.tsx:94`）；未登录时由 `App` 渲染 `LoginPage` |
| `/chat`、`/chat/:sessionId` | `ChatLegacyRedirect` | 否 | 取消独立对话页：回 `/overview` 并派发 `openxdr:open-copilot` 打开目标会话/预填 prompt（`web/src/App.tsx:22-36`） |
| `/overview` | `OverviewPage` | 是 | 总览，默认首页 |
| `/incidents`、`/incidents/:id` | `IncidentsPage`、`IncidentDetailPage` | 是 | 安全事件列表与详情（详情含图谱、进程树/证据图切换、AI 研判、处置；进程链见 §8.1）。第三方连接器或 AV 扫描集成提交的告警标「第三方 · 集成名」，含第三方内容的事件在研判结论上方说明其未经平台核实、处置须审批且不自动结案（`web/src/components/ExternalEvidence.tsx:8`、:19`） |
| `/events` | `EventsPage` | 是 | 日志检索 |
| `/decoys` | `DecoysPage` | 是 | 诱饵；仅 `deceptionConfig.enabled === true` 时出现在导航与命令面板（`web/src/app/Layout.tsx:202-208`） |
| `/assets`、`/assets/:id` | `AssetsPage`、`AssetDetailPage` | 是 | 资产列表与详情（可选列、批量归组/交接 AI，见 §8.2） |
| `/identities`、`/identities/:id` | `IdentitiesPage`、`IdentityDetailPage` | 是 | 全局身份列表与详情 |
| `/asset-map` | `AssetMapPage` | 是 | 资产图谱 |
| `/attack-surface` | `AttackSurfacePage` | 是 | 攻击面与暴露服务 |
| `/reports` | `ReportsPage` | 是 | AI 会话报告中心 |
| `/tasks` | `TasksPage` | 是 | 定时任务、运行看板与日历（列表/日历模式记忆，见 §8.2） |
| `/findings` | `FindingsPage` | 是 | 运维待办与跟进（批量处理，见 §8.2） |
| `/control` | `ControlPage` | 是 | 自治总控（事实、意图、待答问题、常设规矩） |
| `/memories` | `MemoriesPage` | 是 | AI 长期记忆 |
| `/approvals` | `ApprovalsPage` | 是 | 审批中心；菜单仅组管理员可见（`web/src/app/nav.tsx:53`） |
| `/rules` | `RulesPage` | 是 | 检测规则 + ATT&CK 矩阵标签页（自定义规则批量/导入见 §8.2） |
| `/av-rules` | `AVRulesPage` | 是 | admin-only（`web/src/App.tsx:116`）；平台 AV 规则（ClamAV / YARA）新建、编辑、启停与删除，见 [文件检测与 AV](../03-detection/av.md) |
| `/attack` | `<Navigate to="/rules?tab=attack">` | 否 | 老链接兼容（`web/src/App.tsx:118`） |
| `/containment` | `ContainmentPage` | 是 | 自主响应策略、生效处置与撤回；WAF 封锁另显示网站名、在线状态、领取进度与剩余时间，离线时不能批准；网关封锁显示网关名和生效后的验证结果，agent 离线或过旧时不能批准 |
| `/containment/addresses/:ip` | `AddressPage` | 是 | 按自主响应权限查看地址归属、近七天告警、封锁验证与处置历史，有权限时可提前解封 |
| `/suppressions` | `SuppressionsPage` | 是 | 抑制规则与误报草案 |
| `/trusted-sources` | `TrustedSourcesPage` | 是 | 已知自动化来源 |
| `/intel` | `IntelPage` | 是 | 威胁情报与订阅 |
| `/integrations` | `LinksPage` | 是 | 全局管理员查看产品和网关状态、生成接入码、登记既有配置。「高级设置」保留集成身份、令牌、连接器、流量源、执行器与网关等配置，见[产品对接](integrations.md#25-产品对接与换令牌) |
| `/users` | `UsersPage` | 是 | admin-only（`web/src/App.tsx:125`） |
| `/groups` | `GroupsPage` | 是 | admin-only（`web/src/App.tsx:126`） |
| `/audit` | `AuditPage` | 是 | admin-only（`web/src/App.tsx:127`） |
| `/settings` | `SettingsPage` | 是 | admin-only（`web/src/App.tsx:128`）；标签记在地址栏；标签含通知、AI 模型、AI 知识、外部情报、AI 用量、研判准确度、匿名遥测、运行参数（`RunParamsSettings`，按组改阈值与开关，环境变量锁定的项只读，见 [deployment.md](../deployment.md#运行参数控制台可改)）、功能开关（`web/src/pages/SettingsPage.tsx:17`） |
| `/welcome` | `WelcomeReplay` | 是 | 重看欢迎流程，不改初始化状态（`web/src/welcome/WelcomeReplay.tsx:8-14`） |
| `*` | `NotFound` | 否 | 404 结果页，可回 `/overview`（`web/src/App.tsx:38-49`） |

`web/src/pages/` 共 29 个页面文件（含 `LoginPage`），加上 `welcome/WelcomeReplay` 共 30 个页面组件；路由表中 29 条走 `page()` 懒加载，其中 6 条 admin-only（含 `AVRulesPage`）。`web/src/components/` 顶层 100 个文件（87 个 `.tsx`、8 个 `.ts`、5 个 `.css`，另有 `iso/` 子目录）。根路由还配了 `hydrateFallbackElement` 全屏 Spin（`web/src/App.tsx:90`）与 `errorElement`（`web/src/App.tsx:88`）。

## 3. 布局、导航与全局交互

### 3.1 侧栏与导航

`Layout` 只做 Provider 包装：`TourProvider → CopilotProvider → Shell`（`web/src/app/Layout.tsx:162-164`）。`Shell` 在 `lg` 及以上用固定 `Sider`（宽 240、收起 52，`web/src/app/Layout.tsx:326-329`），窄屏改用左侧 `Drawer`（`web/src/app/Layout.tsx:330-334`）；收起状态记在 `localStorage['siderCollapsed']`（`web/src/app/Layout.tsx:173`）。侧栏从上到下是标志与收起按钮、组选择器、可滚动的分组菜单、固定在底部的系统管理（`web/src/app/Layout.tsx:274-322`）；收起时只剩图标，有待办的条目带圆点。分组可折叠，默认展开运营、资产、自动化、检测四组，进入系统管理的页面时那一组自动展开（`web/src/app/Layout.tsx:222-228`）；分组折起时标题旁显示组内待办合计。

导航定义集中在 `web/src/app/nav.tsx:25-77`，菜单即信息架构：

| 分组 | 导航 key | 条目（路径，快捷键） | 可见条件 |
|---|---|---|---|
| 顶层（无标题） | — | `/overview`（`o`） | 全部用户 |
| 安全运营 | `navGroupOps` | `/incidents`（`i`）、`/containment`、`/findings`（`f`）、`/events`（`e`） | 全部用户 |
| 资产 | `navGroupAssets` | `/assets`（`a`）、`/identities`、`/asset-map`、`/decoys`、`/attack-surface` | `/decoys` 需欺骗开启 |
| 自动化 | `navGroupAuto` | `/reports`（`r`）、`/tasks`（`t`）、`/control`、`/memories`、`/approvals`（`p`，`groupAdmin`） | 审批需组管理员（全局 admin 也算） |
| 检测配置 | `navGroupDetect` | `/rules`（`d`）、`/av-rules`、`/suppressions`、`/trusted-sources`、`/intel` | 全部用户（`/av-rules` 页面本身 admin-only；导航见 `web/src/app/nav.tsx:60`） |
| 系统管理 | `navGroupSystem` | `/settings`、`/integrations`、`/users`、`/groups`、`/audit` | 仅全局 `admin`（`web/src/app/nav.tsx:67-76`） |

分组中文名见 `web/src/i18n.tsx:831-839`、`web/src/i18n.tsx:1031`、`web/src/i18n.tsx:2196`（英文对应 `web/src/i18n.tsx:4487` 起：`navGroupOps`/`navGroupAuto`/`navGroupDetect`；`navGroupSystem` 在 `web/src/i18n.tsx:4687`，`navGroupAssets` 在 `web/src/i18n.tsx:5831`）。`crumbsOf()` 用路径第一段反查分组与页面，供详情页面包屑和文档标题共用（`web/src/app/nav.tsx:80-89`）。

菜单条目右侧显示待办计数，与总览共用同一份查询缓存（`web/src/app/Layout.tsx:25-48`）：`/incidents` 用 `stats.reviewIncidents`（30s 轮询）、`/findings` 用 open 总数（60s）、`/approvals` 用 pending 数（仅组 admin，10s）、`/suppressions` 用 `status === 'proposed'`（60s）、`/control` 用 open 问题数（60s）、`/reports` 用未读且 `level !== 'ok'` 的报告数（30s）。浏览器标签页标题带待复核数：`(n) 页面 · OpenXDR`（`web/src/app/Layout.tsx:193-199`）。

### 3.2 顶栏、账号菜单与桌面通知

顶栏（`web/src/app/Layout.tsx:336-368`）从左到右：搜索框（显示 `⌘/Ctrl K`，点开命令面板）、`LiveAgentBar`、`ApprovalBell`（仅组 admin，10s 轮询 pending 数，`web/src/app/Layout.tsx:77-98`）、「问 AI」按钮（派发 `openxdr:open-copilot`，`web/src/app/Layout.tsx:352-360`）、明暗切换、语言切换、头像菜单。窄屏时左侧换成菜单按钮、标志和搜索图标，不显示「问 AI」按钮。组选择器在侧栏顶部，侧栏收起时移到搜索框右边（`web/src/app/Layout.tsx:236-249`、`web/src/app/Layout.tsx:348`）。

头像菜单 `UserMenu`（`web/src/app/Layout.tsx:100-154`）含：账号与角色、外观（system / light / dark）、桌面通知开关（`Notification` 可用时）、界面导览、重看欢迎页（跳 `/welcome`）、快捷键帮助、退出登录。桌面通知需 `localStorage['desktopNotify'] === '1'` 且已授权；仅当页面不可见且待复核事件数或待审批数增加时弹系统通知，点击回到对应页面（`web/src/app/Layout.tsx:50-75`）。

管理员在内容区顶部看到 `NotifyBanner`（`web/src/app/Layout.tsx:370`），非管理员在总览页看到（`web/src/pages/OverviewPage.tsx:164`）。它在通知健康状态非 `ok` 且 `pendingIncidents > 0` 时显示，区分「通知渠道未配置」与「连续投递失败」两档；在 `/settings` 不显示；本会话可收起，签名 `status:pendingIncidents` 变化后重新出现，存于 `sessionStorage['openxdr_notify_banner_dismissed']`（`web/src/components/NotifyBanner.tsx:10-27`、`web/src/components/NotifyBanner.tsx:29-37`）。

### 3.3 快捷键、命令面板与最近访问

全局快捷键在 `web/src/app/shortcuts.tsx`：

| 按键 | 行为 | 源码 |
|---|---|---|
| `Ctrl/⌘ + K` | 打开/关闭命令面板 | `web/src/app/Layout.tsx:182-192` |
| `/` | 打开命令面板 | `web/src/app/shortcuts.tsx:47` |
| `?` | 快捷键帮助 | `web/src/app/shortcuts.tsx:48` |
| `[` | 收起/展开侧栏（窄屏开关抽屉） | `web/src/app/shortcuts.tsx:49`、`web/src/app/Layout.tsx:234` |
| `N` | 新建 Copilot 对话（唤起悬浮入口） | `web/src/app/shortcuts.tsx:50` |
| `G` 后 1.5s 内按页面键 | 跳转页面；可用键由 `NAV` 的 `hotkey` 且当前用户可见决定 | `web/src/app/shortcuts.tsx:32-37`、`web/src/app/shortcuts.tsx:43-52` |
| `J / K` | 帮助面板列为事件队列切换（帮助文案 `shortcutQueue`） | `web/src/app/shortcuts.tsx:64`；详情侧栏队列见 `web/src/pages/IncidentDetailPage.tsx:87`（按键绑定未逐行核实） |

输入框、文本域、下拉框、可编辑元素、带修饰键或模态框打开时不抢键（`web/src/app/shortcuts.tsx:9-13`）。

`CommandPalette`（`web/src/app/CommandPalette.tsx:29`）在打开时才拉资产与未结案事件（`status=unresolved&limit=200`，`staleTime: 30s`，`web/src/app/CommandPalette.tsx:39-40`），结果分五组：

1. **最近访问**（仅空查询时，最多 5 条）：读 `localStorage['recentVisits']`（`web/src/app/recent.ts:6`、`web/src/app/recent.ts:19-27`）。
2. **页面**：按翻译后的菜单名或路径匹配，带 `G + 键` 提示（`web/src/app/CommandPalette.tsx:53-56`）。
3. **主机**：匹配 hostname 或 IP，最多 6 条（`web/src/app/CommandPalette.tsx:57-58`）。
4. **未结案事件**：匹配标题或 ID，最多 6 条，带等级标签（`web/src/app/CommandPalette.tsx:59-60`）。
5. **操作**：打开 Copilot、切换到其他组、切主题、切语言、启动导览、重看欢迎页、打开快捷键帮助；支持中英关键词搜索（`web/src/app/CommandPalette.tsx:62-70`）。

键盘 `↑/↓/Enter/Esc` 操作，`Esc` 关闭并清空输入（`web/src/app/CommandPalette.tsx:75-107`）。最近访问记录由详情页的 `useRemember` 写入：事件详情（`web/src/pages/IncidentDetailPage.tsx:138`）、资产详情（`web/src/pages/AssetDetailPage.tsx:214`），去重后最多保留 8 条，登出或会话过期时清空（`web/src/app/session.tsx:27`、`web/src/app/recent.ts:25`）。

### 3.4 会话、当前组与主题

- **会话**：`SessionProvider` 在登录后拉 `/api/groups`（`web/src/app/session.tsx:30-70`）；当前组 ID 存 `localStorage['groupId']`，记录失效或组被移出时回落到第一个可见组（`web/src/app/session.tsx:34-45`）。`isAdmin` 为全局角色 `admin`；`canWrite` 为角色非 `viewer`；`useCanAct()` 要求全局非只读且目标组内为 `admin` 或 `analyst`（`web/src/app/session.tsx:59-60`、`web/src/app/session.tsx:84-90`）。`clearSession` 清掉除 `me` 外的所有查询、把 `me` 置空、重置实时运行态并清最近访问；主题、语言、`groupId` 等本地偏好保留（`web/src/app/session.tsx:23-28`）。`useMe` 用 `staleTime: Infinity`，把 401 转成 `null` 以进入登录页（`web/src/app/session.tsx:92-99`）。
- **登录页**：`LoginPage` 左侧品牌介绍、右侧表单，窄屏只留表单；提供主题与语言切换；登录成功后清旧查询并写入 `me`（`web/src/pages/LoginPage.tsx:13-34`、`web/src/pages/LoginPage.tsx:36-84`）。
- **主题**：`ThemeMode = 'system' | 'light' | 'dark'`，默认 `system`，跟随 `prefers-color-scheme: dark`；选择存 `localStorage['theme']`，`system` 时删除该键；解析结果写入 `document.documentElement.dataset.theme`（`web/src/app/theme.tsx:7-17`、`web/src/app/theme.tsx:56-73`）。浅色、深色两套颜色都定义在 `PALETTE`（`web/src/app/theme.tsx:19-39`），经 antd `ConfigProvider` 注入 token（字号 13、控件高 28、圆角 8，`web/src/app/theme.tsx:77-158`）；主色、状态色与等级标签色用 `pinned()` 固定，不由 antd 算法推算（`web/src/app/theme.tsx:41-53`）。页面里不写颜色值，自定义样式引用 antd 的 CSS 变量或 `web/src/index.css` 的 `--fb-*`，同时切换 antd 中英文 locale、关闭双字按钮自动空格、标签默认 `filled`（`web/src/app/theme.tsx:78-82`）。
- **响应式**：`Page` 提供一行页头（标题、说明、右侧操作），详情页另有面包屑（`web/src/components/Page.tsx:9-39`）；`WIDE_ONLY = ['md']` 与 `useWideTable()` 用于窄屏收起次要列（`web/src/components/Page.tsx:42-43`）；`ROOMY_ONLY = ['xxl']` 与 `useRoomyTable()` 用于列多的表：视口 1600px 以上次要列单独显示，更窄时并进主列，1280px 宽也不用横向拖动（`web/src/components/Page.tsx:45-47`）；`STICKY_HEADER` 吸顶偏移 52px（`web/src/components/Page.tsx:49-50`）；`TableCard` / `FilterCard` 统一列表卡片与筛选条（`web/src/components/Page.tsx:52-77`）。

## 4. 悬浮 Copilot 与实时顶栏

### 4.1 悬浮入口与上下文

控制台不保留独立 AI 对话页，Copilot 是全局抽屉（`CopilotDrawer`），状态由 `CopilotProvider` 管理（`web/src/app/copilot.tsx:44-158`）。外部入口（顶栏 `Ask AI`、`N` 快捷键、旧 `/chat` 路由、`LiveAgentBar`、上手清单、交接链接）一律通过 `window` 事件 `openxdr:open-copilot` 唤起（`web/src/app/copilot.tsx:119-127`），可带 `sessionId`、`prompt`、`attached`、`fullscreen`；任何入口只能预填可编辑草稿，**严禁静默自动发送**（`web/src/app/copilot.tsx:84-98`）。页面通过 `useCopilotContext()` 登记当前焦点实体（资产、事件、待办、任务会话等），离开时只清自己的注册项，避免多实例互相覆盖（`web/src/app/copilot.tsx:167-178`；调用方见 `web/src/pages/AssetDetailPage.tsx:244`、`web/src/pages/IncidentDetailPage.tsx:149`、`web/src/pages/FindingsPage.tsx:188`、`web/src/pages/TasksPage.tsx:338`）。

`CopilotDrawer`（`web/src/components/CopilotDrawer.tsx:230`）关键行为：

| 项 | 机制 | 源码 |
|---|---|---|
| 会话来源 | 每个资产组单线程活跃会话（`fetchActiveCopilotSession`）；外部链接查看指定会话时改取 `fetchAgentSession`；无独立会话列表 | `web/src/components/CopilotDrawer.tsx:240-253` |
| 运行态轮询 | 活跃/查看会话 `running` 时 5s；消息历史 4s；任务看板 6s；待审批命令 3s（仅目标组 admin 且运行中） | `web/src/components/CopilotDrawer.tsx:245`、`web/src/components/CopilotDrawer.tsx:324`、`web/src/components/CopilotDrawer.tsx:332`、`web/src/components/CopilotDrawer.tsx:351` |
| 实时流 | `EventSource(/api/agent-sessions/:id/events)`，收 `snapshot` 帧更新流式文本、活跃工具、交互、压缩/收尾、看板；终态非 `running` 时关闭 SSE 并刷新终态，避免无限重连 | `web/src/components/CopilotDrawer.tsx:371-409`、`web/src/api.ts:1975` |
| 发送 | 无活跃会话先创建再 `startSessionMessage`；群角色须为 `admin` 或 `analyst` | `web/src/components/CopilotDrawer.tsx:238`、`web/src/components/CopilotDrawer.tsx:614` |
| 全屏 | 抽屉可切全屏 | `web/src/components/CopilotDrawer.tsx:778`、`web/src/components/CopilotDrawer.tsx:795` |

### 4.2 LiveAgentBar 与全局 SSE

`LiveAgentBar` 是顶栏常驻的 AI 运行态胶囊（`web/src/components/LiveAgentBar.tsx:41`）：

- **首屏与实时**：挂载时先 `GET /api/ai/live-agents` 拿快照（`web/src/components/LiveAgentBar.tsx:63`、`web/src/api.ts:3111`），同时 `subscribeGlobalAIEvents` 订阅 `EventSource('/api/ai/events')`（`web/src/components/LiveAgentBar.tsx:67`、`web/src/api.ts:3223`）。晚到的 HTTP 快照不覆盖已收到的 SSE 帧；SSE 重连后的新帧权威生效（`web/src/components/LiveAgentBar.tsx:57-65`）。
- **全局事件**：`agents.update` 更新快照；`incident.updated` 失效 `incidents`/`stats` 与当前事件相关查询；`verdict.revised` 失效事件查询；`question.opened` 失效 `questions`（`web/src/api.ts:3228-3258`、`web/src/components/LiveAgentBar.tsx:71-93`）。
- **断线重连**：连接状态 `connecting/live/reconnecting`；出错后指数退避，初始 3000ms、上限 30000ms，连接成功后重置（`web/src/api.ts:3217-3265`）。快照与连接状态由 `web/src/app/liveAgents.ts` 的 `useSyncExternalStore` 共享，登出/卸载清空，避免换账号短暂看到上一账号运行态（`web/src/app/liveAgents.ts:54-59`）。
- **展示与跳转**：定时任务运行只汇总个数，其他运行展示主任务进度、已用时（每秒计时，仅 `activeCount > 0` 时开）与模型名；点击任务卡片，事件运行跳 `/incidents/:id?tab=trace`，会话运行唤起 Copilot 查看该会话（`web/src/components/LiveAgentBar.tsx:103-107`、`web/src/components/LiveAgentBar.tsx:131-144`）。进度分段与任务看板状态映射在 `web/src/app/liveAgents.ts:103-140`。
- **保底轮询**：LiveAgentBar 本身不轮询快照，依赖 SSE + 重连；单个会话运行态另有上述 4–6s 轮询兜底（SSE 终态丢失时也能收尾，`web/src/components/CopilotDrawer.tsx:354`）。

## 5. `api.ts` 约定

`web/src/api.ts`（约 3000 行）集中全部接口函数、请求封装与响应类型，页面不直接散落 `fetch`（少量上传/下载/删除例外仍用 `fetch`）。

### 5.1 请求与错误模型

| 封装 | 行为 | 源码 |
|---|---|---|
| `get<T>` | GET 并 `r.json()`；非 2xx 走 `fail` | `web/src/api.ts:183-188` |
| `list<T>` | GET 列表，返回 `{ items, total?, truncated }`：总数读 `X-Total-Count`（缺失为 `undefined`），截断读 `X-Truncated === '1'` | `web/src/api.ts:191-203` |
| `post` | JSON POST，返回 `Response` 由调用方判 `ok` 并解析 | `web/src/api.ts:205-213` |
| `send(method, url, body?)` | 通用 JSON 写操作；非 2xx 抛 `HttpError`；返回 `Response` | `web/src/api.ts:1672-1682` |
| `check` | 401 派发 `SESSION_EXPIRED` 并抛 `Unauthorized` | `web/src/api.ts:172-177` |
| `fail` | 抛 `HttpError(status, 响应文本或 statusText)` | `web/src/api.ts:164-170`、`web/src/api.ts:179-181` |
| `errText` | 403/404/5xx 用统一文案；其他保留后端说明；`TypeError` 视为网络错误 | `web/src/components/format.tsx:124-133` |

`Unauthorized` 与 `SESSION_EXPIRED` 定义在 `web/src/api.ts:160-161`。类型按域集中：事件/告警/研判（`web/src/api.ts:1-157`）、进程树（`web/src/api.ts:244-289`）、待办（`web/src/api.ts:332-405`）、响应指令与复核（`web/src/api.ts:421-493`）、资产/图谱/攻击面/漏洞（`web/src/api.ts:569-2391`）、身份与目录（`web/src/api.ts:671-836`）、自治总控（`web/src/api.ts:922-1231`）、规则与情报（`web/src/api.ts:1389-1571`）、AI 设置与会话（`web/src/api.ts:1735-2043`）、任务/报告/主机导入（`web/src/api.ts:2045-2223`）、欺骗（`web/src/api.ts:2431-2491`）、AI 技能/策略与实时事件（`web/src/api.ts:3165-3277`）、匿名遥测设置（`web/src/api.ts:3279-3305`，`TelemetryView`/`TelemetryPreview` 与五个接口函数）。

### 5.2 轮询、后台任务与增量读取

- 轮询统一用 TanStack Query `refetchInterval`：导航计数 10–60s（`web/src/app/Layout.tsx:27-39`）、总览 30–60s（`web/src/pages/OverviewPage.tsx:139-146`）、通知健康 60s（`web/src/components/NotifyBanner.tsx:18`）、Copilot 3–6s（见上节）。运行态结束后多改为 `false` 停止轮询。
- 后台任务型接口返回 `AIJob<T>`：`status` 为 `none/running/done/failed`，带 `result/error/createdAt/finishedAt`（`web/src/api.ts:1331`）；事件解释、主机文档解析等使用它。
- 长会话历史 `fetchSessionHistory` 按 `afterSeq` 跨页拉取，刷新只取新增并保持窗口有界；切换会话中止追取，服务端重复返回旧页时终止（`web/src/api.ts:1940`，测试见 `web/test/sessionHistory.test.mjs:5-47`）。
- 列表筛选与分页以 URL 为准（`useSearchParams`）：事件、资产、待办、规则、设置、自治总控、事件详情、资产详情等页面把标签/页码/筛选写入 URL（如 `web/src/pages/FindingsPage.tsx:117-142`、`web/src/pages/AssetDetailPage.tsx:147-155`、`web/src/pages/SettingsPage.tsx:22-23`）。总数未知时显示未知或 `—`，不当作 0，也不据此宣称「全部处理完毕」（`web/src/pages/AssetDetailPage.tsx:253-256`、`web/src/pages/AssetDetailPage.tsx:456-460`）。

## 6. i18n 约定

`web/src/i18n.tsx` 使用轻量级双语字典。

- 中文词典 `zh`（`web/src/i18n.tsx:4`）与英文词典 `en`（`web/src/i18n.tsx:3663`）；`MsgKey = keyof typeof zh`（`web/src/i18n.tsx:3661`），英文以 `satisfies Record<MsgKey, string>` 约束（`web/src/i18n.tsx:7290`），**缺键或多余键编译不过**。新增可见文案必须中英文同时维护（`web/README.md:23`）。
- `I18nProvider` 默认 `zh`，仅当 `localStorage['locale'] === 'en'` 用 `en`（`web/src/i18n.tsx:7303-7309`）；切换同步写 `localStorage['locale']` 与 `document.documentElement.lang`（`zh-CN` / `en`，`web/src/i18n.tsx:7305-7308`）。
- `t(key, vars?)` 取当前词典，`{name}` 占位符按 `vars` 顺序替换（`web/src/i18n.tsx:7310-7314`）；页面通过 `useI18n()` 获取 `locale/setLocale/t`（`web/src/i18n.tsx:7318`）。键名按功能前缀分组（`nav*`、`incident*`、`finding*`、`copilot*`、`shell*`、`iso*` 等）。
- 语言切换入口在顶栏、账号菜单、命令面板、登录页与欢迎页；欢迎页文案另在 `web/src/welcome/copy.ts` 中按 locale 维护，协议正文在 `AGREEMENT`（`web/src/welcome/copy.ts:109-113`）。少数服务端原始文本（如数据源括号中的采集端）在英文界面可能保留中文，见 `web/src/pages/RulesPage.tsx:21`。

## 7. 首次引导与欢迎流程

`SetupGate` 包在路由外层（`web/src/App.tsx:142-144`），读取 `GET /api/setup`（`SetupState`：`agreementVersion`、`accepted`、`acceptedBy`、`acceptedAt`、`onboarded`，`web/src/api.ts:1703-1712`）：

| 条件 | 渲染 | 源码 |
|---|---|---|
| 查询 pending / 失败 | 全屏 Spin / `LoadError` | `web/src/welcome/SetupGate.tsx:16-17` |
| `isAdmin` 且（未同意协议或未完成引导） | `WelcomeFlow`（懒加载） | `web/src/welcome/SetupGate.tsx:19-23` |
| 非管理员且未同意协议 | `SetupWaiting` 等待页 | `web/src/welcome/SetupGate.tsx:23`、`web/src/welcome/WelcomeFlow.tsx:331` |
| 已同意且（非管理员或已引导） | 正常路由 `children` | `web/src/welcome/SetupGate.tsx:20` |

`WelcomeFlow`（`web/src/welcome/WelcomeFlow.tsx:45`）整体暗色、不继承控制台亮色 token（`web/src/welcome/WelcomeFlow.tsx:36-41`），四阶段 `present → hero → agreement → wizard`（`web/src/welcome/WelcomeFlow.tsx:19`）：

1. **片头 / 首屏**：`BlackHole` 懒加载 three.js 背景，无 WebGL 时退回渐变；片头可点击跳过（`web/src/welcome/WelcomeFlow.tsx:73-100`、`web/src/welcome/WelcomeFlow.tsx:100-162`）。
2. **用户协议**：`acceptAgreement(setup.agreementVersion)` 提交（`POST /api/setup/agreement`，`web/src/api.ts:1711`）；升级实例 `onboarded` 已为 true 时同意后直接回控制台；可拒绝并登出（`web/src/welcome/WelcomeFlow.tsx:163-200`）。
3. **四步引导**：`STEP_KEYS = ['ai', 'project', 'assets', 'webhook']`（`web/src/welcome/WelcomeFlow.tsx:20`），复用设置页 `AIModelSettings`、`NotifySettingsCard` 与资产页 `AddHostModal`；每步可跳过，跳过的键通过 `finishOnboarding(skipped)` 记入审计（`POST /api/setup/onboarded`，`web/src/welcome/WelcomeFlow.tsx:207-272`、`web/src/api.ts:1712`）；AI 与通知步骤点下一步前先保存，失败停在本步（`web/src/welcome/WelcomeFlow.tsx:218-231`）；资产步骤 5s 轮询等待新主机上线（`web/src/welcome/WelcomeFlow.tsx:306-320`）；支持「全部跳过」（`web/src/welcome/WelcomeFlow.tsx:246`）。
4. **重看模式**：`/welcome` 的 `WelcomeReplay` 以 `onExit` 运行，只读协议、不改任何初始化状态（`web/src/welcome/WelcomeReplay.tsx:8-14`）。

升级与首次安装的区分由服务端 `SetupState.onboarded` 判定。另有管理员上手清单 `GettingStarted`（`web/src/components/GettingStarted.tsx:12`）：六步（建组、加主机、分配组、配通知、开始对话、看导览）完成状态全部从真实查询推导，全部完成或手动关闭后不再显示（`localStorage['gettingStarted'] = 'off'`），挂在总览页顶部（`web/src/pages/OverviewPage.tsx:162`）。界面导览 `TourProvider` 首次登录自动播放，10 步指向菜单、搜索与账号入口，完成标记 `localStorage['tourDone']`，可从账号菜单、命令面板或上手清单重看（`web/src/app/tour.tsx:17-52`）。

## 8. 组件分类

公共交互组件在 `web/src/components/`，按用途可分为：

| 类别 | 代表组件 | 说明 |
|---|---|---|
| 图表 | `charts.tsx`（`ColumnChart`、`BarList`、`StackedColumnChart`、`SEVERITY_COLOR`、`useSeriesColor`） | 自绘 SVG/布局，无图表库；等级色固定（`web/src/components/charts.tsx:12-18`、`web/src/components/charts.tsx:44`、`web/src/components/charts.tsx:106`、`web/src/components/charts.tsx:142`） |
| 图谱 / 拓扑 | `AssetGraph.tsx`（d3-force 力导向 + 分区泳道，`web/src/components/AssetGraph.tsx:4`、`web/src/components/AssetGraph.tsx:565`）、`SurfaceGraph.tsx`（`web/src/components/SurfaceGraph.tsx:217`）、`IncidentGraph.tsx`（等距 SVG，列为资产/进程/连接/文件/外部发现/告警，`web/src/components/IncidentGraph.tsx:15`、`web/src/components/IncidentGraph.tsx:42`、`web/src/components/IncidentGraph.tsx:209`）、`iso/*` 等距设备与图例 | 资产图谱、攻击面、事件证据图 |
| 进程树 | `ProcessTreeGraph.tsx`（`web/src/components/ProcessTreeGraph.tsx:671`） | 二维缩进进程链 + 右侧常驻详情、只看告警分支、合成节点虚线/终止变淡、全屏、截断提示（§8.1；`web/src/components/ProcessTreeGraph.tsx:327-669`） |
| Markdown | `Markdown.tsx`（`web/src/components/Markdown.tsx:15`）、`LazyMarkdown.tsx`（懒加载包装，`web/src/components/LazyMarkdown.tsx:3-11`） | `react-markdown + remark-gfm`，外链 `target=_blank rel=noopener noreferrer`，不渲染原始 HTML |
| AI 研判与对话 | `VerdictCard.tsx`（`web/src/components/VerdictCard.tsx:75`）、`VerdictRevisions.tsx`（`web/src/components/VerdictRevisions.tsx:25`）、`ChatConversation.tsx`（`web/src/components/ChatConversation.tsx:266`）、`CopilotDrawer.tsx`、`LiveAgentBar.tsx`、`ArtifactDrawer.tsx`、`Handoff.tsx`、`FindingDecisionPanel.tsx`、`InlineInteractionCard.tsx`、`SessionTaskBoard.tsx`、`AIUsage.tsx`、`AIAccuracy.tsx`、`AISettings.tsx`、`AIKnowledgeSettings.tsx`、`AITracePanel.tsx`、`TelemetrySettings.tsx` | 研判结论、修订链、会话消息、产物、交接与 AI 设置；AI 模型标签页支持主服务与备用服务的自定义请求头（位于接口协议下方、API 密钥上方，与普通表单项同一样式；只显示名称与末四位，值可为空，留空沿用已保存值，换地址须重填或清空）；`TelemetrySettings.tsx` 为「系统设置 → 匿名遥测」标签页（总开关、七层勾选、预览载荷、立即上传、撤销并忘记与最近上传记录） |
| 页面骨架与表单 | `Page.tsx`、`LoadError.tsx`、`ModalForm.tsx`、`AddHostModal.tsx`、`ImportHostsModal.tsx`、`ExportAssetsModal.tsx`、`SuppressModal.tsx`、`ResolveModal.tsx`、`ContactsDrawer.tsx`、`ApprovalActions.tsx`、`CommandDetailDrawer.tsx`、`CommandVerificationDrawer.tsx` | 统一标题、错误/重试、弹窗与抽屉 |
| 资产 / 身份 / 检测 / 运维域组件 | `AssetProfile.tsx`、`AssetControlCard.tsx`、`AssetVulns.tsx`、`AssetChangeRecords.tsx`、`AssetIdentityAccounts.tsx`、`HostResources.tsx`、`CollectorHealth.tsx`、`IdentityParts.tsx`、`IdentityCandidates.tsx`、`LocalAccounts.tsx`、`TemporalGaps.tsx`、`TemporalRuleAtAlert.tsx`、`AttackMatrix.tsx`、`CustomRules.tsx`、`ThreatBookLookup.tsx`、`VTFileLookup.tsx`（VirusTotal 文件报告查询，挂在 `IntelPage`，`web/src/pages/IntelPage.tsx:307`；「加入 IOC 库」仅 admin 可点）、`PublicDests.tsx`、`Schedule.tsx`、`TaskCalendar.tsx`、`FeishuApproval.tsx`、`ExternalTickets.tsx`、`IntegrationSubscriptions.tsx`、`DeceptionEngine.tsx`、`ControlKeysTab.tsx`、`ControlQuestionsTab.tsx`、`StandingRulesTab.tsx`、`EventFacts.tsx`、`EventAIDrawer.tsx`、`IncidentFacts.tsx`、`IncidentWorkCard.tsx`、`IncidentGroupTable.tsx`、`TriageHistory.tsx` | 各业务域的详情卡片、标签页与弹窗 |
| 纯逻辑辅助 | `format.tsx`（时间、等级、状态、`errText`、主机状态）、`eventSummary.ts`、`incidentQueue.ts`、`control.ts`、`verdict.ts`、`workerActivity.ts`、`rowLink.ts`、`useFlash.ts`、`identityText.ts` | 跨页共用口径，避免各页各写一套 |

`format.tsx` 的 `hostState` 用 5 分钟心跳阈值统一主机在线口径（`web/src/components/format.tsx:136-147`）。`LoadError` 把「查询失败」与「没有数据」分开，显示原因与重试按钮（`web/src/components/LoadError.tsx:6-13`）。

### 8.1 事件详情：进程谱系（进程链）

事件详情的图谱视图在「进程链 / 证据图」间切换（`graphView` 默认 `auto`，`web/src/pages/IncidentDetailPage.tsx:121`、`web/src/pages/IncidentDetailPage.tsx:323-337`），进程链数据取 `GET /api/incidents/{id}/process-tree`（`web/src/pages/IncidentDetailPage.tsx:123-128`，`staleTime: 30_000`，可手动刷新）。

**服务端构图**（`server/internal/api/processtree.go:116-422`）以事件告警为种子、从 `events` 的进程事件（class_uid 1007）还原血缘：

| 步骤 | 行为 | 上限与边界 | 源码 |
|---|---|---|---|
| 1. 种子 | 取事件告警（按时间升序），每条告警的进程事件 `ProcessGUID` 作种子并挂 `alerts`（标题/严重度/时间）；无 `ProcessGUID` 的告警跳过 | 最多 500 条种子；满额时置 `truncated` 并按事件全部告警重算时间窗 | `server/internal/api/processtree.go:136-219` |
| 2. 祖先链 | 从种子沿父 GUID 上溯，父进程节点以创建事件补齐；`parentOf` 跨种子共享，同一链只查一遍 | 最多 10 层；节点总数 80；超限置 `truncated` | `server/internal/api/processtree.go:21-32`、`server/internal/api/processtree.go:226-264`、`server/internal/api/processtree.go:463-489` |
| 3. 同期兄弟 | 展开直接父进程在同一时间窗内的兄弟进程，还原同一终端会话的一串命令 | 每父最多 40 个（多取 1 条判定截断）；窗口 前 2 分钟 / 后 5 分钟 | `server/internal/api/processtree.go:266-305` |
| 4. 向下 BFS | 从种子与「近期」节点（启动时间落在 `minTs−5m .. maxTs+15m`）向下展开子进程 | 最多 4 层；每次查询最多 120 子进程（多取 1 条判定截断）；不对远古祖先（如 8 小时前的 sshd）全量展开 | `server/internal/api/processtree.go:307-364`、`server/internal/api/processtree.go:491-496` |
| 5. 活动与退出 | 按 GUID 统计窗口内关联事件总数与 file(1001)/net(4001)/dns(4003) 数；找 `activity_id=2` 退出事件置 `terminated`/`endedAt` | 窗口 `minTs−5m .. maxTs+15m`；退出查询最多 `len(guids)*3` 条 | `server/internal/api/processtree.go:366-373`、`server/internal/api/processtree.go:547-604` |
| 6. 组装 | 清理指向树外的 `parentId`，按 `startedAt` 升序；边带 `deltaMs`（子进程启动相对父进程的毫秒差，非负才填） | 响应 `{nodes, edges, truncated}` | `server/internal/api/processtree.go:375-421`、`server/internal/api/processtree.go:69-79` |

补充规则：

- **创建事件查找** `queryProcessCreations`（`server/internal/api/processtree.go:499-543`）：按 GUID 批量查 1007 事件，每个 GUID 最多看 4 条，优先取非退出那条；行数撞上限时只看到退出事件的 GUID 退回单独查。
- **缺创建事件**：种子告警事件若带 `ParentID`（父 GUID），`walkProcessParent` 沿它继续上溯（`server/internal/api/processtree.go:472-479`）。
- **合成父节点**：创建事件没有父 GUID 但 raw 里有父进程名/PID 时，补一个 `parent:<assetId>:<name>[:<pid>]` 节点并标 `synthetic: true`（`server/internal/api/processtree.go:676-709`）；命令行拆 `args` 见 `server/internal/api/processtree.go:727`。
- 节点字段：`id`（进程 GUID，合成节点为 `parent:...`）、`parentId`、`assetId`、`hostname`、`name`、`executable`、`cmdLine`、`args`、`pid`、`ppid`、`username`、`container`、`startedAt`、`endedAt`、`terminated`、`synthetic`、`alerted`、`maxSeverity`、`alerts[]`、`eventCount`、`fileCount`、`networkCount`、`dnsCount`、`raw`（`server/internal/api/processtree.go:42-67`）。

**前端展示**（`web/src/components/ProcessTreeGraph.tsx`）：

- **二维自上而下缩进链**（`ProcessChainPanel`，`web/src/components/ProcessTreeGraph.tsx:327-669`）：每行一个进程，缩进每层 22px、8 层以后每层 10px（`web/src/components/ProcessTreeGraph.tsx:325`）；告警节点带警示图标与高亮底/边框（`≥5` 级红、其余黄），合成节点虚线斜体、已终止非告警节点变淡（`web/src/components/ProcessTreeGraph.tsx:583-601`）；显示 `container/name`、PID、相对父进程的启动时差（`web/src/components/ProcessTreeGraph.tsx:619-634`）；同一节点多告警显示 `!N`。
- **默认高亮**：优先最高危的告警进程，否则首个进程（`pickDefaultNodeId`，`web/src/components/ProcessTreeGraph.tsx:67-77`）；选中节点后其祖先链一并高亮（`ancestorsOf`，`web/src/components/ProcessTreeGraph.tsx:30`、`web/src/components/ProcessTreeGraph.tsx:375-378`）。
- **只看告警分支**：存在非告警分支时出现开关（`alertOnly`），开启后只保留告警节点及其祖先与全部后代（`alertLineageOf`，`web/src/components/ProcessTreeGraph.tsx:47-64`、`web/src/components/ProcessTreeGraph.tsx:350-364`、`web/src/components/ProcessTreeGraph.tsx:401-406`）；节点可折叠/展开；顶部显示进程数与告警数、刷新按钮、全屏按钮（全屏用 `Modal`，`web/src/components/ProcessTreeGraph.tsx:671-720`）；`truncated` 时提示只展示了部分（`web/src/components/ProcessTreeGraph.tsx:664-666`）。
- **右侧常驻详情**（`ProcessDetailBody`，`web/src/components/ProcessTreeGraph.tsx:156-322`）：头卡显示可执行路径、命令行（可复制）、PID、运行/终止标签、关联事件数与 file/net/dns 计数；列出该节点告警（链接到规则页）；字段表（`@timestamp`、`ended_at`、`process.*`、`user.name`、`host.name`、`container`、`process.args`）、可展开原始 JSON；跳转本资产/全局事件检索（`incidentId` 与 `canAct` 由详情页传入，`web/src/pages/IncidentDetailPage.tsx:326-334`）。
- **结束进程**：仅当用户在该组有处置权限（`canAct`）、节点有 `assetId` 与 `pid`、未终止且非合成节点时显示；下发 `kill_process` 并携带 `processGuid` 供 agent 核对进程身份（`web/src/components/ProcessTreeGraph.tsx:194-207`、`web/src/components/ProcessTreeGraph.tsx:277-282`；后端与签名见 [自主响应与响应处置](../05-response/autonomous-response.md)）。

### 8.2 列表页交互：列选择、批量操作与本地偏好

- **资产列表**（`web/src/pages/AssetsPage.tsx`）：列可选，默认 7 列、共 13 列，选择结果存 `localStorage['openxdr.assets.columns.v1']`（无效键过滤、全空回退默认，`web/src/pages/AssetsPage.tsx:28-57`、`web/src/pages/AssetsPage.tsx:89-94`、`web/src/pages/AssetsPage.tsx:200-219`）；筛选 `q/group/status/source/crit/owner` 同步到 URL 查询参数，`q` 匹配主机名、OS、角色、位置/云区域、备注、负责人姓名/组织、IP（`web/src/pages/AssetsPage.tsx:80-83`、`web/src/pages/AssetsPage.tsx:123-137`、`web/src/pages/AssetsPage.tsx:258-268`）；`rowSelection` 批量条：同组且 ≤10 台可交接 AI 助手（`web/src/pages/AssetsPage.tsx:156-171`、`web/src/pages/AssetsPage.tsx:221-231`），有写权限可发起意图运维，admin 可批量归组（逐台调用，`web/src/pages/AssetsPage.tsx:172-179`）；联系人抽屉按组展示，组 admin 可增删改、analyst 可见邮箱/电话、viewer 仅姓名/组织（`web/src/components/ContactsDrawer.tsx:11`、`web/src/components/ContactsDrawer.tsx:31-33`、`web/src/components/ContactsDrawer.tsx:110-125`）。
- **运维待办**（`web/src/pages/FindingsPage.tsx`）：批量勾选条件为「有处置权限」或「待处理且可对话」；批量条按选中项状态给出 标记已解决/已忽略（仅 open 且有权限）、重开（仅已关闭且有权限）、交接 AI 助手（仅 open 且同组 ≤10 条）（`web/src/pages/FindingsPage.tsx:194-199`、`web/src/pages/FindingsPage.tsx:264-296`）；`changeBatch` 调 `POST /api/findings/batch-status`，成功后提示 `affected` 数、清空选择并刷新列表（`web/src/pages/FindingsPage.tsx:164-181`）；翻页/改筛选清空选择（`web/src/pages/FindingsPage.tsx:183`）；批量操作经 `ResolveModal` 收集备注（`web/src/pages/FindingsPage.tsx:348-361`）。
- **自定义规则**（`web/src/components/CustomRules.tsx`）：筛选 `q/severity/class/platform/state`（含「未标平台」`__none__` 与「加载失败」`broken`），筛选变化清空已选（`web/src/components/CustomRules.tsx:70`、`web/src/components/CustomRules.tsx:88`、`web/src/components/CustomRules.tsx:210-226`）；admin 批量条支持「全选当前筛选结果」、启用/禁用/删除（经 `POST /api/custom-rules/batch`），跨页保留选择（`web/src/components/CustomRules.tsx:96`、`web/src/components/CustomRules.tsx:144-158`、`web/src/components/CustomRules.tsx:230-248`、`web/src/components/CustomRules.tsx:259`）；导入弹窗接受 `.zip,.yml,.yaml` 多选，含任意 `.zip` 时「导入后启用」默认关闭、仅 YAML 时默认开启（避免大规则包直接生效，`web/src/components/CustomRules.tsx:160-167`、`web/src/components/CustomRules.tsx:320`）；结果按 `unsupportedReasons` 分组折叠展示来源与条数、`errors` 列表与汇总（`web/src/components/CustomRules.tsx:337-396`）。
- **任务日历**（`web/src/components/TaskCalendar.tsx`、`web/src/pages/TasksPage.tsx`）：列表/日历模式记在 `localStorage['tasksView']`（`web/src/pages/TasksPage.tsx:430-431`、`web/src/pages/TasksPage.tsx:477-489`）；日历默认周视图，可切日/周/月，月视图点某天进日视图；时区取浏览器本地 IANA 时区并作为 `tz` 请求参数（`web/src/components/TaskCalendar.tsx:18`、`web/src/components/TaskCalendar.tsx:280`、`web/src/components/TaskCalendar.tsx:289-290`、`web/src/components/TaskCalendar.tsx:342-348`）；左侧按状态勾选筛选（计数不随勾选变化）并列出未来 6 个计划槽；60 秒刷新；时间网格画维护窗口底色与当前时刻线（`web/src/components/TaskCalendar.tsx:21-24`、`web/src/components/TaskCalendar.tsx:193-200`、`web/src/components/TaskCalendar.tsx:285`、`web/src/components/TaskCalendar.tsx:305`、`web/src/components/TaskCalendar.tsx:314-331`）；点格子打开详情弹窗（含会话记录链接，admin 可立即运行），`truncated` 时提示（`web/src/components/TaskCalendar.tsx:249-275`、`web/src/components/TaskCalendar.tsx:344`）。
- **抑制列表**：命令行条件为 `cmd_line`/`*.cmd_line` 且操作为 `contains`/`endswith` 时显示红色「可被绕过」标签与迁移提示（新建已不允许，旧数据仍加载生效，见 [抑制与误报](../03-detection/suppress.md)）（`web/src/pages/SuppressionsPage.tsx:28-31`、`web/src/pages/SuppressionsPage.tsx:172`、`web/src/i18n.tsx:2069-2070`）。

## 9. 构建、nginx 与开发代理

| 项 | 配置 | 源码 |
|---|---|---|
| 开发服务器 | `/api` 代理到 `process.env.OPENXDR_API ?? 'http://localhost:8080'`；8080 被占时用 `OPENXDR_API=http://localhost:8082 npm run dev` | `web/vite.config.ts:26-31`、`web/README.md:17` |
| 构建拆分 | `manualChunks`：`three`、`react`、`icons`、`rc-data`、`rc-vendor`、`vendor-motion`；Markdown 不手动分组，随懒加载组件走 | `web/vite.config.ts:14-22` |
| 镜像构建 | 多阶段：`node:22.23.3-alpine3.23` 构建（`BUILDPLATFORM`，可 `--build-arg NPM_REGISTRY=...`）→ `nginx:1.30.6-alpine3.24` 静态托管；`npm run build` 先 `tsc -b` | `web/Dockerfile:1-14`、`web/package.json:8` |
| 缓存策略 | `/assets/*` 强缓存一年 immutable；`/index.html` `no-cache`；404/5xx 不带缓存头 | `web/nginx.conf:3-7`、`web/nginx.conf:26-27` |
| SPA 回落 | 带扩展名的 `/assets/...` 缺失直接 404；`/assets/<id>` 详情路由回落 `index.html`；其余 `try_files $uri /index.html` | `web/nginx.conf:29-37` |
| 安全头 | CSP（`script-src 'self'`、`style-src 'self' 'unsafe-inline'`）、`X-Frame-Options DENY`、`nosniff`、`Referrer-Policy`、`Permissions-Policy`；HSTS 由外层 Caddy 负责 | `web/nginx.conf:19-25` |
| API 代理 | `/api/` 反代 `http://server:8080`，透传 `Host`、`X-Forwarded-For` 与 `X-Forwarded-Proto`（会话 Cookie 的 `Secure` 依赖后者） | `web/nginx.conf:76-84` |
| 特例超时 | `/api/host-import/` 上传 40m、读 200s；`/api/decoy-install/` 读 200s | `web/nginx.conf:39-54` |
| SSE | `^/api/(ai/events\|agent-sessions/[^/]+/events)$` 关闭代理缓冲与缓存，读超时 3600s，HTTP/1.1 空 `Connection` | `web/nginx.conf:56-66` |
| 入口页面 | `index.html` 标题 `OpenXDR`，favicon `public/favicon.svg` | `web/index.html:1-13` |

## 10. 验证与测试

1. **基础关卡**：`npm --prefix web run lint`（oxlint）与 `npm --prefix web run build`（`tsc -b && vite build`）。CI 的 `web` 任务在 `web/**` 变更时执行 `npm ci`、`lint`、`build`（`.github/workflows/ci.yml:250-268`）；`pages` 任务独立执行 `pages/` 构建（`.github/workflows/ci.yml:270-286`）。Web 镜像 CI 只验证可构建（`.github/workflows/ci.yml:440-448`）。
2. **离线浏览器回归**：`validation/web/` 用 Playwright Chromium 打开 `web/dist`，以固定数据替代全部 API，不连真实后端、不调模型、不下发指令。每个场景在 1440 与 390 像素宽度分别运行；未知 API、未定义写操作、外部资源请求与未捕获页面异常均判失败。覆盖资产标签/分页/查询失败、事件与待办列表、总览错误态、Copilot 关联对象与交接、规则列表、待办操作栏、页面恢复、情报密钥与订阅异常等（`validation/web/README.md:24-47`、`validation/web/smoke.py:1-40`）。可用 `--scenario` 选场景、`--theme dark` 验证暗色、`--dist` 指定构建目录；失败保存截图。**需单独运行，CI 未自动跑**（`web/README.md:30-32`）。
3. **前端单元测试**：`web/test/sessionHistory.test.mjs` 用 Node 内置 `node:test` 验证长会话跨页读取与中止（`web/test/sessionHistory.test.mjs:1-47`）；`web/package.json` 未定义 `test` 脚本（是否纳入 CI 未验证）。
4. **约定检查**：
   - 列表总数以 `X-Total-Count` 为准，不把当前页长度当总数；分页与筛选保持同一查询范围（`web/README.md:24`）。
   - 查询失败与空结果分开呈现；未知计数不显示成 0（`web/README.md:25`）。
   - 资产详情局部状态按资产 ID 重置；可分享的筛选与标签状态用 URL（`web/README.md:26`）。
   - 写操作后的状态回写与失败回滚、受保护规则不可切换、长标题窄屏不溢出等行为由离线回归覆盖。
5. **不覆盖的范围**：离线回归只验证前端行为与请求参数，不能证明真实 API、RBAC、数据库分页或采集链路正确；真实后端与部署验收仍需另做（`validation/web/README.md:45`）。

## 11. `pages/` 项目主页（独立发布）

`pages/` 是公开项目主页，与 `web/` 管理控制台相互独立，有独立 `package.json` 与 lockfile（React 19、TypeScript `~5.9.3`、Vite 7、Tailwind CSS 4、three、motion、lucide-react，`pages/package.json:1-31`）。由 `.github/workflows/pages.yml` 在推送 `master` 且改动命中 `pages/**` 或工作流文件时构建并部署到 GitHub Pages（`pages/README.md:28-44`）。

- 本地：`npm ci && npm run dev`；提交前至少 `npm run build`（`tsc --noEmit && vite build`，`pages/package.json:8`、`pages/README.md:7-22`）。
- 语言：浏览器首选语言含 `zh*` 显示简体中文，其余回退英文；监听 `languagechange`；切换时同步 `<html lang>`、标题、description、可见与无障碍文案；不用 cookie / localStorage / 服务端状态（`pages/README.md:24-38`）。改可见文案必须同时维护两种语言。
- 发布后验证 Pages workflow、中英文渲染、`https://yaklang.io/OpenXDR/` 返回 200、`https://openxdr.example.com/` 正常跳转（`pages/README.md:39-44`）。
- 约定：改产品时不要动 `pages/`（`AGENTS.md`、`web/README.md:4`）。

## 12. 失败策略、边界与已知限制

- **失败可见**：查询失败优先 `LoadError`（原因 + 重试）或 `RouteError`（重新加载 / 回首页）；404 路由与懒加载模块失败都落到错误页，不白屏（`web/src/App.tsx:51-82`、`web/src/components/LoadError.tsx:6-13`）。列表未知总数显示未知或 `—`，不当作 0。
- **权限只是体验层**：`AdminOnly` 与导航隐藏（`admin`、`groupAdmin`、`/decoys` 开关）仅避免无效点击；后端仍按全局角色 + 组角色做两道检查（`web/src/app/session.tsx:78`、`web/src/App.tsx:62`）。
- **状态与本地存储**：`theme`、`locale`、`groupId`、`siderCollapsed`、`tourDone`、`desktopNotify`、`recentVisits`、`gettingStarted` 存 `localStorage`；另有列表页偏好 `openxdr.assets.columns.v1`（资产列选择，`web/src/pages/AssetsPage.tsx:28`）与 `tasksView`（任务列表/日历模式，`web/src/pages/TasksPage.tsx:430`）；`openxdr_notify_banner_dismissed` 存 `sessionStorage`；登出/401 只清查询、实时态与最近访问，保留主题、语言与组偏好（`web/src/app/session.tsx:23-28`）。存储访问在 `NotifyBanner`、`recent.ts` 等处以 try/catch 容错（隐私模式配额/禁用）。
- **旧链接兼容**：`/?incident=`、`/?session=`、`/chat`、`/chat/:sessionId`、`/attack` 均重定向；`/login` 已登录回首页。保留这些跳转以免 Webhook 与书签失效（`web/src/App.tsx:11-36`）。
- **Copilot 单活跃会话**：每组只有一条活跃 Copilot 会话，无会话列表；查看其他会话须经外部链接（任务、审批、报告等）带 `sessionId` 打开（`web/src/components/CopilotDrawer.tsx:240-253`）。
- **实时流边界**：SSE 断线指数退避到 30s；会话结束依赖 `snapshot.status` 或轮询兜底；SSE 帧解析失败静默忽略单帧（`web/src/api.ts:3228-3258`、`web/src/components/CopilotDrawer.tsx:385-386`）。
- **测试边界**：无前端组件单测框架，靠 `tsc` + oxlint + 构建 + 一个 Node 历史读取测试 + 手动离线浏览器回归；CI 只跑 lint/build（`web/README.md:28-32`）。
- **开发/部署边界**：开发代理只代理 `/api`，无热更新配置说明；生产同源部署避免 CORS，登录退避与审计依赖 `X-Forwarded-For` 由 server 按 `TRUSTED_PROXIES` 还原（`web/nginx.conf:80-83`）。
- **未验证项**：`J/K` 队列切换的全局按键绑定位置；`web/test` 是否在 CI 某处执行；英文界面残留的中文服务端字段范围。

## 13. 源码地图

| 路径 | 职责 |
|---|---|
| `web/package.json` | 依赖版本、脚本（dev/build/lint/preview） |
| `web/vite.config.ts` | React 插件、分包策略、`/api` 开发代理（`OPENXDR_API`） |
| `web/index.html`、`web/public/favicon.svg` | 入口 HTML 与站点图标 |
| `web/Dockerfile`、`web/nginx.conf` | 镜像构建、静态缓存、SPA 回落、安全头、API/SSE/上传代理 |
| `web/src/main.tsx` | QueryClient 默认值、Provider 装配、会话过期清理监听 |
| `web/src/App.tsx` | 登录门、SetupGate、路由全表、懒加载与错误/404/admin 包装、旧链接重定向 |
| `web/src/api.ts` | 全部 API 调用、类型、`get/list/post/send`、错误类型、SSE 订阅、会话历史翻页 |
| `web/src/app/Layout.tsx` | 双栏壳层、顶栏、导航计数、桌面通知、账号菜单、审批铃、快捷入口 |
| `web/src/app/nav.tsx` | 导航分组与页面元数据、hotkey、面包屑反查 |
| `web/src/app/shortcuts.tsx` | 全局快捷键、`G` 两段式跳转、快捷键帮助弹窗 |
| `web/src/app/CommandPalette.tsx` | `Ctrl/⌘+K` 命令面板：最近访问、页面、主机、事件、操作 |
| `web/src/app/recent.ts` | 最近访问本地存储与 `useRemember` |
| `web/src/app/session.tsx` | 当前用户/组、角色判定、登出与 401 清理、`useCanAct` |
| `web/src/app/theme.tsx` | 主题模式、FireBreak 调色板、antd 主题与 locale 注入 |
| `web/src/app/copilot.tsx` | Copilot 抽屉开关、全屏、页面上下文登记、外部事件唤起 |
| `web/src/app/liveAgents.ts` | 全局 AI 运行态外部 store、任务进度分段、计时格式化 |
| `web/src/app/tour.tsx` | 首次登录导览步骤与完成标记 |
| `web/src/i18n.tsx` | 中英文字典、`MsgKey` 编译期约束、`useI18n`、locale 持久化 |
| `web/src/pages/*.tsx` | 29 个路由页面组件（含 `LoginPage`、`AVRulesPage`）；列表页交互（资产列选择/批量、待办批量、规则批量与导入、任务日历）见 §8.2 |
| `web/src/welcome/SetupGate.tsx` | 初始化闸门：协议/引导/等待页分流 |
| `web/src/welcome/WelcomeFlow.tsx`、`WelcomeReplay.tsx`、`BlackHole.tsx`、`copy.ts` | 片头、协议、四步引导、重看模式与 three.js 背景 |
| `web/src/components/LiveAgentBar.tsx` | 顶栏实时 AI 运行态胶囊、首屏快照、SSE 订阅与查询失效 |
| `web/src/components/CopilotDrawer.tsx` | 悬浮 Copilot：会话加载、SSE、轮询、发送、全屏 |
| `web/src/components/NotifyBanner.tsx` | 通知健康异常横幅（管理员全局 / 非管理员总览） |
| `web/src/components/GettingStarted.tsx` | 管理员上手清单 |
| `web/src/components/Page.tsx`、`LoadError.tsx`、`format.tsx` | 页面骨架、错误重试、状态/等级/报错口径 |
| `web/src/components/charts.tsx`、`AssetGraph.tsx`、`SurfaceGraph.tsx`、`IncidentGraph.tsx`、`ProcessTreeGraph.tsx`、`iso/*` | 图表、图谱、事件证据图、进程链（§8.1） |
| `web/src/components/Markdown.tsx`、`LazyMarkdown.tsx` | 模型输出 Markdown 安全渲染与懒加载 |
| `web/src/components/ContactsDrawer.tsx`、`CustomRules.tsx`、`TaskCalendar.tsx` | 联系人抽屉（PII 按角色）、自定义规则列表与导入、任务日历（§8.2） |
| `web/src/components/VerdictCard.tsx`、`VerdictRevisions.tsx`、`ChatConversation.tsx` 等 | 研判、修订、会话与 AI 设置组件 |
| `web/test/sessionHistory.test.mjs` | 长会话按 `seq` 翻页的 Node 测试 |
| `web/README.md` | 控制台开发、修改约定与验证说明 |
| `validation/web/README.md`、`validation/web/smoke.py` | 离线浏览器回归说明与 Playwright 脚本 |
| `pages/README.md`、`pages/package.json`、`.github/workflows/pages.yml` | 独立项目主页、语言约定与 GitHub Pages 发布 |
| `.github/workflows/ci.yml` | Web 与 Pages 的 CI 关卡、Web 镜像构建 |
