import { App as AntApp, ConfigProvider, theme } from 'antd'
import enUS from 'antd/locale/en_US'
import zhCN from 'antd/locale/zh_CN'
import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'
import { useI18n } from '../i18n'

export type ThemeMode = 'system' | 'light' | 'dark'

const ThemeContext = createContext<{ dark: boolean; mode: ThemeMode; setMode: (m: ThemeMode) => void; toggle: () => void }>({
  dark: false, mode: 'system', setMode: () => {}, toggle: () => {},
})

const query = '(prefers-color-scheme: dark)'
const stored = (): ThemeMode => {
  const v = localStorage.getItem('theme')
  return v === 'light' || v === 'dark' ? v : 'system'
}

// FireBreak 统一光学调色板：中性冷灰石板层级、清晰 1px 结构边界与高信息密度安全控制台规格
const PALETTE = {
  light: {
    primary: '#155eef', success: '#15803d', warning: '#b45309', error: '#d1242f',
    layout: '#f4f6f8', sider: '#f6f7f9', panel: '#ffffff', elevated: '#ffffff',
    text: '#0f141c', text2: '#465161', text3: '#687385', border: '#d5dde8', hairline: '#e2e6ed',
    fill: 'rgba(15,20,28,.08)', fill2: '#eaeef4', fill3: '#f0f3f7', fill4: '#f7f9fb',
    menuSelectedBg: '#e8effd', menuSelectedColor: '#1047bd',
  },
  dark: {
    primary: '#5b9bff', success: '#22c55e', warning: '#f59e0b', error: '#f43f5e',
    layout: '#0d1015', sider: '#11151c', panel: '#151a23', elevated: '#1b212d',
    text: '#eef2f7', text2: '#a2aec0', text3: '#7c8aa0', border: '#2d3748', hairline: '#232b39',
    fill: 'rgba(238,242,247,.11)', fill2: '#1e2532', fill3: '#191f2a', fill4: '#121720',
    menuSelectedBg: 'rgba(91,155,255,.16)', menuSelectedColor: '#8ec0ff',
  },
}

// 外观默认跟随系统，账号菜单或顶栏可固定成亮色或暗色；选择记在本地
export function ThemeProvider({ children }: { children: ReactNode }) {
  const { locale } = useI18n()
  const [mode, setModeState] = useState<ThemeMode>(stored)
  const [systemDark, setSystemDark] = useState(() => window.matchMedia(query).matches)
  useEffect(() => {
    const m = window.matchMedia(query)
    const on = () => setSystemDark(m.matches)
    m.addEventListener('change', on)
    return () => m.removeEventListener('change', on)
  }, [])
  const dark = mode === 'system' ? systemDark : mode === 'dark'
  useEffect(() => { document.documentElement.dataset.theme = dark ? 'dark' : 'light' }, [dark])
  const setMode = (m: ThemeMode) => {
    if (m === 'system') localStorage.removeItem('theme')
    else localStorage.setItem('theme', m)
    setModeState(m)
  }
  const toggle = () => setMode(dark ? 'light' : 'dark')
  const c = PALETTE[dark ? 'dark' : 'light']
  return (
    <ThemeContext.Provider value={{ dark, mode, setMode, toggle }}>
      <ConfigProvider
        locale={locale === 'zh' ? zhCN : enUS}
        // 两个汉字的按钮不插空格：「保存」「关闭」和其他按钮读起来一致
        button={{ autoInsertSpace: false }}
        // 标签默认克制填充配紧凑方角徽标
        tag={{ variant: 'filled' }}
        theme={{
          algorithm: dark ? theme.darkAlgorithm : theme.defaultAlgorithm,
          token: {
            colorPrimary: c.primary,
            colorInfo: c.primary,
            colorLink: dark ? '#7cb4ff' : c.primary,
            colorError: c.error,
            colorWarning: c.warning,
            colorSuccess: c.success,
            ...(dark ? {} : { colorSuccessBg: '#e6f4ea', colorSuccessBgHover: '#ceead6', colorSuccessBorder: '#a8dab5' }),
            colorText: c.text,
            colorTextSecondary: c.text2,
            colorTextTertiary: c.text3,
            colorTextQuaternary: dark ? '#58657a' : '#8d98aa',
            colorBgLayout: c.layout,
            colorBgContainer: c.panel,
            colorBgElevated: c.elevated,
            colorBorder: c.border,
            colorBorderSecondary: c.hairline,
            colorSplit: c.hairline,
            colorFill: c.fill,
            colorFillSecondary: c.fill2,
            colorFillTertiary: c.fill3,
            colorFillQuaternary: c.fill4,
            fontSize: 13,
            controlHeight: 30,
            controlHeightSM: 24,
            controlHeightLG: 34,
            borderRadius: 6,
            borderRadiusLG: 8,
            borderRadiusSM: 4,
            fontFamily: '"Geist Variable", Inter, -apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", "Noto Sans SC", "Segoe UI", "Microsoft YaHei", system-ui, sans-serif',
            fontFamilyCode: '"JetBrains Mono", "Geist Mono", ui-monospace, "SF Mono", SFMono-Regular, Menlo, Consolas, monospace',
            boxShadow: dark ? 'inset 0 1px 0 rgba(255,255,255,.08), 0 12px 32px rgba(0,0,0,.52)' : 'inset 0 1px 0 rgba(255,255,255,.85), 0 10px 28px rgba(15,20,28,.10), 0 2px 6px rgba(15,20,28,.05)',
            boxShadowSecondary: dark ? 'inset 0 1px 0 rgba(255,255,255,.10), 0 18px 42px rgba(0,0,0,.62)' : 'inset 0 1px 0 rgba(255,255,255,.88), 0 14px 36px rgba(15,20,28,.13), 0 3px 8px rgba(15,20,28,.06)',
            boxShadowTertiary: dark ? 'inset 0 1px 0 rgba(255,255,255,.05)' : 'inset 0 1px 0 rgba(255,255,255,.75), 0 1px 2px rgba(15,20,28,.03)',
            controlOutline: dark ? 'rgba(91,155,255,.28)' : 'rgba(21,94,239,.18)',
            motionDurationMid: '0.16s',
          },
          components: {
            Layout: { headerHeight: 48, headerPadding: '0 16px', headerBg: 'transparent', lightSiderBg: c.sider, siderBg: c.sider, bodyBg: c.layout },
            Menu: {
              itemBg: 'transparent',
              subMenuItemBg: 'transparent',
              itemHeight: 33,
              itemMarginBlock: 2,
              itemMarginInline: 6,
              itemBorderRadius: 5,
              groupTitleFontSize: 11,
              groupTitleColor: c.text3,
              iconMarginInlineEnd: 9,
              activeBarBorderWidth: 0,
              itemColor: c.text2,
              itemSelectedBg: c.menuSelectedBg,
              itemSelectedColor: c.menuSelectedColor,
              itemHoverBg: c.fill3,
            },
            Card: { headerFontSize: 13.5, headerHeight: 40, headerFontSizeSM: 13, borderRadiusLG: 8, bodyPadding: 14, bodyPaddingSM: 12 },
            Table: {
              headerBg: dark ? '#11161f' : '#f7f9fb',
              headerColor: c.text3,
              headerSplitColor: 'transparent',
              borderColor: c.hairline,
              rowHoverBg: dark ? '#1a212e' : '#f2f5f9',
              cellPaddingBlock: 8,
              cellPaddingInline: 12,
              cellPaddingBlockSM: 6,
              cellPaddingInlineSM: 10,
              headerSortActiveBg: dark ? '#151c27' : '#eef2f7',
              headerSortHoverBg: dark ? '#151c27' : '#eef2f7',
              rowSelectedBg: dark ? '#1f2c42' : '#eff4fe',
              rowSelectedHoverBg: dark ? '#243551' : '#e5edfd',
            },
            Descriptions: { itemPaddingBottom: 8 },
            Button: {
              borderRadius: 6, borderRadiusSM: 4, borderRadiusLG: 6,
              primaryShadow: 'none', defaultShadow: 'none', dangerShadow: 'none',
              defaultBg: c.panel, defaultBorderColor: c.border,
              defaultHoverBg: c.fill3, defaultHoverBorderColor: dark ? '#435269' : '#b8c3d4',
              defaultActiveBg: c.fill2, defaultActiveBorderColor: dark ? '#435269' : '#b8c3d4',
              defaultColor: c.text, defaultHoverColor: c.text,
              fontWeight: 500, paddingInline: 11, paddingInlineSM: 8,
            },
            Segmented: { trackBg: dark ? '#0b0e13' : '#eaeef3', itemSelectedBg: dark ? '#1e2532' : '#ffffff', trackPadding: 2, borderRadius: 6, borderRadiusSM: 4, borderRadiusLG: 6 },
            Tabs: { itemColor: c.text2, inkBarColor: c.primary, itemSelectedColor: c.primary, itemHoverColor: c.text, titleFontSize: 13 },
            Input: { activeShadow: `0 0 0 3px ${dark ? 'rgba(91,155,255,.22)' : 'rgba(21,94,239,.14)'}` },
            Select: { activeOutlineColor: dark ? 'rgba(91,155,255,.22)' : 'rgba(21,94,239,.14)' },
            Tag: { defaultBg: c.fill2, defaultColor: c.text2, borderRadiusSM: 4 },
            Statistic: { contentFontSize: 22 },
            Modal: { titleFontSize: 15, borderRadiusLG: 10 },
            Drawer: { footerPaddingBlock: 10 },
            Tooltip: { colorBgSpotlight: dark ? '#242c3a' : '#121822', borderRadius: 6 },
          },
        }}
      >
        <AntApp>{children}</AntApp>
      </ConfigProvider>
    </ThemeContext.Provider>
  )
}

export const useTheme = () => useContext(ThemeContext)
