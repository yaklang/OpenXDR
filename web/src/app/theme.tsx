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

// 全站颜色都在这里定；页面里不要再写颜色值
const PALETTE = {
  light: {
    bg: '#f6f7f9', sidebar: '#f0f2f6', surface: '#ffffff', surface2: '#f1f3f6', elevated: '#ffffff', hover: '#eaedf2', selected: '#e5f3f1',
    border: '#e2e6ed', borderStrong: '#cdd4df', text: '#111418', text2: '#4b5563', text3: '#646c79', text4: '#8b94a3',
    brand: '#0d746c', brandHover: '#0b665f', brandActive: '#095751', brandSoft: '#e5f4f2', brandText: '#0b665f', onBrand: '#ffffff',
    ok: '#147a39', okSoft: '#e8f6ec', warn: '#b45309', warnSoft: '#fef3e2', bad: '#b91c1c', badSoft: '#fdecec', info: '#1d4ed8', infoSoft: '#e8effe',
    sev: { red: ['#fdecec', '#b91c1c'], volcano: ['#fdecec', '#b91c1c'], orange: ['#ffeee3', '#b93c0b'], gold: ['#fbf3cf', '#806000'], blue: ['#e8effe', '#1d4ed8'], green: ['#e8f6ec', '#147a39'],
      purple: ['#f3ebfe', '#6d28d9'], geekblue: ['#eaedfe', '#4338ca'], cyan: ['#e3f5f8', '#0e6b7c'], magenta: ['#fdeaf4', '#a81d63'], lime: ['#f0f6dc', '#4d6b0a'], yellow: ['#fbf3cf', '#806000'] },
    focus: 'rgba(13,116,108,.22)', tooltip: '#151820',
  },
  dark: {
    bg: '#0e1015', sidebar: '#0a0c10', surface: '#151820', surface2: '#1c202a', elevated: '#1c202a', hover: '#212633', selected: '#14322e',
    border: '#252a36', borderStrong: '#353c4d', text: '#edf0f5', text2: '#a3abb8', text3: '#8b95a6', text4: '#667083',
    brand: '#2da697', brandHover: '#3bb8a8', brandActive: '#26917f', brandSoft: '#13312d', brandText: '#4dd0bf', onBrand: '#051c19',
    ok: '#4ade80', okSoft: '#12291c', warn: '#f5a623', warnSoft: '#2e2210', bad: '#f87171', badSoft: '#31171a', info: '#7aa2ff', infoSoft: '#16223d',
    sev: { red: ['#31171a', '#f87171'], volcano: ['#31171a', '#f87171'], orange: ['#2f1c10', '#fb923c'], gold: ['#2b260f', '#facc15'], blue: ['#16223d', '#7aa2ff'], green: ['#12291c', '#4ade80'],
      purple: ['#261b3d', '#b794f6'], geekblue: ['#1c2042', '#98a5fb'], cyan: ['#10292f', '#4cc9e0'], magenta: ['#33172a', '#f07ab5'], lime: ['#222b10', '#b5d95b'], yellow: ['#2b260f', '#facc15'] },
    focus: 'rgba(45,166,151,.30)', tooltip: '#2a3040',
  },
}

// 浅色、深色各用定好的值，不让 antd 的算法再推一遍（深色算法会把主色压暗）
const pinned = (c: (typeof PALETTE)['light']) => ({
  colorPrimary: c.brand, colorPrimaryHover: c.brandHover, colorPrimaryActive: c.brandActive,
  colorPrimaryBg: c.brandSoft, colorPrimaryBgHover: c.selected, colorPrimaryBorder: c.brand, colorPrimaryBorderHover: c.brandHover,
  colorPrimaryText: c.brandText, colorPrimaryTextHover: c.brandText, colorPrimaryTextActive: c.brandText,
  colorLink: c.brandText, colorLinkHover: c.brand, colorLinkActive: c.brandText,
  colorSuccess: c.ok, colorSuccessBg: c.okSoft, colorSuccessText: c.ok,
  colorWarning: c.warn, colorWarningBg: c.warnSoft, colorWarningText: c.warn,
  colorError: c.bad, colorErrorBg: c.badSoft, colorErrorText: c.bad,
  colorInfo: c.info, colorInfoBg: c.infoSoft, colorInfoText: c.info,
  // 标签的预设色：1 是底、7 是字，等级标签（红橙黄蓝）就用这几档
  ...Object.fromEntries(Object.entries(c.sev).flatMap(([k, [soft, ink]]) => [[`${k}1`, soft], [`${k}-1`, soft], [`${k}7`, ink], [`${k}-7`, ink]])),
})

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
          algorithm: [dark ? theme.darkAlgorithm : theme.defaultAlgorithm, (_seed, map) => ({ ...map!, ...pinned(c) })],
          token: {
            colorPrimary: c.brand,
            colorInfo: c.info,
            colorError: c.bad,
            colorWarning: c.warn,
            colorSuccess: c.ok,
            colorText: c.text,
            colorTextSecondary: c.text2,
            colorTextTertiary: c.text3,
            colorTextDescription: c.text3,
            colorTextPlaceholder: c.text3,
            colorTextQuaternary: c.text4,
            colorBgLayout: c.bg,
            colorBgContainer: c.surface,
            colorBgElevated: c.elevated,
            colorBorder: c.border,
            colorBorderSecondary: c.border,
            colorSplit: c.border,
            colorFill: c.borderStrong,
            colorFillSecondary: c.hover,
            colorFillTertiary: c.surface2,
            colorFillQuaternary: c.surface2,
            controlItemBgHover: c.hover,
            controlItemBgActive: c.selected,
            controlItemBgActiveHover: c.selected,
            fontSize: 13,
            controlHeight: 28,
            controlHeightSM: 24,
            controlHeightLG: 32,
            borderRadius: 8,
            borderRadiusLG: 12,
            borderRadiusSM: 4,
            fontFamily: 'Inter, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Noto Sans CJK SC", system-ui, sans-serif',
            fontFamilyCode: '"SFMono-Regular", "Cascadia Mono", "JetBrains Mono", Menlo, Consolas, "Liberation Mono", monospace',
            boxShadow: dark ? '0 10px 32px rgba(0,0,0,.56), 0 0 0 1px rgba(255,255,255,.08)' : '0 8px 28px rgba(15,23,42,.12), 0 0 0 1px rgba(15,23,42,.06)',
            boxShadowSecondary: dark ? '0 10px 32px rgba(0,0,0,.56), 0 0 0 1px rgba(255,255,255,.08)' : '0 8px 28px rgba(15,23,42,.12), 0 0 0 1px rgba(15,23,42,.06)',
            boxShadowTertiary: dark ? '0 1px 3px rgba(0,0,0,.28)' : '0 1px 2px rgba(15,23,42,.04)',
            controlOutline: c.focus,
            motionDurationMid: '0.16s',
          },
          components: {
            Layout: { headerHeight: 52, headerPadding: '0 24px', headerBg: 'transparent', lightSiderBg: c.sidebar, siderBg: c.sidebar, bodyBg: c.bg },
            Menu: {
              itemBg: 'transparent', subMenuItemBg: 'transparent', itemHeight: 32, itemMarginBlock: 2, itemMarginInline: 6, itemBorderRadius: 8,
              groupTitleFontSize: 11, groupTitleColor: c.text3, iconMarginInlineEnd: 8, activeBarBorderWidth: 0,
              itemColor: c.text2, itemSelectedBg: c.selected, itemSelectedColor: c.brandText, itemHoverBg: c.hover,
            },
            Card: { headerFontSize: 13, headerHeight: 44, headerFontSizeSM: 13, headerHeightSM: 44, bodyPadding: 16, bodyPaddingSM: 12 },
            Table: {
              headerBg: c.surface2, headerColor: c.text2, headerSplitColor: 'transparent', borderColor: c.border, headerBorderRadius: 0,
              rowHoverBg: c.surface2, cellPaddingBlock: 8, cellPaddingInline: 12, cellPaddingBlockSM: 6, cellPaddingInlineSM: 12,
              headerSortActiveBg: c.surface2, headerSortHoverBg: c.hover, bodySortBg: 'transparent',
              rowSelectedBg: c.selected, rowSelectedHoverBg: c.selected,
            },
            Descriptions: { itemPaddingBottom: 8 },
            Progress: { defaultColor: c.brand },
            Button: {
              primaryShadow: 'none', defaultShadow: 'none', dangerShadow: 'none', primaryColor: c.onBrand, contentFontSizeSM: 12,
              defaultBg: c.surface, defaultBorderColor: c.border, defaultColor: c.text,
              defaultHoverBg: c.hover, defaultHoverBorderColor: c.borderStrong, defaultHoverColor: c.text,
              defaultActiveBg: c.hover, defaultActiveBorderColor: c.borderStrong, defaultActiveColor: c.text,
              borderRadiusSM: 8, borderRadiusLG: 8, fontWeight: 500, paddingInline: 12, paddingInlineSM: 8,
            },
            Segmented: { trackBg: c.hover, itemSelectedBg: dark ? '#2a3040' : c.surface, itemColor: c.text2, itemSelectedColor: c.text, trackPadding: 2, borderRadius: 8, borderRadiusSM: 6, borderRadiusLG: 8 },
            Tabs: { itemColor: c.text2, inkBarColor: c.brand, itemSelectedColor: c.brandText, itemHoverColor: c.text, titleFontSize: 13 },
            Input: { activeShadow: `0 0 0 3px ${c.focus}`, borderRadiusLG: 8 },
            Select: { activeOutlineColor: c.focus, optionSelectedBg: c.selected },
            Tag: { defaultBg: c.surface2, defaultColor: c.text2, borderRadiusSM: 4 },
            Statistic: { contentFontSize: 22 },
            Modal: { titleFontSize: 14 },
            Drawer: { footerPaddingBlock: 10 },
            Tooltip: { colorBgSpotlight: c.tooltip, borderRadius: 8 },
          },
        }}
      >
        <AntApp>{children}</AntApp>
      </ConfigProvider>
    </ThemeContext.Provider>
  )
}

export const useTheme = () => useContext(ThemeContext)
