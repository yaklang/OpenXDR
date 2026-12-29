import { ClearOutlined, HomeOutlined } from '@ant-design/icons'
import { Breadcrumb, Button, Card, Flex, Grid, Typography } from 'antd'
import type { Breakpoint, CardProps } from 'antd'
import type { ReactNode } from 'react'
import { Link, useLocation } from 'react-router'
import { crumbsOf } from '../app/nav'
import { useI18n } from '../i18n'

// 页面骨架：一行页头（标题、一句说明、右侧操作按钮），详情页上面多一行返回上级的面包屑
export function Page({ title, subtitle, extra, crumb, children }: {
  title: ReactNode
  subtitle?: ReactNode
  extra?: ReactNode
  crumb?: ReactNode
  children: ReactNode
}) {
  const { t } = useI18n()
  const { pathname } = useLocation()
  const { group, page } = crumbsOf(pathname)
  const items = [
    { title: <Link to="/overview" aria-label={t('backHome')}><HomeOutlined /></Link> },
    ...(group ? [{ title: t(group) }] : []),
    ...(page ? [{ title: crumb ? <Link to={page.path}>{t(page.key)}</Link> : t(page.key) }] : []),
    ...(crumb ? [{ title: crumb }] : []),
  ]
  return (
    <div className={crumb ? 'page page-detail' : 'page'}>
      {crumb && <Breadcrumb items={items} className="page-crumb" />}
      <div className="page-head">
        <div className="page-head-main">
          <Typography.Title level={4} className="page-title">{title}</Typography.Title>
          {subtitle && <span className="page-subtitle">{subtitle}</span>}
        </div>
        {extra && <Flex gap={8} wrap align="center" className="page-head-extra">{extra}</Flex>}
      </div>
      {children}
    </div>
  )
}

// 窄屏表格：次要列加 responsive: WIDE_ONLY 在手机上收起，表格也不再强撑固定宽度，留下的关键列（级别、标题、状态）能完整显示
export const WIDE_ONLY: Breakpoint[] = ['md']
export const useWideTable = () => !!Grid.useBreakpoint().md

// 列多的表：1600 以上才单独成列，再窄就并进主列，不用横向拖着看
export const ROOMY_ONLY: Breakpoint[] = ['xxl']
export const useRoomyTable = () => !!Grid.useBreakpoint().xxl

// 长列表的表头吸在顶栏下面（顶栏高 52），往下翻也知道每列是什么
export const STICKY_HEADER = { offsetHeader: 52 }

// 表格卡片统一保留边缘与底部留白；不裁剪容器，避免破坏吸顶表头和焦点轮廓。
export function TableCard({ children, toolbar, className, ...props }: Omit<CardProps, 'styles'> & { toolbar?: ReactNode }) {
  return (
    <Card {...props} className={['table-card', className].filter(Boolean).join(' ')} styles={{ body: { padding: 0 } }}>
      {toolbar}
      <div className="table-card-content">{children}</div>
    </Card>
  )
}

// 列表卡片：筛选条单独一行在表格上方，右侧放计数或次要操作
export function FilterCard({ filters, extra, onReset, children }: { filters: ReactNode; extra?: ReactNode; onReset?: () => void; children: ReactNode }) {
  const { t } = useI18n()
  return (
    <TableCard toolbar={
      <Flex justify="space-between" align="center" gap={12} wrap className="filter-bar">
        <Flex className="filter-controls" gap={8} wrap align="center">{filters}
          {onReset && <Button type="text" icon={<ClearOutlined aria-hidden />} onClick={onReset}>{t('resetFilters')}</Button>}
        </Flex>
        {extra}
      </Flex>
    }>
      {children}
    </TableCard>
  )
}
