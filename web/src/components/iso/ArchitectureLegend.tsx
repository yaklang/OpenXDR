import { BookOutlined, CloseOutlined, SearchOutlined } from '@ant-design/icons'
import { Button, Input, Popover, theme } from 'antd'
import { useId, useMemo, useState } from 'react'
import { useI18n } from '../../i18n'
import { IsoDevice } from './IsoDevice'
import {
  deviceCatalog,
  deviceGroupLabels,
  deviceGroups,
  deviceKinds,
  deviceLabel,
  deviceMeaning,
  type DeviceKind,
} from './deviceKinds'

export interface LegendLinkItem {
  key: string
  label: string
  description: string
  color: string
  dash?: string
  arrow?: boolean
}

export interface LegendStateItem {
  key: string
  label: string
  color: string
  dashed?: boolean
  filled?: boolean
  glow?: boolean
  offline?: boolean
}

// 统一架构图图例浮层（重构自 firebreak ArchitectureLegend）：
// 支持「当前图符号」与「全部 88 个等轴图标库」双视图切换，以及连线样式、区域与节点状态说明。
export function ArchitectureLegend({
  kinds,
  links = [],
  states = [],
  directionNote,
}: {
  kinds: DeviceKind[]
  links?: LegendLinkItem[]
  states?: LegendStateItem[]
  directionNote?: string
}) {
  const { t, locale } = useI18n()
  const { token } = theme.useToken()
  const titleId = useId()
  const [open, setOpen] = useState(false)
  const [tab, setTab] = useState<'devices' | 'links'>('devices')
  const [all, setAll] = useState(false)
  const [filter, setFilter] = useState('')

  const currentSet = useMemo(() => {
    const s = new Set<DeviceKind>()
    for (const k of kinds) {
      if (Object.hasOwn(deviceCatalog, k)) s.add(k)
    }
    return s
  }, [kinds])

  const shownKinds = useMemo(() => {
    const base = deviceKinds.filter(k => all || currentSet.has(k))
    const q = all ? filter.trim().toLowerCase() : ''
    if (!q) return base
    return base.filter(k =>
      k.toLowerCase().includes(q) ||
      deviceCatalog[k].label.toLowerCase().includes(q) ||
      deviceCatalog[k].labelEn.toLowerCase().includes(q) ||
      deviceCatalog[k].meaning.toLowerCase().includes(q) ||
      deviceCatalog[k].meaningEn.toLowerCase().includes(q),
    )
  }, [all, currentSet, filter])

  const activeGroups = useMemo(
    () => deviceGroups.filter(g => shownKinds.some(k => deviceCatalog[k].group === g)),
    [shownKinds],
  )

  const content = (
    <div className="arch-legend-panel" role="dialog" aria-labelledby={titleId}>
      <header className="map-legend-heading">
        <div>
          <strong id={titleId}>{t('archLegendTitle')}</strong>
          <p>{t('archLegendSubtitle')}</p>
        </div>
        <Button
          type="text"
          size="small"
          icon={<CloseOutlined style={{ fontSize: 12 }} />}
          aria-label={t('archLegendTitle')}
          onClick={() => setOpen(false)}
        />
      </header>

      <div className="map-legend-tabs-bar" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'devices'}
          className={`map-legend-tab-btn${tab === 'devices' ? ' is-active' : ''}`}
          onClick={() => setTab('devices')}
        >
          {t('archLegendTabDevices')}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'links'}
          className={`map-legend-tab-btn${tab === 'links' ? ' is-active' : ''}`}
          onClick={() => setTab('links')}
        >
          {t('archLegendTabLinks')}
        </button>
      </div>

      {tab === 'devices' ? (
        <>
          <div className="map-legend-toolbar">
            <div className="map-legend-scope" role="group" aria-label={t('archLegendTabDevices')}>
              <button
                type="button"
                aria-pressed={!all}
                onClick={() => setAll(false)}
              >
                {t('archLegendCurrent')}{currentSet.size > 0 ? ` · ${currentSet.size}` : ''}
              </button>
              <button
                type="button"
                aria-pressed={all}
                onClick={() => setAll(true)}
              >
                {t('archLegendAll', { n: deviceKinds.length })}
              </button>
            </div>
            {all && (
              <Input
                allowClear
                size="small"
                prefix={<SearchOutlined style={{ color: token.colorTextQuaternary }} />}
                placeholder={t('archLegendSearch')}
                aria-label={t('archLegendSearch')}
                value={filter}
                onChange={e => setFilter(e.target.value)}
                style={{ width: 152, borderRadius: 6 }}
              />
            )}
          </div>

          <div className="map-legend-scroll">
            {shownKinds.length === 0 ? (
              <p className="map-legend-note" style={{ padding: '14px 0' }}>
                {all ? t('archLegendNoMatch') : t('archLegendEmpty')}
              </p>
            ) : (
              activeGroups.map(group => (
                <section className="map-legend-group" key={group}>
                  <h4>{deviceGroupLabels[group][locale]}</h4>
                  <ul className="map-legend-grid">
                    {shownKinds
                      .filter(k => deviceCatalog[k].group === group)
                      .map(kind => (
                        <li key={kind} className="map-legend-item" data-device-kind={kind}>
                          <svg
                            viewBox="-48 -57 96 88"
                            aria-hidden="true"
                            className="map-legend-device"
                          >
                            <IsoDevice kind={kind} />
                          </svg>
                          <div className="map-legend-item-text">
                            <strong title={deviceLabel(kind, locale)}>{deviceLabel(kind, locale)}</strong>
                            <p title={deviceMeaning(kind, locale)}>{deviceMeaning(kind, locale)}</p>
                          </div>
                        </li>
                      ))}
                  </ul>
                </section>
              ))
            )}
          </div>

          <footer className="map-legend-footer">
            {all ? t('archLegendFooterAll') : t('archLegendFooterCurrent')}
          </footer>
        </>
      ) : (
        <>
          <div className="map-legend-scroll" style={{ paddingTop: 10 }}>
            <section className="map-legend-group">
              <h4>{t('archLegendLinksSection')}</h4>
              {links.length === 0 ? (
                <p className="map-legend-note">{t('archLegendLinksEmpty')}</p>
              ) : (
                <ul className="map-legend-grid is-single">
                  {links.map(item => (
                    <li key={item.key} className="map-legend-item" style={{ minHeight: 46 }}>
                      <svg width="46" height="20" viewBox="0 0 46 20" aria-hidden="true" style={{ flexShrink: 0 }}>
                        <line
                          x1="3"
                          y1="10"
                          x2={item.arrow === false ? '43' : '38'}
                          y2="10"
                          stroke={item.color}
                          strokeWidth="2"
                          strokeLinecap="round"
                          strokeDasharray={item.dash}
                        />
                        {item.arrow !== false && (
                          <polygon points="36,6 43,10 36,14" fill={item.color} />
                        )}
                      </svg>
                      <div className="map-legend-item-text">
                        <strong>{item.label}</strong>
                        <p>{item.description}</p>
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            {states.length > 0 && (
              <section className="map-legend-group">
                <h4>{t('archLegendStatesSection')}</h4>
                <ul className="map-legend-states">
                  {states.map(st => (
                    <li key={st.key}>
                      <svg width="26" height="16" viewBox="-14 -9 28 18" aria-hidden="true" style={{ flexShrink: 0, overflow: 'visible' }}>
                        {st.glow && (
                          <polygon
                            points="0,-8 13.5,0 0,8 -13.5,0"
                            fill={st.color}
                            fillOpacity={0.2}
                          />
                        )}
                        <polygon
                          points="0,-6.5 11.5,0 0,6.5 -11.5,0"
                          fill={st.color}
                          fillOpacity={st.offline ? 0.12 : st.filled === false ? 0.06 : 0.22}
                          stroke={st.color}
                          strokeWidth={1.35}
                          strokeDasharray={st.dashed ? '2.5 2' : undefined}
                        />
                      </svg>
                      <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{st.label}</span>
                    </li>
                  ))}
                </ul>
              </section>
            )}

            {directionNote && (
              <section className="map-legend-group">
                <h4>{t('archLegendDirectionSection')}</h4>
                <p className="map-legend-note">{directionNote}</p>
              </section>
            )}
          </div>

          <footer className="map-legend-footer">
            {t('archLegendFooterLinks')}
          </footer>
        </>
      )}
    </div>
  )

  return (
    <Popover
      open={open}
      onOpenChange={setOpen}
      trigger="click"
      placement="bottomRight"
      arrow={false}
      classNames={{ root: 'arch-legend-overlay' }}
      content={content}
    >
      <Button
        size="small"
        icon={<BookOutlined />}
        style={
          open
            ? {
                color: token.colorPrimary,
                background: token.colorPrimaryBg,
                borderColor: token.colorPrimaryBorder,
              }
            : undefined
        }
      >
        {t('archLegendBtn')}
      </Button>
    </Popover>
  )
}
