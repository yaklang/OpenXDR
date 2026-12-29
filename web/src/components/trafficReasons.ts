import type { MsgKey } from '../i18n'

// retry：过一会儿或收窄后可能就查得到；其余是这条告警本身或配置决定的，重试没用
export const REASONS: Record<string, { key: MsgKey; retry?: boolean }> = {
  disabled: { key: 'trafficReason_disabled' },
  no_source: { key: 'trafficReason_no_source' },
  multi_group: { key: 'trafficReason_multi_group' },
  no_asset: { key: 'trafficReason_no_asset' },
  no_address: { key: 'trafficReason_no_address' },
  asset_moved: { key: 'trafficReason_asset_moved' },
  not_connector: { key: 'trafficReason_not_connector' },
  busy: { key: 'trafficReason_busy', retry: true },
  circuit_open: { key: 'trafficReason_circuit_open', retry: true },
  timeout: { key: 'trafficReason_timeout', retry: true },
  source_error: { key: 'trafficReason_source_error', retry: true },
  no_counts: { key: 'trafficReason_no_counts' },
  shared_address: { key: 'trafficReason_shared_address' },
  not_at_gateway: { key: 'trafficReason_not_at_gateway' },
  invalid_answer: { key: 'trafficReason_invalid_answer', retry: true },
}
