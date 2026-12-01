export type SourceKind = 'eve' | 'syslog' | 'device';
export interface Quota {
  events_per_second: number;
  bytes_per_second: number;
}
export interface SourceSpec extends Quota {
  name: string;
  kind: SourceKind;
  source_key: string;
  sensor_id: string;
  registration_id: string;
  network_domain: string;
  owner_id: string;
}
export interface Source extends SourceSpec {
  id: string;
  state: 'draft' | 'active' | 'paused';
  revision: number;
  verified_at: string | null;
  updated_at: string;
}
export interface Quality {
  records: number;
  bytes: number;
  missing_time: number;
  missing_primary: number;
  missing_secondary: number;
  late: number;
  out_of_order: number;
  repeated: number;
  sequence_gaps: string;
  inferred_time: number;
  skewed: number;
  max_offset_ms: number;
}
export interface Overview extends Source {
  quality: Quality | null;
  clock: 'unknown' | 'skewed' | 'estimated' | 'consistent';
  mirror: {
    state: string;
    interval_started_at: string | null;
    sampled_at: string | null;
    kernel_drops: string | null;
  } | null;
  source_gap: {
    state: string;
    upstream_loss: string;
    dropped: string;
    rejected: string;
    framing_errors: string;
    observed_at: string;
  } | null;
}
export interface SourcesPage {
  items: Overview[];
  next_cursor: string;
  day: string;
}
export type SourceAction = 'verify' | 'activate' | 'pause' | 'transfer' | 'quota';
export const sourceKinds: Record<SourceKind, string> = { eve: '探针 EVE', syslog: 'Syslog', device: '设备事件' };
export const sourceStates = { draft: '草稿', active: '启用', paused: '停用' } as const;
export const sourceActions: Record<SourceAction, string> = {
  verify: '验证来源',
  activate: '启用',
  pause: '停用',
  transfer: '移交',
  quota: '修改配额',
};
export const clockLabels: Record<Overview['clock'], string> = {
  unknown: '无数据',
  skewed: '偏移异常',
  estimated: '部分推断',
  consistent: '观测一致',
};

export function fieldMissing(missing: number, total: number) {
  return total > 0 ? `${((missing / total) * 100).toFixed(1)}%（${missing}／${total}）` : '无数据';
}
