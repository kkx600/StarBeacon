import { formatNumber } from '@starbeacon/shared/utils/format.ts';
import { isDateText, isRecord } from '@starbeacon/shared/utils/validate.ts';
export interface Bucket {
  key: string;
  count: string;
  name?: string;
}
export interface Distribution {
  buckets: readonly Bucket[];
  other: string;
  error_upper_bound: string;
}
export interface AlertProgress {
  state: 'unknown' | 'pending' | 'complete' | 'unlisted' | 'unmonitored';
  expected: number;
  confirmed: number;
  pending?: readonly {
    id: string;
    name: string;
    last_delivery?: string;
    declared_through?: string;
    confirmed_through?: string;
  }[];
}
export interface DataThrough {
  at: string | null;
  complete: boolean;
  indexing?: boolean;
  behind?: readonly { id: string; name: string; state: 'offline' | 'backlog'; at: string }[];
  count: number;
}
export interface Overview {
  alert_progress?: AlertProgress;
  data_through?: DataThrough;
  group_assets?: GroupAssets;
  window: { start: string; end: string };
  observed_at: string;
  events: {
    total: string;
    interval: 'hour' | 'day';
    trend: Bucket[];
    severity: Distribution;
    protocols: Distribution;
    rules: Distribution;
    sensors: Distribution;
  };
  inventory: {
    assets: string;
    groups: string;
    networks: string;
    sensors: string;
    online: string;
    offline: string;
    disabled: string;
  };
  limitations: string[];
}
export interface GroupAssets {
  definition: 'delegated-registered-assets.v1';
  observed_at: string;
  total: string;
  items: readonly { tenant_id: string; name: string; assets: string }[];
}
function validDataThrough(v: unknown): v is DataThrough {
  return (
    isRecord(v) &&
    (v.at === null || isDateText(v.at)) &&
    typeof v.complete === 'boolean' &&
    typeof v.count === 'number' &&
    (v.behind === undefined ||
      (Array.isArray(v.behind) &&
        v.behind.every(
          item =>
            isRecord(item) &&
            typeof item.id === 'string' &&
            typeof item.name === 'string' &&
            ['offline', 'backlog'].includes(String(item.state)) &&
            isDateText(item.at),
        )))
  );
}
export function validAlertProgress(p: unknown): p is AlertProgress {
  return !(
    !isRecord(p) ||
    !['unknown', 'pending', 'complete', 'unlisted', 'unmonitored'].includes(String(p.state)) ||
    typeof p.expected !== 'number' ||
    !Number.isSafeInteger(p.expected) ||
    p.expected < 0 ||
    typeof p.confirmed !== 'number' ||
    !Number.isSafeInteger(p.confirmed) ||
    p.confirmed < 0 ||
    p.confirmed > p.expected ||
    (p.state === 'complete' && (!p.expected || p.confirmed !== p.expected)) ||
    (p.state === 'pending' && p.confirmed === p.expected) ||
    (p.state === 'unknown' && p.expected !== 0) ||
    (p.pending !== undefined &&
      (!Array.isArray(p.pending) ||
        p.pending.length > p.expected - p.confirmed ||
        !p.pending.every(
          item =>
            isRecord(item) &&
            typeof item.id === 'string' &&
            typeof item.name === 'string' &&
            ['last_delivery', 'declared_through', 'confirmed_through'].every(
              k => item[k] === undefined || isDateText(item[k]),
            ),
        )))
  );
}
export function validOverview(value: unknown): value is Overview {
  const count = (v: unknown) =>
    typeof v === 'string' && /^(0|[1-9][0-9]{0,18})$/.test(v) && BigInt(v) <= 9223372036854775807n;
  if (
    !isRecord(value) ||
    !isRecord(value.window) ||
    !isDateText(value.window.start) ||
    !isDateText(value.window.end) ||
    Date.parse(String(value.window.end)) <= Date.parse(String(value.window.start)) ||
    !isDateText(value.observed_at) ||
    !isRecord(value.events) ||
    !isRecord(value.inventory) ||
    !count(value.events.total) ||
    !['hour', 'day'].includes(String(value.events.interval)) ||
    !Array.isArray(value.events.trend) ||
    value.events.trend.length > 49 ||
    !value.events.trend.every(b => isRecord(b) && isDateText(b.key) && count(b.count)) ||
    !Array.isArray(value.limitations) ||
    value.limitations.length > 20 ||
    !value.limitations.every(v => typeof v === 'string' && v.length <= 2048)
  )
    return false;
  if (
    !['assets', 'groups', 'networks', 'sensors', 'online', 'offline', 'disabled'].every(key =>
      count((value.inventory as Record<string, unknown>)[key]),
    )
  )
    return false;
  if (value.alert_progress !== undefined && !validAlertProgress(value.alert_progress)) return false;
  if (value.data_through !== undefined && !validDataThrough(value.data_through)) return false;
  if (value.group_assets !== undefined) {
    const group = value.group_assets;
    if (
      !isRecord(group) ||
      group.definition !== 'delegated-registered-assets.v1' ||
      !isDateText(group.observed_at) ||
      !count(group.total) ||
      !Array.isArray(group.items)
    )
      return false;
    let total = 0n;
    const companies = new Set<string>();
    for (const row of group.items) {
      if (
        !isRecord(row) ||
        typeof row.tenant_id !== 'string' ||
        !row.tenant_id ||
        companies.has(row.tenant_id) ||
        typeof row.name !== 'string' ||
        !row.name ||
        !count(row.assets)
      )
        return false;
      companies.add(row.tenant_id);
      total += BigInt(String(row.assets));
    }
    if (total.toString() !== group.total) return false;
  }
  return ['severity', 'protocols', 'rules', 'sensors'].every(key => {
    const d = (value.events as Record<string, unknown>)[key];
    return (
      isRecord(d) &&
      count(d.other) &&
      count(d.error_upper_bound) &&
      Array.isArray(d.buckets) &&
      d.buckets.length <= 10 &&
      d.buckets.every(
        b =>
          isRecord(b) &&
          typeof b.key === 'string' &&
          b.key.length <= 512 &&
          count(b.count) &&
          ['undefined', 'string'].includes(typeof b.name),
      )
    );
  });
}
export function countText(value: string): string {
  if (!/^\d+$/.test(value)) return '无数据';
  const count = BigInt(value);
  for (const [unit, scale] of [
    ['万亿', 1000000000000n],
    ['亿', 100000000n],
    ['万', 10000n],
  ] as const) {
    if (count >= scale) {
      const whole = count / scale,
        fraction = ((count % scale) * 100n) / scale;
      return `${whole}.${fraction.toString().padStart(2, '0').replace(/0+$/, '') || '0'} ${unit}`;
    }
  }
  return formatNumber(count);
}
export const severityName: Record<string, string> = {
  critical: '严重',
  high: '高危',
  medium: '中危',
  low: '低危',
  unknown: '未知',
};
export function percentage(count: string, total: string): number {
  if (!/^\d+$/.test(count) || !/^\d+$/.test(total) || BigInt(total) === 0n) return 0;
  return Math.min(100, Number((BigInt(count) * 10000n) / BigInt(total)) / 100);
}

export function overviewWindow(hours: number): Overview['window'] {
  const end = new Date(Math.floor(Date.now() / 60000) * 60000);
  return { start: new Date(end.getTime() - hours * 3600000).toISOString(), end: end.toISOString() };
}
