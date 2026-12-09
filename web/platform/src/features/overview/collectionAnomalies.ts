import { qualityCounters } from '@starbeacon/shared/detectionQuality.ts';
import { siteInputReasons } from '@starbeacon/shared/qualityEvents.ts';
import type { Principal } from '@starbeacon/shared/types.ts';
import { instant } from '@starbeacon/shared/utils/instant.ts';
import { count, keys, type CoverageWindow } from './coverage';

export const collectionQueues = {
  open: '期末待处理',
  recovered: '本期确认恢复',
  unverified: '历史状态待核实',
} as const;
export type CollectionQueue = keyof typeof collectionQueues;
const nativeReasons = [
  'capture.kernel_drops',
  'capture.errors',
  'decoder.event.afpacket.trunc_pkt',
  'tcp.reassembly_gap',
  'decoder.invalid',
  'decoder.event.ipv4.trunc_pkt',
  'decoder.event.ipv6.trunc_pkt',
] as const satisfies readonly (keyof typeof qualityCounters)[];
export function collectionReason(reason: string) {
  if (Object.hasOwn(siteInputReasons, reason)) return siteInputReasons[reason as keyof typeof siteInputReasons];
  return qualityCounters[reason as (typeof nativeReasons)[number]]?.[0] ?? reason;
}
export function canViewCollection(user: Principal | null | undefined) {
  return (
    !!user &&
    !user.access?.asset_group_id &&
    (user.role === 'admin' ||
      !user.access ||
      user.access.permissions.some(p => ['observations.read', 'policies.manage', 'incidents.manage'].includes(p)))
  );
}

export interface CollectionAnomaly {
  id: string;
  sensor_id: string;
  registration_id: string;
  interface?: string;
  port_id?: string;
  engine_run_id?: string;
  config_sha256?: string;
  reason: string;
  site?: string;
  state: CollectionQueue;
  first_recorded_at: string;
  last_recorded_at: string;
  confirmed_open_at?: string;
  first_evidence_id: string;
  last_evidence_id: string;
}
export interface CollectionPage {
  definition: 'collection-anomalies.v1';
  tenant_id: string;
  window: CoverageWindow;
  queue: CollectionQueue;
  snapshot: string;
  observed: boolean;
  open: number;
  recovered: number;
  unverified: number;
  page: number;
  limit: number;
  items: CollectionAnomaly[];
}
const digest = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const identifier = (v: unknown): v is string => typeof v === 'string' && /^[a-z0-9][a-z0-9_-]{0,63}$/.test(v);
function time(v: unknown) {
  return typeof v === 'string' ? instant(v) : null;
}
export function validCollection(
  value: unknown,
  tenant: string,
  window: CoverageWindow,
  queue: CollectionQueue,
  page: number,
  limit: number,
): value is CollectionPage {
  const start = time(window.start),
    end = time(window.end);
  if (
    !keys(value, 'definition tenant_id window queue snapshot observed open recovered unverified page limit items') ||
    start === null ||
    end === null ||
    value.definition !== 'collection-anomalies.v1' ||
    value.tenant_id !== tenant ||
    !keys(value.window, 'start end') ||
    time(value.window.start) !== start ||
    time(value.window.end) !== end ||
    value.queue !== queue ||
    value.page !== page ||
    value.limit !== limit ||
    !digest(value.snapshot) ||
    typeof value.observed !== 'boolean' ||
    !count(value.open) ||
    !count(value.unverified) ||
    !count(value.recovered) ||
    (!value.observed && (value.open || value.recovered)) ||
    !Array.isArray(value.items) ||
    value.items.length !== Math.min(limit, Math.max(0, (value[queue] as number) - (page - 1) * limit))
  )
    return false;
  const seen = new Set<string>();
  return value.items.every(row => {
    if (
      !row ||
      !digest(row.id) ||
      seen.has(row.id) ||
      !identifier(row.sensor_id) ||
      !identifier(row.registration_id) ||
      row.state !== queue ||
      !digest(row.first_evidence_id) ||
      !digest(row.last_evidence_id) ||
      typeof row.reason !== 'string'
    )
      return false;
    if (row.interface !== undefined) {
      if (
        typeof row.interface !== 'string' ||
        !row.interface ||
        row.interface.length > 64 ||
        !Object.hasOwn(siteInputReasons, row.reason) ||
        row.engine_run_id !== undefined ||
        row.config_sha256 !== undefined ||
        (row.port_id !== undefined && !digest(row.port_id))
      )
        return false;
    } else if (
      !identifier(row.engine_run_id) ||
      !digest(row.config_sha256) ||
      !nativeReasons.some(r => r === row.reason)
    )
      return false;
    const first = time(row.first_recorded_at),
      last = time(row.last_recorded_at),
      confirmed = time(row.confirmed_open_at);
    if (
      first === null ||
      last === null ||
      first > last ||
      last >= end ||
      (row.site !== undefined && typeof row.site !== 'string') ||
      (row.confirmed_open_at !== undefined && (confirmed === null || confirmed < first || confirmed > last)) ||
      (queue === 'open' && confirmed === null) ||
      (queue === 'unverified' && confirmed !== null) ||
      (queue === 'recovered' && last < start)
    )
      return false;
    seen.add(row.id);
    return true;
  });
}
