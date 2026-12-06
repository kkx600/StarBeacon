import { pageSizeOptions } from '@starbeacon/shared/pagination.ts';
import type { Overview } from './overview';

export type CoverageWindow = Overview['window'];
export interface CoverageScope {
  tenant_id: string;
  asset_group_id: string;
  organization_id: string;
  network_domain: string;
}
export interface CoverageAsset {
  id: string;
  name: string;
  organization_id: string;
  network_domain: string;
  state: 'observed' | 'unseen' | 'unknown';
  mirror_at: string | null;
  meter_at: string | null;
  watermark: string | null;
}
export interface Coverage {
  definition: 'asset-monitoring.v1';
  scope: CoverageScope;
  window: CoverageWindow;
  snapshot: string;
  watermark: string | null;
  total: number;
  observed: number;
  unseen: number;
  unknown: number;
  page: number;
  limit: number;
  items: CoverageAsset[];
}
export const keys = (v: unknown, names: string): v is Record<string, unknown> => {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return false;
  const expected = names.split(' ');
  return Object.keys(v).length === expected.length && expected.every(k => Object.hasOwn(v, k));
};
export const count = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
export const time = (value: unknown): value is string =>
  typeof value === 'string' && Number.isFinite(Date.parse(value));
export function matchesOverviewContext(value: Record<string, unknown>, scope: CoverageScope, window: CoverageWindow) {
  return !(
    !keys(value.scope, 'tenant_id asset_group_id organization_id network_domain') ||
    !Object.entries(scope).every(([k, v]) => (value.scope as Record<string, unknown>)[k] === v) ||
    !keys(value.window, 'start end') ||
    !time(value.window.start) ||
    !time(value.window.end) ||
    Date.parse(value.window.start) !== Date.parse(window.start) ||
    Date.parse(value.window.end) !== Date.parse(window.end)
  );
}
export function validCoverage(
  value: unknown,
  scope: CoverageScope,
  window: CoverageWindow,
  page: number,
  limit: number,
): value is Coverage {
  if (
    !keys(value, 'definition scope window snapshot watermark total observed unseen unknown page limit items') ||
    value.definition !== 'asset-monitoring.v1' ||
    typeof value.snapshot !== 'string' ||
    !/^[0-9a-f]{64}$/.test(value.snapshot) ||
    !matchesOverviewContext(value, scope, window) ||
    value.page !== page ||
    value.limit !== limit ||
    !pageSizeOptions.some(size => size === limit) ||
    !count(value.total) ||
    !count(value.observed) ||
    !count(value.unseen) ||
    !count(value.unknown) ||
    value.total !== value.observed + value.unseen + value.unknown ||
    !Array.isArray(value.items) ||
    value.items.length !== Math.min(limit, Math.max(0, value.total - (page - 1) * limit))
  )
    return false;
  const inWindow = (v: unknown, includeEnd = true) =>
    time(v) &&
    Date.parse(v) >= Date.parse(window.start) &&
    (includeEnd ? Date.parse(v) <= Date.parse(window.end) : Date.parse(v) < Date.parse(window.end));
  if (value.watermark !== null && !inWindow(value.watermark)) return false;
  const ids = new Set<string>();
  return value.items.every(item => {
    if (
      !keys(item, 'id name organization_id network_domain state mirror_at meter_at watermark') ||
      typeof item.id !== 'string' ||
      !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(item.id) ||
      ids.has(item.id) ||
      typeof item.name !== 'string' ||
      !item.name ||
      typeof item.organization_id !== 'string' ||
      typeof item.network_domain !== 'string' ||
      !item.network_domain ||
      (scope.organization_id && item.organization_id !== scope.organization_id) ||
      (scope.network_domain && item.network_domain !== scope.network_domain) ||
      (item.mirror_at !== null && !inWindow(item.mirror_at, false)) ||
      (item.meter_at !== null && !inWindow(item.meter_at)) ||
      (item.watermark !== null && !inWindow(item.watermark)) ||
      !['observed', 'unseen', 'unknown'].includes(String(item.state)) ||
      (item.state === 'observed') !== (item.mirror_at !== null || item.meter_at !== null)
    )
      return false;
    ids.add(item.id);
    return true;
  });
}
