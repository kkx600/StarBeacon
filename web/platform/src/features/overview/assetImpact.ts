import { keys, matchesOverviewContext, type CoverageScope, type CoverageWindow } from './coverage';
import { isCount, isDateText } from '@starbeacon/shared/utils/validate.ts';

export type ImpactQueue = 'confirmed' | 'pending';
export interface ImpactRow {
  id: string;
  name: string;
  organization_id: string;
  network_domain: string;
  occurred_at: string;
  basis: 'host' | 'service' | 'alert';
  references: string[];
}
export interface ImpactPage {
  definition: 'critical-asset-impact.v1' | 'critical-asset-impact.v2';
  window: CoverageWindow;
  scope: CoverageScope;
  queue: ImpactQueue;
  confirmed: number;
  pending: number;
  without_evidence: number;
  snapshot: string;
  page: number;
  limit: number;
  items: ImpactRow[];
}
const id = '[a-z0-9][a-z0-9_-]{0,63}';
const alertRef = new RegExp(`^alert/${id}/[0-9a-f]{64}$`);
const reviewRef = new RegExp(`^assessment/${id}/[1-9][0-9]*$`);
export function instant(value: string) {
  const fraction = /\.(\d{1,9})/.exec(value)?.[1] ?? '';
  return BigInt(Date.parse(value)) * 1000000n + BigInt(fraction.padEnd(9, '0').slice(3));
}
export function validImpact(
  v: unknown,
  scope: CoverageScope,
  window: CoverageWindow,
  queue: ImpactQueue,
  page: number,
  limit: number,
): v is ImpactPage {
  if (
    !keys(v, 'definition window scope queue confirmed pending without_evidence snapshot page limit items') ||
    (v.definition !== 'critical-asset-impact.v1' && v.definition !== 'critical-asset-impact.v2') ||
    !matchesOverviewContext(v, scope, window) ||
    v.queue !== queue ||
    v.page !== page ||
    v.limit !== limit ||
    !isCount(v.confirmed) ||
    !isCount(v.pending) ||
    !isCount(v.without_evidence) ||
    typeof v.snapshot !== 'string' ||
    !/^[a-f0-9]{64}$/.test(v.snapshot) ||
    !Array.isArray(v.items) ||
    v.items.length !==
      Math.min(limit, Math.max(0, (queue === 'pending' ? v.pending : v.confirmed) - (page - 1) * limit))
  )
    return false;
  const seen = new Set<string>();
  return v.items.every(r => {
    if (
      !keys(r, 'id name organization_id network_domain occurred_at basis references') ||
      typeof r.id !== 'string' ||
      !new RegExp(`^${id}$`).test(r.id) ||
      seen.has(r.id) ||
      typeof r.name !== 'string' ||
      !r.name ||
      typeof r.network_domain !== 'string' ||
      !r.network_domain ||
      typeof r.organization_id !== 'string' ||
      (scope.organization_id && scope.organization_id !== r.organization_id) ||
      (scope.network_domain && scope.network_domain !== r.network_domain) ||
      !isDateText(r.occurred_at) ||
      instant(r.occurred_at) < instant(window.start) ||
      instant(r.occurred_at) >= instant(window.end) ||
      !Array.isArray(r.references) ||
      !r.references.every(x => typeof x === 'string') ||
      !new RegExp(`^asset/${r.id}/[1-9][0-9]*$`).test(r.references[0] ?? '') ||
      !alertRef.test(r.references[1] ?? '')
    )
      return false;
    seen.add(r.id);
    return queue === 'pending'
      ? r.basis === 'alert' && r.references.length === 2
      : (r.basis === 'host' || r.basis === 'service') &&
          r.references.length === 4 &&
          alertRef.test(r.references[2]) &&
          reviewRef.test(r.references[3]) &&
          r.references[3].split('/')[1] === r.references[1].split('/')[1] &&
          r.references[1] !== r.references[2];
  });
}
