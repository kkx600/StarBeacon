import { isDateText, isID, isInteger, isRecord } from '@starbeacon/shared/utils/validate.ts';

export interface RetentionPolicy {
  category: string;
  days: number;
  revision: number;
  updated_at: string;
  recompute?: RetentionRecompute;
}
// 最近一次同时调整已有数据的执行情况。
export interface RetentionRecompute {
  days: number;
  state: 'running' | 'completed';
  applied_at: string;
  records: number;
  events: number;
  finished_at?: string;
}
export type RetentionApplyMode = 'future' | 'existing';
export interface RetentionImpact {
  records: number;
  expiring_records: number;
  expiring_events: number;
}
export interface RetentionCategory {
  id: string;
  name: string;
  scope: 'new_indices' | 'new_samples' | 'new_records' | 'pending_pipeline';
  boundary: string;
}
export interface RetentionPage {
  items: RetentionPolicy[];
  catalog: RetentionCategory[];
  default_days: number;
}
export interface RetentionCandidate {
  category: string;
  days: number;
  expected_revision: number;
  apply_mode: RetentionApplyMode;
}
export interface RetentionPreview {
  id: string;
  candidate: RetentionCandidate;
  current_days: number;
  scope: RetentionCategory['scope'];
  boundary: string;
  existing_unmodified: boolean;
  impact?: RetentionImpact;
  expires_at: string;
}
export const scopeNames: Record<RetentionCategory['scope'], string> = {
  new_indices: '新建索引',
  new_samples: '新建 PCAP 对象',
  new_records: '新建业务记录',
  pending_pipeline: '相应存储流程未提供',
};
export const scopeName = (scope?: string) =>
  scope && Object.hasOwn(scopeNames, scope) ? scopeNames[scope as RetentionCategory['scope']] : '未提供';
const validDays = (v: unknown): v is number => isInteger(v, 1, 3650);
export function validPolicy(value: unknown): value is RetentionPolicy {
  return (
    isRecord(value) &&
    isID(value.category) &&
    validDays(value.days) &&
    isInteger(value.revision, 1, Number.MAX_SAFE_INTEGER) &&
    isDateText(value.updated_at) &&
    (value.recompute === undefined || validRecompute(value.recompute))
  );
}
const count = (v: unknown) => isInteger(v, 0, Number.MAX_SAFE_INTEGER);
function validRecompute(value: unknown): value is RetentionRecompute {
  return (
    isRecord(value) &&
    validDays(value.days) &&
    (value.state === 'running' || value.state === 'completed') &&
    isDateText(value.applied_at) &&
    count(value.records) &&
    count(value.events)
  );
}
// 类别目录和默认期限由服务端提供，这里只核对策略与目录逐项对应。
export function validPage(value: unknown): value is RetentionPage {
  if (
    !isRecord(value) ||
    !validDays(value.default_days) ||
    !Array.isArray(value.items) ||
    !value.items.length ||
    !value.items.every(validPolicy) ||
    !Array.isArray(value.catalog) ||
    !value.catalog.every(
      c =>
        isRecord(c) &&
        isID(c.id) &&
        typeof c.name === 'string' &&
        typeof c.scope === 'string' &&
        typeof c.boundary === 'string',
    )
  )
    return false;
  const categories = new Set(value.items.map(item => item.category));
  return (
    categories.size === value.items.length &&
    value.catalog.length === categories.size &&
    new Set(value.catalog.map(c => c.id)).size === categories.size &&
    value.catalog.every(c => categories.has(c.id))
  );
}
export function validPreview(value: unknown, candidate: RetentionCandidate): value is RetentionPreview {
  const p = value as RetentionPreview | null;
  return (
    !!p &&
    typeof p.id === 'string' &&
    /^[a-z0-9][a-z0-9_-]{0,63}$/.test(p.id) &&
    !!p.candidate &&
    p.candidate.category === candidate.category &&
    p.candidate.days === candidate.days &&
    p.candidate.expected_revision === candidate.expected_revision &&
    p.candidate.apply_mode === candidate.apply_mode &&
    Number.isInteger(p.current_days) &&
    p.current_days >= 1 &&
    p.current_days <= 3650 &&
    Object.hasOwn(scopeNames, p.scope) &&
    typeof p.boundary === 'string' &&
    p.existing_unmodified === (candidate.apply_mode === 'future') &&
    (candidate.apply_mode === 'future' ||
      (!!p.impact && count(p.impact.records) && count(p.impact.expiring_records) && count(p.impact.expiring_events))) &&
    Number.isFinite(Date.parse(p.expires_at))
  );
}
