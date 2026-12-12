export interface RetentionPolicy {
  category: string;
  days: number;
  revision: number;
  updated_at: string;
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
  apply_mode: 'future';
}
export interface RetentionPreview {
  id: string;
  candidate: RetentionCandidate;
  current_days: number;
  scope: RetentionCategory['scope'];
  boundary: string;
  existing_unmodified: boolean;
  expires_at: string;
}
export const scopeNames: Record<RetentionCategory['scope'], string> = {
  new_indices: '新建索引',
  new_samples: '新建 PCAP 对象',
  new_records: '新建业务记录',
  pending_pipeline: '相应存储流程未提供',
};
const categoryIds = new Set([
  'security_logs',
  'alerts',
  'pcap',
  'network',
  'operations',
  'logins',
  'notifications',
  'reports',
  'files',
  'asset_history',
  'models',
  'incidents',
]);
export function validPolicy(value: unknown): value is RetentionPolicy {
  const p = value as RetentionPolicy | null;
  return (
    !!p &&
    typeof p.category === 'string' &&
    categoryIds.has(p.category) &&
    Number.isInteger(p.days) &&
    p.days >= 1 &&
    p.days <= 3650 &&
    Number.isSafeInteger(p.revision) &&
    p.revision >= 1 &&
    typeof p.updated_at === 'string' &&
    Number.isFinite(Date.parse(p.updated_at))
  );
}
export function validPage(value: unknown): value is RetentionPage {
  const p = value as RetentionPage | null;
  return (
    !!p &&
    p.default_days === 180 &&
    Array.isArray(p.items) &&
    p.items.length === categoryIds.size &&
    new Set(p.items.map(item => item?.category)).size === categoryIds.size &&
    p.items.every(validPolicy) &&
    Array.isArray(p.catalog) &&
    p.catalog.length === categoryIds.size &&
    new Set(p.catalog.map(item => item?.id)).size === categoryIds.size &&
    p.catalog.every(
      c =>
        !!c &&
        typeof c.name === 'string' &&
        typeof c.boundary === 'string' &&
        Object.hasOwn(scopeNames, c.scope) &&
        p.items.some(item => item.category === c.id),
    )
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
    p.candidate.apply_mode === 'future' &&
    Number.isInteger(p.current_days) &&
    p.current_days >= 1 &&
    p.current_days <= 3650 &&
    Object.hasOwn(scopeNames, p.scope) &&
    typeof p.boundary === 'string' &&
    p.existing_unmodified === true &&
    Number.isFinite(Date.parse(p.expires_at))
  );
}
