import type { CoverageScope, CoverageWindow } from './coverage';
import { validAlertProgress, type AlertProgress } from './overview';
export const riskFactors = [
  ['detection', '检测严重度', 25],
  ['asset', '资产重要性', 25],
  ['behavior', '近期行为', 20],
  ['intelligence', '情报质量', 10],
  ['evidence', '证据等级', 10],
  ['response', '处置状态', 10],
] as const;
type FactorKey = (typeof riskFactors)[number][0];
export type Queue = 'high' | 'uncertain';
export interface Factor {
  key: FactorKey;
  weight: number;
  lower: number;
  upper: number;
  reason: string;
  references: string[];
}
export interface RiskRow {
  id: string;
  incident_revision?: number;
  lower: number;
  upper: number;
  factors: Factor[];
  receipt: string;
}
export interface RiskPage {
  definition: 'soc-incident-risk.v1';
  window: CoverageWindow;
  scope: CoverageScope;
  criticality: string;
  queue: Queue;
  high: number;
  uncertain: number;
  history_incomplete: boolean;
  alert_progress?: AlertProgress;
  snapshot: string;
  page: number;
  limit: number;
  items: RiskRow[];
}
const hash = (v: unknown) => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const integer = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
const object = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const score = (v: unknown): v is number => integer(v) && v <= 100;
export const scoreText = (v: { lower: number; upper: number }) =>
  v.lower === v.upper ? String(v.lower) : `${v.lower}–${v.upper}`;
export function riskBand(value: number) {
  if (value >= 96) return '极高';
  if (value >= 80) return '高';
  if (value >= 21) return '中';
  if (value >= 5) return '低';
  return '极低';
}
export function riskBandText(row: RiskRow) {
  const lower = riskBand(row.lower),
    upper = riskBand(row.upper);
  return lower === upper ? lower : `${lower}至${upper}`;
}
export function validRiskPage(
  raw: unknown,
  scope: CoverageScope,
  window: CoverageWindow,
  criticality: string,
  queue: Queue,
  page: number,
  limit: number,
): raw is RiskPage {
  if (
    !object(raw) ||
    raw.definition !== 'soc-incident-risk.v1' ||
    !object(raw.scope) ||
    !object(raw.window) ||
    !Object.entries(scope).every(([k, v]) => (raw.scope as Record<string, unknown>)[k] === v) ||
    !['start', 'end'].every(
      k =>
        Date.parse(String((raw.window as Record<string, unknown>)[k])) ===
        Date.parse(window[k as keyof CoverageWindow]),
    ) ||
    raw.criticality !== criticality ||
    raw.queue !== queue ||
    raw.page !== page ||
    raw.limit !== limit ||
    !hash(raw.snapshot) ||
    typeof raw.history_incomplete !== 'boolean' ||
    (raw.alert_progress !== undefined &&
      (!!scope.asset_group_id ||
        !!scope.organization_id ||
        !!scope.network_domain ||
        !!criticality ||
        !validAlertProgress(raw.alert_progress))) ||
    !integer(raw.high) ||
    !integer(raw.uncertain) ||
    !Array.isArray(raw.items) ||
    raw.items.length !==
      Math.min(limit, Math.max(0, (queue === 'high' ? raw.high : raw.uncertain) - (page - 1) * limit))
  )
    return false;
  const ids = new Set<string>();
  return raw.items.every((v: unknown) => {
    if (
      !object(v) ||
      typeof v.id !== 'string' ||
      !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(v.id) ||
      ids.has(v.id) ||
      !hash(v.receipt) ||
      ('incident_revision' in v &&
        (!!scope.asset_group_id ||
          !!scope.organization_id ||
          !!scope.network_domain ||
          !!criticality ||
          !integer(v.incident_revision) ||
          v.incident_revision < 1)) ||
      !score(v.lower) ||
      !score(v.upper) ||
      v.upper < 80 ||
      v.lower > v.upper ||
      v.lower >= 80 !== (queue === 'high') ||
      !Array.isArray(v.factors) ||
      v.factors.length !== riskFactors.length
    )
      return false;
    ids.add(v.id);
    let min = 0,
      max = 0;
    for (const [i, f] of v.factors.entries()) {
      if (
        !object(f) ||
        f.key !== riskFactors[i][0] ||
        f.weight !== riskFactors[i][2] ||
        !score(f.lower) ||
        !score(f.upper) ||
        f.lower > f.upper ||
        typeof f.reason !== 'string' ||
        !f.reason ||
        !Array.isArray(f.references) ||
        !f.references.every(r => typeof r === 'string' && r.length > 0)
      )
        return false;
      min += f.lower * riskFactors[i][2];
      max += f.upper * riskFactors[i][2];
    }
    return Math.floor(min / 100) === v.lower && Math.floor(max / 100) === v.upper;
  });
}
