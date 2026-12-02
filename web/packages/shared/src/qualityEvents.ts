import { instant } from './utils/instant';
import { qualityCounters, readQuality, type QualityReport } from './detectionQuality';
import { defaultPageSize, pageSizeOptions } from './pagination';

export const qualityEventNames = {
  limitation: '检测区间存在限制',
  policy: '检测策略产生影响',
  uncertain: '检测区间无法核对',
  interval_clear: '原限制未再报告增量',
  observation_resumed: '连续区间重新可观测',
  site_input: '站点镜像输入需关注',
} as const;
export const siteInputReasons = {
  mirror_source_missing: '镜像网卡缺失或链路断开',
  mirror_input_idle: '镜像网卡连续一分钟无收包',
  driver_drops: '网卡驱动报告丢包',
} as const;
interface SiteObservation {
  site?: string;
  observed_at: string;
  issues: { interface: string; reason: keyof typeof siteInputReasons }[];
}
export type QualityEventKind = keyof typeof qualityEventNames;
export interface QualityEvent {
  schema_version: 1;
  id: string;
  tenant_id: string;
  sensor_id: string;
  sensor_registration_id: string;
  created_at: string;
  signal: {
    kind: QualityEventKind;
    reasons: string[];
    fingerprint: string;
    prior_event_id?: string;
    reminder?: boolean;
  };
  report?: QualityReport;
  site_observation?: SiteObservation;
}
export interface QualityPage {
  items: QualityEvent[];
  total: string;
  page: number;
  page_size: number;
}
export interface QualityQuery {
  start: string;
  end: string;
  page: string;
  limit?: string;
  sensor_id?: string;
  registration_id?: string;
  kind?: string;
}
export interface QualityFilters {
  start: string;
  end: string;
  sensor: string;
  registration: string;
  kind: string;
}
const id = (v: unknown): v is string => typeof v === 'string' && /^[a-z0-9][a-z0-9_-]{0,63}$/.test(v);
const digest = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const object = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
export const localQualityTime = (value: Date) =>
  new Date(value.getTime() - value.getTimezoneOffset() * 60000).toISOString().slice(0, 19);
export function qualityQuery(form: QualityFilters, page = 1, limit = defaultPageSize): QualityQuery {
  const start = new Date(form.start),
    end = new Date(form.end),
    sensor = form.sensor.trim(),
    registration = form.registration.trim();
  if (
    !Number.isFinite(start.getTime()) ||
    !Number.isFinite(end.getTime()) ||
    start.getUTCFullYear() < 2000 ||
    end.getUTCFullYear() > 2100 ||
    end <= start ||
    end.getTime() - start.getTime() > 31 * 86400000 ||
    !Number.isInteger(page) ||
    page < 1 ||
    !pageSizeOptions.some(size => size === limit) ||
    page > 10000 / limit ||
    (sensor && !id(sensor)) ||
    (registration && (!id(registration) || !sensor)) ||
    (form.kind && !(form.kind in qualityEventNames))
  )
    throw new Error('请核对探针、注册代次和时间：窗口须大于 0 且不超过 31 天，注册代次须同时指定探针。');
  return {
    start: start.toISOString(),
    end: end.toISOString(),
    page: String(page),
    ...(limit !== defaultPageSize ? { limit: String(limit) } : {}),
    ...(sensor ? { sensor_id: sensor } : {}),
    ...(registration ? { registration_id: registration } : {}),
    ...(form.kind ? { kind: form.kind } : {}),
  };
}

// 历史区间保留纳秒边界；总数与原生累计值不经过浮点转换。
export function readQualityPage(value: unknown, q: QualityQuery, tenant: string): QualityPage {
  const fail = () => {
    throw new Error('质量事件回执不完整或与查询范围不一致，本次未交付结果。');
  };
  const start = instant(q.start),
    end = instant(q.end),
    page = Number(q.page),
    limit = Number(q.limit ?? defaultPageSize);
  if (
    !id(tenant) ||
    start === null ||
    end === null ||
    end <= start ||
    end - start > 2678400000000000n ||
    !Number.isInteger(page) ||
    page < 1 ||
    !pageSizeOptions.some(size => size === limit) ||
    page > 10000 / limit ||
    !object(value) ||
    !Array.isArray(value.items) ||
    value.items.length > limit ||
    typeof value.total !== 'string' ||
    !/^(0|[1-9][0-9]{0,18})$/.test(value.total) ||
    BigInt(value.total) > 9223372036854775807n ||
    value.page !== page ||
    value.page_size !== limit
  )
    return fail();
  const seen = new Set<string>();
  for (const row of value.items) {
    if (
      !object(row) ||
      row.schema_version !== 1 ||
      !digest(row.id) ||
      seen.has(row.id) ||
      row.tenant_id !== tenant ||
      !id(row.sensor_id) ||
      !id(row.sensor_registration_id) ||
      (q.sensor_id && row.sensor_id !== q.sensor_id) ||
      (q.registration_id && row.sensor_registration_id !== q.registration_id) ||
      typeof row.created_at !== 'string' ||
      !object(row.signal) ||
      typeof row.signal.kind !== 'string' ||
      !Object.hasOwn(qualityEventNames, row.signal.kind) ||
      (q.kind && row.signal.kind !== q.kind) ||
      !digest(row.signal.fingerprint) ||
      !Array.isArray(row.signal.reasons) ||
      row.signal.reasons.length < 1 ||
      row.signal.reasons.length > Object.keys(qualityCounters).length ||
      (row.signal.reminder !== undefined && typeof row.signal.reminder !== 'boolean')
    )
      return fail();
    const created = instant(row.created_at),
      report =
        object(row.report) && typeof row.report.config_sha256 === 'string'
          ? readQuality(row.report, row.report.config_sha256)
          : null,
      signal = row.signal;
    if (created === null || created < start || created >= end) return fail();
    if (signal.kind === 'site_input') {
      const observation = row.site_observation;
      if (
        row.report !== undefined ||
        signal.prior_event_id !== undefined ||
        !validSiteObservation(observation, created)
      )
        return fail();
      const reasons = [...new Set(observation.issues.map(({ reason }) => reason))].sort();
      if (JSON.stringify(reasons) !== JSON.stringify(signal.reasons)) return fail();
      seen.add(row.id);
      continue;
    }
    if (
      row.site_observation !== undefined ||
      !report ||
      !report.sampled_at ||
      !report.received_at ||
      !report.engine_run_id ||
      !report.config_sha256
    )
      return fail();
    const reasons = signal.reasons as unknown[];
    if (reasons.some((key, index) => typeof key !== 'string' || (index > 0 && String(reasons[index - 1]) >= key)))
      return fail();
    if (signal.kind === 'interval_clear' || signal.kind === 'observation_resumed') {
      if (!digest(signal.prior_event_id) || signal.reminder === true || report.state !== 'observed') return fail();
      if (signal.kind === 'observation_resumed') {
        if (reasons.length !== 1 || reasons[0] !== 'continuous_interval') return fail();
      } else if (
        reasons.some(
          key =>
            !Object.hasOwn(qualityCounters, String(key)) ||
            !report.counters.some(c => c.key === key && c.kind === 'counter' && c.delta === '0'),
        )
      )
        return fail();
    } else {
      if (signal.prior_event_id !== undefined) return fail();
      if (signal.kind === 'uncertain') {
        if (
          !['counter_reset', 'sample_gap', 'stale', 'stopped'].includes(report.state) ||
          reasons.length !== 1 ||
          reasons[0] !== report.state
        )
          return fail();
      } else {
        const expected = [
          ...report.capture.reasons,
          ...report.inspection.reasons,
          ...report.alerting.reasons,
          ...report.policy.reasons,
        ].sort();
        const limited = [report.capture, report.inspection, report.alerting].some(f => f.state === 'limited');
        if (
          report.state !== 'observed' ||
          signal.kind !== (limited ? 'limitation' : 'policy') ||
          !expected.length ||
          JSON.stringify(expected) !== JSON.stringify(reasons)
        )
          return fail();
      }
    }
    seen.add(row.id);
  }
  const size = BigInt(limit),
    offset = BigInt(page - 1) * size,
    total = BigInt(value.total);
  if (
    (value.items.length > 0 && total < offset + BigInt(value.items.length)) ||
    value.items.length !== Number(total > offset ? (total - offset > size ? size : total - offset) : 0n)
  )
    return fail();
  for (let i = 1; i < value.items.length; i++) {
    const prior = value.items[i - 1] as QualityEvent,
      current = value.items[i] as QualityEvent;
    if (
      instant(prior.created_at)! < instant(current.created_at)! ||
      (instant(prior.created_at) === instant(current.created_at) && prior.id > current.id)
    )
      return fail();
  }
  return structuredClone(value) as unknown as QualityPage;
}

function validSiteObservation(value: unknown, created: bigint): value is SiteObservation {
  if (
    !object(value) ||
    (value.site !== undefined && (typeof value.site !== 'string' || [...value.site].length > 128)) ||
    typeof value.observed_at !== 'string' ||
    !Array.isArray(value.issues) ||
    value.issues.length < 1 ||
    value.issues.length > 32
  )
    return false;
  const at = instant(value.observed_at);
  if (at === null || at < created - 60_000_000_000n || at > created + 5_000_000_000n) return false;
  const ids = new Set<string>();
  for (const row of value.issues) {
    if (
      !object(row) ||
      typeof row.interface !== 'string' ||
      !/^[^/\\\s\x00]{1,64}$/u.test(row.interface) ||
      typeof row.reason !== 'string' ||
      !Object.hasOwn(siteInputReasons, row.reason)
    )
      return false;
    const key = `${row.interface}/${row.reason}`;
    if (ids.has(key)) return false;
    ids.add(key);
  }
  return true;
}
