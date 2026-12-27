import { isCount, isDateText, isRecord } from '@starbeacon/shared/utils/validate.ts';

export interface MeterRank {
  id: string;
  name?: string;
  ip_bytes: string;
}

export interface MeterPoint {
  start: string;
  windows: number;
  ip_bytes: string;
}

export interface MeterPage {
  windows: number;
  limited_windows: number;
  unknown_drop_windows: number;
  drops: string;
  latest?: string;
  active_sessions: string;
  new_sessions: string;
  ip_bytes: string;
  step_seconds: number;
  series: MeterPoint[];
  products: MeterRank[];
  categories: MeterRank[];
  assets: MeterRank[];
  statuses: MeterRank[];
  network_domains: string[];
}

export interface MeteringDomain {
  network_domain: string;
  sensor_id: string;
  registration_id: string;
  interface: string;
  revision: number;
  effective_at: string;
  retention_days: number;
}

const decimal = (v: unknown) => typeof v === 'string' && /^\d{1,20}$/.test(v);

export function validMeterPage(value: unknown): value is MeterPage {
  return (
    isRecord(value) &&
    [value.windows, value.limited_windows, value.unknown_drop_windows].every(isCount) &&
    [value.drops, value.active_sessions, value.new_sessions, value.ip_bytes].every(decimal) &&
    (value.latest === undefined || isDateText(value.latest)) &&
    [5, 60, 300, 3600, 86400].includes(value.step_seconds as number) &&
    Array.isArray(value.series) &&
    value.series.length <= 289 &&
    value.series.every(p => isRecord(p) && isDateText(p.start) && isCount(p.windows) && decimal(p.ip_bytes)) &&
    [value.products, value.categories, value.assets, value.statuses].every(
      rows =>
        Array.isArray(rows) &&
        rows.length <= 50 &&
        rows.every(
          row =>
            isRecord(row) &&
            typeof row.id === 'string' &&
            (row.name === undefined || typeof row.name === 'string') &&
            decimal(row.ip_bytes),
        ),
    ) &&
    Array.isArray(value.network_domains) &&
    value.network_domains.every(domain => typeof domain === 'string')
  );
}

export function validMeteringDomain(value: unknown): value is MeteringDomain {
  return (
    isRecord(value) &&
    typeof value.network_domain === 'string' &&
    !!value.network_domain &&
    [value.sensor_id, value.registration_id, value.interface].every(v => typeof v === 'string') &&
    isCount(value.revision) &&
    Number(value.revision) > 0 &&
    isDateText(value.effective_at) &&
    isCount(value.retention_days)
  );
}
