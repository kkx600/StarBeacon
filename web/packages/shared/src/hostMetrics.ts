import type { CaptureConfig } from './types';

// 速率单位为比特每秒和包每秒，均为采样区间平均值；峰值取区间内最高的接收速率。
export interface InterfaceRate {
  name: string;
  rx_bps: number;
  tx_bps: number;
  rx_pps: number;
  tx_pps: number;
  rx_drop_pps: number;
  rx_peak_bps: number;
}
export interface HostProcess {
  cpu_percent: number;
  memory_bytes: number;
}
export interface HostSample {
  at: string;
  seconds: number;
  cpu_percent: number;
  cores: number;
  load1: number;
  memory_used: number;
  memory_total: number;
  disk_used: number;
  disk_total: number;
  agent?: HostProcess;
  engine?: HostProcess;
  interfaces: InterfaceRate[];
}
export interface HostTrend {
  step_seconds: number;
  items: HostSample[];
}

const amount = (value: unknown): value is number => typeof value === 'number' && Number.isFinite(value) && value >= 0;
const rateFields = ['rx_bps', 'tx_bps', 'rx_pps', 'tx_pps', 'rx_drop_pps', 'rx_peak_bps'] as const;

export function validHostSample(value: unknown): value is HostSample {
  if (!value || typeof value !== 'object') return false;
  const v = value as HostSample;
  return (
    typeof v.at === 'string' &&
    Number.isFinite(Date.parse(v.at)) &&
    [v.cpu_percent, v.cores, v.load1, v.memory_used, v.memory_total, v.disk_used, v.disk_total].every(amount) &&
    [v.agent, v.engine].every(p => p === undefined || (amount(p?.cpu_percent) && amount(p.memory_bytes))) &&
    Array.isArray(v.interfaces) &&
    v.interfaces.every(row => typeof row?.name === 'string' && rateFields.every(key => amount(row[key])))
  );
}

export function validHostTrend(value: unknown): value is HostTrend {
  if (!value || typeof value !== 'object') return false;
  const v = value as HostTrend;
  return (
    Number.isInteger(v.step_seconds) &&
    v.step_seconds > 0 &&
    Array.isArray(v.items) &&
    v.items.every(validHostSample) &&
    v.items.every((row, i) => i === 0 || Date.parse(row.at) > Date.parse(v.items[i - 1]!.at))
  );
}

// 镜像流量只统计实际生效的采集网卡；配置尚未生效时没有可统计的对象。
export const mirrorInterfaces = (capture?: Partial<CaptureConfig> | null): string[] =>
  capture?.applied_settings?.interfaces ?? [];

export function interfaceTotal(sample: HostSample | undefined, names: readonly string[]): InterfaceRate | null {
  const rows = sample?.interfaces.filter(row => names.includes(row.name)) ?? [];
  if (!rows.length) return null;
  const total: InterfaceRate = { ...rows[0]!, name: rows.map(row => row.name).join('、') };
  for (const row of rows.slice(1)) for (const key of rateFields) total[key] += row[key];
  return total;
}

export const ratio = (used: number, total: number) => (total > 0 ? (100 * used) / total : 0);
