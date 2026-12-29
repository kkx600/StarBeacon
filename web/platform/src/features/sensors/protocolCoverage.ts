import { hasFields, isCount, isDateText, isID, isRecord } from '@starbeacon/shared/utils/validate.ts';
import { protocolStatus, type ProtocolStatus } from '@starbeacon/shared/protocols.ts';

export type StatusCounts = Partial<Record<ProtocolStatus, number>>;
export interface CoverageRow {
  protocol: string;
  name: string;
  recognition: StatusCounts;
  transactions: StatusCounts;
  online_rules: StatusCounts;
  verified: number;
  missing: number;
}
export interface CoverageSensor {
  id: string;
  name: string;
  site?: string;
  engine_version?: string;
  code?: string;
  recognition?: ProtocolStatus;
  transactions?: ProtocolStatus;
  online_rules?: ProtocolStatus;
  verified?: boolean;
}
export interface ProtocolCoverage {
  observed_at: string;
  sensors: number;
  observed: number;
  unobserved: CoverageSensor[];
  versions: { version: string; sensors: number }[];
  protocols: CoverageRow[];
  members?: CoverageSensor[];
}

const isStatus = (value: unknown): value is ProtocolStatus =>
  typeof value === 'string' && Object.hasOwn(protocolStatus, value);
const validCounts = (value: unknown): value is StatusCounts =>
  isRecord(value) && Object.entries(value).every(([status, count]) => isStatus(status) && isCount(count));
const validSensor = (value: unknown): value is CoverageSensor =>
  isRecord(value) &&
  isID(value.id) &&
  typeof value.name === 'string' &&
  ['recognition', 'transactions', 'online_rules'].every(key => value[key] === undefined || isStatus(value[key]));

export function validProtocolCoverage(value: unknown): value is ProtocolCoverage {
  return (
    hasFields(value, ['observed_at', 'sensors', 'observed', 'unobserved', 'versions', 'protocols']) &&
    isDateText(value.observed_at) &&
    isCount(value.sensors) &&
    isCount(value.observed) &&
    value.observed <= value.sensors &&
    Array.isArray(value.unobserved) &&
    value.unobserved.every(validSensor) &&
    Array.isArray(value.versions) &&
    value.versions.every(row => isRecord(row) && typeof row.version === 'string' && isCount(row.sensors)) &&
    Array.isArray(value.protocols) &&
    value.protocols.every(
      row =>
        isRecord(row) &&
        typeof row.protocol === 'string' &&
        typeof row.name === 'string' &&
        validCounts(row.recognition) &&
        validCounts(row.transactions) &&
        validCounts(row.online_rules) &&
        isCount(row.verified) &&
        isCount(row.missing),
    ) &&
    (value.members === undefined || (Array.isArray(value.members) && value.members.every(validSensor)))
  );
}

// 只有这些状态表示引擎会处理该协议。
const working: readonly ProtocolStatus[] = ['configured', 'native_listed'];
export const enabledCount = (counts: StatusCounts) => working.reduce((sum, status) => sum + (counts[status] ?? 0), 0);
// 有的探针启用、有的没有启用，说明各站点配置不一致。
export const inconsistent = (row: CoverageRow, observed: number) =>
  [row.recognition, row.transactions].some(counts => {
    const enabled = enabledCount(counts);
    return enabled > 0 && enabled < observed;
  });
export function countText(counts: StatusCounts, missing: number) {
  const parts = Object.entries(counts)
    .filter(([, count]) => count)
    .map(([status, count]) => `${protocolStatus[status as ProtocolStatus]} ${count} 台`);
  return [...parts, ...(missing ? [`引擎没有这个协议 ${missing} 台`] : [])].join('，');
}
export const sensorEnabled = (sensor: CoverageSensor) =>
  !!sensor.recognition &&
  working.includes(sensor.recognition) &&
  (!sensor.transactions || working.includes(sensor.transactions));
