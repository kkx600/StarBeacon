import type { StatusTerm } from './terms';

export interface SensorThresholds {
  cpu: number;
  memory: number;
  disk: number;
  drop: number;
  heartbeat: number;
}

export const defaultSensorThresholds: SensorThresholds = { cpu: 80, memory: 85, disk: 85, drop: 0.1, heartbeat: 180 };

export const sensorThresholdFields = [
  { key: 'cpu', label: 'CPU 使用率', suffix: '%', min: 1, max: 100, step: 1 },
  { key: 'memory', label: '内存使用率', suffix: '%', min: 1, max: 100, step: 1 },
  { key: 'disk', label: '磁盘使用率', suffix: '%', min: 1, max: 100, step: 1 },
  { key: 'drop', label: '丢包率', suffix: '%', min: 0.01, max: 100, step: 0.01 },
  { key: 'heartbeat', label: '心跳超时', suffix: '秒', min: 30, max: 3600, step: 30 },
] as const satisfies readonly {
  key: keyof SensorThresholds;
  label: string;
  suffix: string;
  min: number;
  max: number;
  step: number;
}[];

export const sensorHealthLabels = {
  no_data: '无数据',
  partial: '指标不全',
  normal: '正常',
  capture_blocked: '采集受阻',
  disk_high: '磁盘空间不足',
  cpu_high: 'CPU 占用高',
  memory_high: '内存占用高',
  drop_high: '丢包率高',
} as const satisfies Record<string, StatusTerm>;

export interface SensorHealthSummary {
  state: keyof typeof sensorHealthLabels;
  drop_percent: number | null;
}

export function validSensorHealth(value: unknown): value is SensorHealthSummary {
  if (!value || typeof value !== 'object') return false;
  const { state, drop_percent: drop } = value as Partial<SensorHealthSummary>;
  return (
    typeof state === 'string' &&
    Object.hasOwn(sensorHealthLabels, state) &&
    (drop === null || (typeof drop === 'number' && drop >= 0 && drop <= 100))
  );
}

export interface SensorHealthSettings extends SensorThresholds {
  revision: number;
}

export const maxSensorHealthRevision = 1_000_000;

export function validSensorThresholds(
  value: Partial<Record<keyof SensorThresholds, unknown>>,
): value is SensorThresholds {
  return sensorThresholdFields.every(({ key, min, max }) => {
    const v = value[key];
    return (
      typeof v === 'number' &&
      v >= min &&
      v <= max &&
      (key === 'drop' ? v === Math.round(v * 100) / 100 : Number.isInteger(v))
    );
  });
}

export function validSensorHealthSettings(value: unknown): value is SensorHealthSettings {
  if (!value || typeof value !== 'object') return false;
  const settings = value as SensorHealthSettings;
  return (
    Number.isInteger(settings.revision) &&
    settings.revision >= 0 &&
    settings.revision <= maxSensorHealthRevision &&
    validSensorThresholds(settings)
  );
}
