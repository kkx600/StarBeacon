import { isCount, isDateText, isID, isRecord } from '@starbeacon/shared/utils/validate.ts';

export interface ManagedPlugin {
  id: string;
  test_address?: string;
  test_host?: string;
  script?: unknown;
  isolation?: { allowed_hosts: string[]; protected_hosts: string[] };
}
export interface DeviceSpec {
  id: string;
  device_id: string;
  device_version: string;
  origin: string;
  ca: string;
  allowed_targets: string[];
  protected_targets: string[];
  max_ttl_seconds: number;
  plugin?: ManagedPlugin;
}
export const executorStates = {
  ready: { value: '可以执行', tone: 'success' },
  pending: { value: '等待同步', tone: 'info' },
  unavailable: { value: '连不上设备', tone: 'danger' },
  plugin_missing: { value: '没有下发插件', tone: 'warning' },
  unsupported: { value: '不支持集中配置', tone: 'warning' },
  offline: { value: '离线', tone: 'neutral' },
  disabled: { value: '已停用', tone: 'neutral' },
} as const;
export interface DeviceExecutor {
  sensor_id: string;
  sensor_name: string;
  state: keyof typeof executorStates;
  error: string;
  active: boolean;
}
export interface ManagedDevice {
  id: string;
  revision: number;
  name: string;
  device: DeviceSpec;
  secret_names: string[];
  executors: DeviceExecutor[];
  active_sensor: string;
  active_since: string;
  switch_reason: string;
  updated_at: string;
}
export interface DeviceChange {
  expected_revision: number;
  name: string;
  device: DeviceSpec;
  secrets: Record<string, string>;
  executors: string[];
}
const texts = (v: unknown): v is string[] => Array.isArray(v) && v.every(item => typeof item === 'string');
export function validManagedDevice(v: unknown): v is ManagedDevice {
  if (!isRecord(v) || !isRecord(v.device)) return false;
  const d = v.device;
  return (
    isID(v.id) &&
    d.id === v.id &&
    isCount(v.revision) &&
    typeof v.name === 'string' &&
    isID(d.device_id) &&
    [d.device_version, d.origin, d.ca, v.switch_reason].every(item => typeof item === 'string') &&
    texts(d.allowed_targets) &&
    texts(d.protected_targets) &&
    isCount(d.max_ttl_seconds) &&
    (d.plugin === undefined || (isRecord(d.plugin) && isID(d.plugin.id))) &&
    texts(v.secret_names) &&
    isID(v.active_sensor) &&
    isDateText(v.active_since) &&
    isDateText(v.updated_at) &&
    Array.isArray(v.executors) &&
    v.executors.every(
      e =>
        isRecord(e) &&
        isID(e.sensor_id) &&
        typeof e.sensor_name === 'string' &&
        Object.hasOwn(executorStates, String(e.state)) &&
        typeof e.error === 'string' &&
        typeof e.active === 'boolean',
    )
  );
}
export const activeExecutor = (item: ManagedDevice) => item.executors.find(e => e.active);
// 可以换过去的采集器：当前没有在执行，并且已经能连上设备。
export const standbys = (item: ManagedDevice) => item.executors.filter(e => !e.active && e.state === 'ready');
export const lines = (text: string) =>
  text
    .split('\n')
    .map(line => line.trim())
    .filter(Boolean);
