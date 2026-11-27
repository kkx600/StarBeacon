import type { ApiClient } from '@starbeacon/shared/api.ts';
import {
  emptyDeviceQuery,
  readDevicePage,
  usableDevice,
  type ResponseDevice,
} from '@starbeacon/shared/responseDevices.ts';
import type { EDRBinding } from './inventory';

export const edrDeviceKey = (v: Pick<EDRBinding, 'sensor_id' | 'connector_id'>) => `${v.sensor_id}/${v.connector_id}`;

export async function readEDRDevices(api: ApiClient, signal: AbortSignal, binding?: EDRBinding) {
  const items: ResponseDevice[] = [];
  const query = {
    ...emptyDeviceQuery(),
    sensor_id: binding?.sensor_id ?? '',
    device_id: binding?.device_id ?? '',
    status: 'ready',
    limit: 100,
  };
  for (let page = 0; page < 10; page++) {
    const path =
      '/response-connectors?' + new URLSearchParams(Object.entries(query).map(([key, value]) => [key, String(value)]));
    const result = await readDevicePage(await api.request(path, { signal }), query);
    items.push(...result.items.filter(v => usableDevice(v, Date.now(), 'isolate')));
    if (!result.next_cursor) return items;
    query.cursor = result.next_cursor;
  }
  throw new Error('联动设备目录超出选择范围，请按设备核对绑定。');
}

export function matchesEDRDevice(row: ResponseDevice, binding: EDRBinding) {
  return (
    row.sensor_id === binding.sensor_id &&
    row.registration_id === binding.registration_id &&
    row.connector_id === binding.connector_id &&
    row.device_id === binding.device_id &&
    row.config_sha256 === binding.config_sha256
  );
}
