import { validResponseAsset, type ResponseAsset } from '@starbeacon/shared/response.ts';
import type { EDRBinding } from '../inventory/inventory';

export type IsolationBinding = ResponseAsset & EDRBinding;
const id = /^[a-z0-9][a-z0-9_-]{0,63}$/;

export function validIsolationBinding(v: unknown): v is IsolationBinding {
  if (!validResponseAsset(v)) return false;
  const value = v as unknown as Record<string, unknown>;
  return (
    Object.keys(value).length === 9 &&
    value.protected === false &&
    ['sensor_id', 'registration_id', 'connector_id', 'device_id', 'host_id'].every(
      key => typeof value[key] === 'string' && id.test(value[key]),
    ) &&
    typeof value.config_sha256 === 'string' &&
    /^[a-f0-9]{64}$/.test(value.config_sha256)
  );
}

export function orderedIsolation(v: IsolationBinding): IsolationBinding {
  return {
    asset_id: v.asset_id,
    asset_revision: v.asset_revision,
    sensor_id: v.sensor_id,
    registration_id: v.registration_id,
    connector_id: v.connector_id,
    device_id: v.device_id,
    config_sha256: v.config_sha256,
    host_id: v.host_id,
    protected: v.protected,
  };
}

export function sameIsolation(a: unknown, b: unknown) {
  return (
    validIsolationBinding(a) &&
    validIsolationBinding(b) &&
    JSON.stringify(orderedIsolation(a)) === JSON.stringify(orderedIsolation(b))
  );
}
