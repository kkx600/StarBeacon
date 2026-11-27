export interface ResponseConnector {
  connector_id: string;
  device_id: string;
  version: string;
  config_sha256: string;
  status: 'unverified' | 'unavailable' | 'ready';
  observed_at: string;
  max_ttl_seconds: number;
  capabilities?: ('block' | 'isolate')[];
}
export type LeaseFollowUp = 'response.read' | 'response.revoke' | 'response.isolation.read' | 'response.release';
export interface ResponseAsset {
  asset_id: string;
  asset_revision: number;
}
export interface ResponseHost extends ResponseAsset {
  host_id: string;
  addresses: string[];
}
export interface ResponseAction {
  schema_version: 'response.action.v1';
  connector_id: string;
  config_sha256: string;
  device_id: string;
  lease_id: string;
  owner_sha256: string;
  target_ip?: string;
  requested_at: string;
  expires_at: string;
  reason: string;
  host?: ResponseHost;
}
export const createsResponseLease = (kind: string) => kind === 'response.block' || kind === 'response.isolate';
export const isolationTask = (kind: string) =>
  ['response.isolate', 'response.isolation.read', 'response.release'].includes(kind);
export const checksResponseLease = (kind: LeaseFollowUp) =>
  kind === 'response.read' || kind === 'response.isolation.read';
const identifier = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const object = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
export function validResponseAsset(v: unknown): v is ResponseAsset {
  return (
    object(v) &&
    typeof v.asset_id === 'string' &&
    identifier.test(v.asset_id) &&
    Number.isSafeInteger(v.asset_revision) &&
    Number(v.asset_revision) > 0
  );
}
export function validResponseHost(v: unknown): v is ResponseHost {
  return (
    object(v) &&
    validResponseAsset(v) &&
    Object.keys(v).length === 4 &&
    typeof v.host_id === 'string' &&
    identifier.test(v.host_id) &&
    Array.isArray(v.addresses) &&
    v.addresses.length >= 1 &&
    v.addresses.length <= 32 &&
    v.addresses.every(
      (ip, i, ips) =>
        typeof ip === 'string' && /^[0-9a-f:.]+$/.test(ip) && ip.length <= 45 && (i === 0 || ips[i - 1] < ip),
    )
  );
}
export function supportsConnector(value: ResponseConnector, action: 'block' | 'isolate') {
  return value.capabilities === undefined ? action === 'block' : value.capabilities.includes(action);
}
export function validConnectorCapabilities(v: unknown) {
  return (
    v === undefined ||
    (Array.isArray(v) &&
      ((v.length === 1 && (v[0] === 'block' || v[0] === 'isolate')) ||
        (v.length === 2 && v[0] === 'block' && v[1] === 'isolate')))
  );
}
export const connectorStates = { ready: '已验证', unverified: '待验证', unavailable: '设备异常' } as const;
export const responseStates: Record<string, string> = {
  active: '回读时有效',
  revoked: '回读时已解除',
  expired: '回读时已到期',
  unknown: '结果未知',
  pending: '待验证',
  ...connectorStates,
};
export function readyConnector(value: ResponseConnector, now = Date.now()) {
  const seen = Date.parse(value?.observed_at),
    id = /^[a-z0-9][a-z0-9_-]{0,63}$/;
  return (
    !!value &&
    id.test(value.connector_id) &&
    id.test(value.device_id) &&
    typeof value.version === 'string' &&
    value.version.length > 0 &&
    [...value.version].length <= 64 &&
    value.version === value.version.trim() &&
    !/[\u0000-\u001f\u007f]/.test(value.version) &&
    /^[a-f0-9]{64}$/.test(value.config_sha256) &&
    validConnectorCapabilities(value.capabilities) &&
    value.status === 'ready' &&
    Number.isFinite(seen) &&
    now - seen <= 35000 &&
    seen - now <= 30000 &&
    Number.isSafeInteger(value.max_ttl_seconds) &&
    value.max_ttl_seconds >= 30 &&
    value.max_ttl_seconds <= 3600
  );
}
