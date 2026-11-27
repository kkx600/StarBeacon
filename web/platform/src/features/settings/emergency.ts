import { session } from '../../session';
import { record } from '../decisions/automation';
import { policyID } from '../decisions/decisionPolicies';

export const emergencyLocation = { path: '/system/settings', query: { section: 'emergency' } };
const path = '/decision-automation/emergency';

export interface Emergency {
  id: string;
  revoke_active: boolean;
  started_at: string;
  resumed_at: string | null;
}

export const revocationStates = {
  queued: { label: '排队中', tone: 'neutral' },
  issued: { label: '处理中', tone: 'info' },
  failed: { label: '失败', tone: 'danger' },
  unknown: { label: '结果未知', tone: 'warning' },
  revoked: { label: '已撤销', tone: 'neutral' },
  expired: { label: '已过期', tone: 'neutral' },
} as const;

export interface EmergencyRevocation {
  original_task_id: string;
  sensor_id: string;
  source_kind: 'response.block' | 'response.isolate' | 'gateway.block_flow';
  lease_until: string;
  task_id: string;
  state: keyof typeof revocationStates;
  code: string;
  verified_at: string | null;
}

export interface EmergencyPage {
  emergency: Emergency | null;
  items: EmergencyRevocation[];
  next_cursor: string;
}

const time = (value: unknown): value is string => typeof value === 'string' && Number.isFinite(Date.parse(value));
const timedSignal = (signal: AbortSignal) => AbortSignal.any([signal, AbortSignal.timeout(30_000)]);

function validEmergency(value: unknown): value is Emergency {
  return (
    record(value) &&
    Object.keys(value).length === 4 &&
    policyID(value.id) &&
    typeof value.revoke_active === 'boolean' &&
    time(value.started_at) &&
    (value.resumed_at === null ||
      (time(value.resumed_at) && Date.parse(value.resumed_at) >= Date.parse(value.started_at)))
  );
}

function validRevocation(value: unknown): value is EmergencyRevocation {
  if (
    !record(value) ||
    Object.keys(value).length !== 8 ||
    !policyID(value.original_task_id) ||
    !policyID(value.sensor_id) ||
    (value.source_kind !== 'response.block' &&
      value.source_kind !== 'response.isolate' &&
      value.source_kind !== 'gateway.block_flow') ||
    !time(value.lease_until) ||
    (value.task_id !== '' && !policyID(value.task_id)) ||
    typeof value.state !== 'string' ||
    !Object.hasOwn(revocationStates, value.state) ||
    typeof value.code !== 'string' ||
    value.code.length > 80
  )
    return false;
  return value.state === 'revoked' || value.state === 'expired' ? time(value.verified_at) : value.verified_at === null;
}

export async function readEmergency(
  id: string,
  cursor: string,
  limit: number,
  signal: AbortSignal,
): Promise<EmergencyPage> {
  const query = new URLSearchParams({ limit: String(limit) });
  if (id) query.set('id', id);
  if (cursor) query.set('cursor', cursor);
  const data = await session.api.request<unknown>(path + '?' + query, { signal: timedSignal(signal) });
  const items = record(data) ? data.items : undefined;
  if (
    !record(data) ||
    Object.keys(data).length !== 3 ||
    !(data.emergency === null || validEmergency(data.emergency)) ||
    !Array.isArray(items) ||
    items.length > limit ||
    !items.every(validRevocation) ||
    (data.next_cursor !== '' && !policyID(data.next_cursor)) ||
    (!!id && data.emergency?.id !== id) ||
    ((!data.emergency || !data.emergency.revoke_active) && (items.length !== 0 || data.next_cursor !== '')) ||
    (data.next_cursor !== '' && data.next_cursor !== items.at(-1)?.original_task_id) ||
    items.some((item, index) => item.original_task_id <= (items[index - 1]?.original_task_id ?? cursor))
  )
    throw new Error('应急控制记录未完整返回，请刷新核对。');
  return { emergency: data.emergency, items, next_cursor: data.next_cursor };
}

export async function stopEmergency(revoke: boolean, key: string, signal: AbortSignal) {
  const data = await session.api.request<unknown>(path, {
    method: 'POST',
    body: { revoke_active: revoke },
    headers: { 'Idempotency-Key': key },
    signal: timedSignal(signal),
  });
  if (!validEmergency(data) || data.revoke_active !== revoke) throw new Error('应急停止回执待核对，请保留原请求。');
  return data;
}

export async function resumeEmergency(id: string, signal: AbortSignal) {
  const data = await session.api.request<unknown>(path + '/' + encodeURIComponent(id) + '/resume', {
    method: 'POST',
    signal: timedSignal(signal),
  });
  if (!validEmergency(data) || data.id !== id || !data.resumed_at) throw new Error('恢复回执待核对，请刷新后重试。');
  return data;
}
