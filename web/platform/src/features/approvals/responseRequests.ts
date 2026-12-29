import { isCount, isDateText, isID, isRecord } from '@starbeacon/shared/utils/validate.ts';
import type { StatusTone } from '@starbeacon/shared/terms.ts';
import { session } from '../../session';
import { mayApprove, validApprovers, type ApproverLevel } from './approvers';

export const requestStates = {
  pending: { label: '等待审批', tone: 'warning' },
  issued: { label: '已签发', tone: 'success' },
  rejected: { label: '已驳回', tone: 'neutral' },
  withdrawn: { label: '已撤回', tone: 'neutral' },
  expired: { label: '超时未审批', tone: 'neutral' },
} as const satisfies Record<string, { label: string; tone: StatusTone }>;
export interface ResponseRequest {
  id: string;
  sensor_id: string;
  sensor_name: string;
  kind: 'response.block' | 'response.isolate';
  intent: {
    connector_id: string;
    target_ip?: string;
    ttl_seconds?: number;
    reason: string;
    asset?: { asset_id: string; asset_revision: number };
  };
  approver_ids: ApproverLevel[];
  approvals: { actor_id: string; revision: number; at: string }[];
  created_by: string;
  created_at: string;
  confirm_until: string;
  state: keyof typeof requestStates;
  note: string;
  task_id: string;
  closed_at: string | null;
}
export const requestLocation = { path: '/ai/ai-ops', query: { view: 'requests' } };

// 提交封禁或隔离后，返回任务编号；需要审批时返回申请编号。
export function submissionKind(value: unknown): 'task' | 'request' | undefined {
  if (!isRecord(value) || typeof value.id !== 'string') return undefined;
  return /^(task|request)_[a-f0-9]{32}$/.exec(value.id)?.[1] as 'task' | 'request' | undefined;
}
function validRequest(v: unknown): v is ResponseRequest {
  return (
    isRecord(v) &&
    [v.id, v.sensor_id, v.created_by].every(isID) &&
    typeof v.sensor_name === 'string' &&
    (v.kind === 'response.block' || v.kind === 'response.isolate') &&
    isRecord(v.intent) &&
    isID(v.intent.connector_id) &&
    isCount(v.intent.ttl_seconds) &&
    typeof v.intent.reason === 'string' &&
    (v.kind === 'response.block'
      ? typeof v.intent.target_ip === 'string'
      : isRecord(v.intent.asset) && isID(v.intent.asset.asset_id)) &&
    Array.isArray(v.approver_ids) &&
    v.approver_ids.length >= 1 &&
    validApprovers(v.approver_ids, v.approver_ids.length) &&
    Array.isArray(v.approvals) &&
    v.approvals.length <= v.approver_ids.length &&
    v.approvals.every(a => isRecord(a) && isID(a.actor_id) && isDateText(a.at)) &&
    isDateText(v.created_at) &&
    isDateText(v.confirm_until) &&
    typeof v.state === 'string' &&
    Object.hasOwn(requestStates, v.state) &&
    typeof v.note === 'string' &&
    (v.state === 'issued' ? isID(v.task_id) : v.task_id === '')
  );
}
export async function readRequests(signal: AbortSignal): Promise<ResponseRequest[]> {
  const data = await session.api.request<unknown>('/response-requests', { signal });
  if (!isRecord(data) || !Array.isArray(data.items) || !data.items.every(validRequest))
    throw new Error('处置申请未完整返回。');
  return data.items;
}
export type RequestDecision = 'approve' | 'reject' | 'withdraw';
export async function decideRequest(
  item: ResponseRequest,
  decision: RequestDecision,
  reason: string,
  signal: AbortSignal,
): Promise<ResponseRequest> {
  const result = await session.api.request<unknown>('/response-requests/' + encodeURIComponent(item.id) + '/decision', {
    method: 'POST',
    body: { decision, reason },
    signal,
  });
  if (!validRequest(result) || result.id !== item.id) throw new Error('审批回执不完整，请刷新后核对。');
  return result;
}
export function canDecide(item: ResponseRequest, actor?: string) {
  return (
    item.state === 'pending' &&
    item.created_by !== actor &&
    mayApprove(
      item.approver_ids,
      item.approvals.map(v => v.actor_id),
      actor,
    )
  );
}
export function requestTarget(item: ResponseRequest) {
  return item.kind === 'response.block' ? (item.intent.target_ip ?? '') : (item.intent.asset?.asset_id ?? '');
}
