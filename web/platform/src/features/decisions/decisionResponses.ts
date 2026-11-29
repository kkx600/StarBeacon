import type { Sensor } from '@starbeacon/shared/types.ts';
import {
  readyConnector,
  supportsConnector,
  validResponseAsset,
  type ResponseAsset,
} from '@starbeacon/shared/response.ts';
import { goJSONDigest } from '@starbeacon/shared/utils/goJSONDigest.ts';
import {
  decisionConfirmationWindowMs,
  policyID,
  isResponseChannel,
  validResponseChannel,
  orderedResponseChannel,
  type ResponseChannelAction,
  type ResponseChannelRecord,
} from './decisionPolicies';
import { validEvaluation, type EvaluationRecord } from './decisionEvaluations';
import type { ContinuousRecord } from './continuousDecisions';
import { orderedIsolation, sameIsolation, validIsolationBinding, type IsolationBinding } from './isolation';

export interface DecisionResponseRequest {
  evaluation_sha256: string;
  sensor_id: string;
  registration_id: string;
  connector_id: string;
  config_sha256: string;
  ttl_seconds: number;
  reason: string;
  confirmed: true;
  asset?: ResponseAsset;
  channel?: ResponseChannelAction;
}
export interface DecisionResponseRecord {
  schema_version: 'decision-response.v1';
  tenant_id: string;
  id: string;
  created_by: string;
  created_at: string;
  expires_at: string;
  evaluation_id: string;
  evaluation_sha256: string;
  policy_id: string;
  policy_revision: number;
  definition_sha256: string;
  triage_id: string;
  evidence_sha256: string;
  target_ip: string;
  request: DecisionResponseRequest;
  task_id: string;
  sha256: string;
  isolation?: IsolationBinding;
  channel?: ResponseChannelRecord;
}
const object = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const digest = (v: unknown) => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const date = (v: unknown) => typeof v === 'string' && Number.isFinite(Date.parse(v));
export function eligibleDecisionResponse(e: EvaluationRecord, now = Date.now(), plan?: ContinuousRecord) {
  const evaluated = Date.parse(e.result.evaluated_at);
  const permitted = plan
    ? plan.state === 'awaiting_confirmation' &&
      plan.evaluation_id === e.id &&
      plan.evaluation_sha256 === e.sha256 &&
      Date.parse(plan.plan?.confirm_until ?? plan.expires_at) > now
    : e.policy.definition.mode === 'approval' && e.policy.definition.automation_level !== 'observe';
  return (
    permitted &&
    e.result.status === 'matched' &&
    e.result.candidate_action === e.policy.definition.candidate_action &&
    ((isResponseChannel(e.result.candidate_action) && e.result.target_ip === '') ||
      (e.result.candidate_action === 'block_source' && !!e.result.target_ip) ||
      (e.result.candidate_action === 'isolate_host' &&
        validIsolationBinding(e.isolation) &&
        (!plan || sameIsolation(e.isolation, plan.plan?.isolation)))) &&
    Date.parse(e.expires_at) > now &&
    evaluated <= now &&
    (plan !== undefined || evaluated + decisionConfirmationWindowMs > now)
  );
}
export function eligibleResponseSensor(s: Sensor, now = Date.now(), action: 'block' | 'isolate' = 'block') {
  const seen = Date.parse(s.last_seen ?? '');
  const kinds =
    action === 'block' ? ['response.block'] : ['response.isolate', 'response.isolation.read', 'response.release'];
  return (
    s.active &&
    s.status === 'online' &&
    policyID(s.registration_id) &&
    Number.isFinite(seen) &&
    now - seen <= 35000 &&
    seen - now <= 30000 &&
    kinds.every(kind => s.health.task_capabilities?.includes(kind)) &&
    (s.health.response_connectors ?? []).some(v => readyConnector(v, now) && supportsConnector(v, action))
  );
}
export function validResponseRequest(v: unknown): v is DecisionResponseRequest {
  if (!object(v)) return false;
  const asset = Object.hasOwn(v, 'asset'),
    channel = Object.hasOwn(v, 'channel');
  return (
    Object.keys(v).length === 8 + Number(asset) + Number(channel) &&
    (!asset || (validResponseAsset(v.asset) && Object.keys(v.asset).length === 2)) &&
    digest(v.evaluation_sha256) &&
    (channel
      ? isResponseChannel(v.channel) &&
        !asset &&
        v.sensor_id === '' &&
        v.registration_id === '' &&
        v.connector_id === '' &&
        v.config_sha256 === '' &&
        v.ttl_seconds === 0
      : policyID(v.sensor_id) &&
        policyID(v.registration_id) &&
        policyID(v.connector_id) &&
        digest(v.config_sha256) &&
        Number.isSafeInteger(v.ttl_seconds) &&
        Number(v.ttl_seconds) >= 30 &&
        Number(v.ttl_seconds) <= 3600) &&
    typeof v.reason === 'string' &&
    v.reason.trim() === v.reason &&
    v.reason.length > 0 &&
    [...v.reason].length <= 500 &&
    !/\p{Cc}/u.test(v.reason) &&
    v.confirmed === true
  );
}
function orderedResponseRequest(r: DecisionResponseRequest): DecisionResponseRequest {
  return {
    evaluation_sha256: r.evaluation_sha256,
    sensor_id: r.sensor_id,
    registration_id: r.registration_id,
    connector_id: r.connector_id,
    config_sha256: r.config_sha256,
    ttl_seconds: r.ttl_seconds,
    reason: r.reason,
    confirmed: true,
    ...(r.asset ? { asset: { asset_id: r.asset.asset_id, asset_revision: r.asset.asset_revision } } : {}),
    ...(r.channel ? { channel: r.channel } : {}),
  };
}
export function orderedDecisionResponse(r: DecisionResponseRecord): DecisionResponseRecord {
  return {
    schema_version: r.schema_version,
    tenant_id: r.tenant_id,
    id: r.id,
    created_by: r.created_by,
    created_at: r.created_at,
    expires_at: r.expires_at,
    evaluation_id: r.evaluation_id,
    evaluation_sha256: r.evaluation_sha256,
    policy_id: r.policy_id,
    policy_revision: r.policy_revision,
    definition_sha256: r.definition_sha256,
    triage_id: r.triage_id,
    evidence_sha256: r.evidence_sha256,
    target_ip: r.target_ip,
    request: orderedResponseRequest(r.request),
    task_id: r.task_id,
    sha256: '',
    ...(r.isolation ? { isolation: orderedIsolation(r.isolation) } : {}),
    ...(r.channel ? { channel: orderedResponseChannel(r.channel) } : {}),
  };
}
export interface ApprovalProgress {
  evaluation_sha256: string;
  required: number;
  request?: DecisionResponseRequest;
  approvals: { actor_id: string; created_at: string }[];
  revoked: boolean;
}
export function validResponseApprovals(v: unknown, record: EvaluationRecord): v is ApprovalProgress {
  return (
    object(v) &&
    v.evaluation_sha256 === record.sha256 &&
    v.required === (record.policy.definition.approval_count ?? 1) &&
    Array.isArray(v.approvals) &&
    v.approvals.length <= Number(v.required) &&
    v.approvals.every(
      a =>
        object(a) &&
        policyID(a.actor_id) &&
        typeof a.created_at === 'string' &&
        Number.isFinite(Date.parse(a.created_at)),
    ) &&
    new Set(v.approvals.map(a => a.actor_id)).size === v.approvals.length &&
    (v.approvals.length
      ? validResponseRequest(v.request) && v.request.evaluation_sha256 === record.sha256
      : v.request === undefined) &&
    typeof v.revoked === 'boolean'
  );
}

export async function validDecisionResponse(
  v: unknown,
  e: EvaluationRecord,
  tenant: string,
  owner?: string,
  request?: DecisionResponseRequest,
): Promise<boolean> {
  const action = e.result.candidate_action;
  if (
    !object(v) ||
    Object.keys(v).length !== 17 + Number(Object.hasOwn(v, 'isolation')) + Number(Object.hasOwn(v, 'channel')) ||
    !(await validEvaluation(e, tenant)) ||
    v.schema_version !== 'decision-response.v1' ||
    v.tenant_id !== tenant ||
    !policyID(v.created_by) ||
    (owner !== undefined && v.created_by !== owner) ||
    !policyID(v.id) ||
    !/^decision_response_[a-f0-9]{32}$/.test(String(v.id)) ||
    !date(v.created_at) ||
    !date(v.expires_at) ||
    Date.parse(String(v.created_at)) < Date.parse(e.result.evaluated_at) ||
    Date.parse(String(v.expires_at)) <= Date.parse(String(v.created_at)) ||
    v.evaluation_id !== e.id ||
    v.evaluation_sha256 !== e.sha256 ||
    v.policy_id !== e.policy.id ||
    v.policy_revision !== e.policy.revision ||
    v.definition_sha256 !== e.policy.definition_sha256 ||
    v.triage_id !== e.result.triage_id ||
    v.evidence_sha256 !== e.result.evidence_sha256 ||
    e.result.status !== 'matched' ||
    (!isResponseChannel(action) && !['block_source', 'isolate_host'].includes(action)) ||
    v.target_ip !== e.result.target_ip ||
    !validResponseRequest(v.request) ||
    v.request.evaluation_sha256 !== e.sha256 ||
    (isResponseChannel(action)
      ? !validResponseChannel(v.channel) ||
        v.channel.action !== action ||
        v.request.channel !== action ||
        v.task_id !== '' ||
        v.target_ip !== ''
      : Object.hasOwn(v, 'channel') || !!v.request.channel || !/^task_[a-f0-9]{32}$/.test(String(v.task_id))) ||
    !digest(v.sha256)
  )
    return false;
  if (action === 'isolate_host') {
    if (
      !validIsolationBinding(v.isolation) ||
      !sameIsolation(v.isolation, e.isolation) ||
      !v.request.asset ||
      v.request.asset.asset_id !== v.isolation.asset_id ||
      v.request.asset.asset_revision !== v.isolation.asset_revision ||
      v.request.sensor_id !== v.isolation.sensor_id ||
      v.request.registration_id !== v.isolation.registration_id ||
      v.request.connector_id !== v.isolation.connector_id ||
      v.request.config_sha256 !== v.isolation.config_sha256
    )
      return false;
  } else if (Object.hasOwn(v, 'isolation') || v.request.asset) return false;
  if (request && JSON.stringify(orderedResponseRequest(request)) !== JSON.stringify(orderedResponseRequest(v.request)))
    return false;
  return (await goJSONDigest(orderedDecisionResponse(v as unknown as DecisionResponseRecord))) === v.sha256;
}
