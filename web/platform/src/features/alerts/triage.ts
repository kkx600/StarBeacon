import type { ModelResult } from '../models/models';
import { modelJobStates } from '@starbeacon/shared/types.ts';
import { isCount, isDateText, isID, isLimitations, isRecord, isSHA256 } from '@starbeacon/shared/utils/validate.ts';

export const triageVerdicts = {
  undetermined: '证据不足',
  suspicious: '可疑',
  false_positive: '误报',
  confirmed: '真实攻击',
} as const;
export const triageOutcomes = { unknown: '攻击结果尚未确认', attempt: '观察到攻击尝试' } as const;
export const triageRecommendations = {
  investigate: '继续调查',
  notify: '通知安全人员',
  block_source: '建议评估源 IP 封禁',
  isolate_host: '建议评估主机隔离',
} as const;
export const triageCodes: Record<string, string> = {
  awaiting_execution: '作业等待执行',
  request_in_progress: '正在请求模型，结果尚未返回',
  invalid_triage_output: '研判结构、结论或事实引用未通过校验',
  alert_source_unavailable: '告警来源已变化、过期或不可访问，调用未执行',
  authorization_revoked: '作业所有者已失去执行权限，调用未执行',
  provider_revision_changed: '模型修订已改变，调用未执行',
  provider_disabled: '模型已停用，调用未执行',
  provider_config_unavailable: '模型配置或凭据异常，调用未执行',
  triage_input_invalid: '冻结材料或研判模板无法核验，调用未执行',
  queue_wait_expired: '等待执行超时，调用未执行',
  cancelled_before_execution: '作业在模型调用前取消',
};
export type TriageState = keyof typeof modelJobStates;
export interface TriageRequest {
  event_id: string;
  raw_sha256: string;
  provider_id: string;
  provider_revision: number;
  note: string;
  allow_context: boolean;
  observation_only?: boolean;
  manual_only?: boolean;
}
interface TriageFact {
  id: string;
  label: string;
  value: string;
}
export interface TriageEvidence {
  event_id: string;
  raw_sha256: string;
  observed_at: string;
  facts: TriageFact[];
  limitations: string[];
  limited: boolean;
  sha256: string;
  device_endpoint?: { plugin_id: string; device_id: string; host_id: string };
}
export interface TriageAnswer {
  verdict: keyof typeof triageVerdicts;
  outcome: keyof typeof triageOutcomes;
  confidence: number;
  reason: string;
  references: string[];
  counter_evidence: string[];
  missing: string[];
  recommendation: keyof typeof triageRecommendations;
  needs_review: true;
}
export const confidenceKinds = { self_reported: '模型自报', calibrated: '按人工结论换算' } as const;
export type ConfidenceKind = keyof typeof confidenceKinds;
export interface TriageCalibration {
  score: number;
  lower: number;
  samples: number;
  computed_at: string;
}
export interface TriageJob {
  id: string;
  request: TriageRequest;
  state: TriageState;
  cancel_requested: boolean;
  template: 'alert-triage/1';
  evidence: TriageEvidence;
  answer: TriageAnswer | null;
  result: ModelResult;
  confidence_kind: ConfidenceKind;
  calibration?: TriageCalibration;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  expires_at: string;
}
export interface TriageSummary {
  id: string;
  state: TriageState;
  provider_id: string;
  created_at: string;
}
interface TriagePage {
  items: TriageSummary[];
  next_cursor: string;
  model_execution_available: boolean;
}
export interface TriageProvider {
  id: string;
  revision: number;
  name: string;
  enabled: boolean;
  has_key: boolean;
}
const factIDs = [
  'event.time',
  'sensor.id',
  'sensor.registration',
  'source.ip',
  'destination.ip',
  'network.transport',
  'network.protocol',
  'rule.id',
  'rule.revision',
  'rule.name',
  'http.method',
  'http.hostname',
  'http.path',
  'severity',
  'suricata.flow',
  'suricata.action',
  'evidence.status',
  'device.endpoint',
];
function text(v: unknown, max: number, empty = false) {
  return (
    typeof v === 'string' && [...v].length <= max && (empty || !!v.trim()) && !/\p{Cc}/u.test(v.replace(/[\n\t]/g, ''))
  );
}
function state(v: unknown) {
  return typeof v === 'string' && Object.hasOwn(modelJobStates, v);
}
function list(v: unknown): v is string[] {
  return Array.isArray(v) && v.length <= 8 && new Set(v).size === v.length && v.every(s => text(s, 512));
}
export function triageWorking(value: string) {
  return value === 'queued' || value === 'running';
}
export function sameTriageRequest(a: TriageRequest, b: TriageRequest) {
  return (
    a.event_id === b.event_id &&
    a.raw_sha256 === b.raw_sha256 &&
    a.provider_id === b.provider_id &&
    a.provider_revision === b.provider_revision &&
    a.note === b.note &&
    a.allow_context === b.allow_context &&
    !!a.observation_only === !!b.observation_only &&
    !!a.manual_only === !!b.manual_only
  );
}
export function validTriageRequest(v: unknown): v is TriageRequest {
  return (
    isRecord(v) &&
    isID(v.event_id) &&
    isSHA256(v.raw_sha256) &&
    isID(v.provider_id) &&
    Number.isSafeInteger(v.provider_revision) &&
    Number(v.provider_revision) > 0 &&
    text(v.note, 2000, true) &&
    v.allow_context === true &&
    (v.observation_only === undefined || typeof v.observation_only === 'boolean') &&
    (v.manual_only === undefined || typeof v.manual_only === 'boolean') &&
    !(v.observation_only && v.manual_only)
  );
}
export function validTriageProviders(v: unknown): v is { items: TriageProvider[]; available: boolean } {
  return (
    isRecord(v) &&
    typeof v.available === 'boolean' &&
    Array.isArray(v.items) &&
    v.items.length <= 100 &&
    new Set(v.items.map(r => (isRecord(r) ? r.id : null))).size === v.items.length &&
    v.items.every(
      r =>
        isRecord(r) &&
        isID(r.id) &&
        Number.isSafeInteger(r.revision) &&
        Number(r.revision) > 0 &&
        text(r.name, 128) &&
        typeof r.enabled === 'boolean' &&
        typeof r.has_key === 'boolean',
    )
  );
}
export function validTriagePage(v: unknown): v is TriagePage {
  if (
    !isRecord(v) ||
    typeof v.model_execution_available !== 'boolean' ||
    !Array.isArray(v.items) ||
    v.items.length > 20 ||
    new Set(v.items.map(r => (isRecord(r) ? r.id : null))).size !== v.items.length
  )
    return false;
  return (
    v.items.every(
      r => isRecord(r) && isID(r.id) && isID(r.provider_id) && state(r.state) && isDateText(r.created_at),
    ) &&
    (v.next_cursor === '' || (v.items.length === 20 && v.next_cursor === v.items[19].id))
  );
}
export function validTriageAnswer(v: unknown, e: TriageEvidence): v is TriageAnswer {
  if (
    !isRecord(v) ||
    !Object.hasOwn(triageVerdicts, String(v.verdict)) ||
    !Object.hasOwn(triageOutcomes, String(v.outcome)) ||
    !Object.hasOwn(triageRecommendations, String(v.recommendation)) ||
    v.needs_review !== true ||
    typeof v.confidence !== 'number' ||
    !Number.isFinite(v.confidence) ||
    v.confidence < 0 ||
    v.confidence > 1 ||
    !text(v.reason, 2000) ||
    !list(v.references) ||
    !list(v.counter_evidence) ||
    !list(v.missing)
  )
    return false;
  if (
    v.references.some(ref => !e.facts.some(f => f.id === ref)) ||
    (v.verdict !== 'undetermined' && !v.references.length) ||
    (v.verdict === 'false_positive' && (v.outcome !== 'unknown' || !v.counter_evidence.length)) ||
    (v.verdict !== 'confirmed' && v.outcome !== 'unknown')
  )
    return false;
  if (v.recommendation === 'isolate_host')
    return (
      v.verdict === 'confirmed' &&
      v.outcome === 'attempt' &&
      v.counter_evidence.length > 0 &&
      v.references.some(ref => ['device.endpoint', 'source.ip', 'destination.ip'].includes(ref))
    );
  return (
    v.recommendation !== 'block_source' ||
    (v.verdict === 'confirmed' &&
      v.references.length > 0 &&
      v.counter_evidence.length > 0 &&
      e.facts.some(f => f.id === 'source.ip'))
  );
}
const unit = (v: unknown) => typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= 1;
function validConfidenceKind(v: Record<string, unknown>) {
  const c = v.calibration;
  if (c === undefined) return v.confidence_kind === 'self_reported';
  return (
    v.confidence_kind === 'calibrated' &&
    isRecord(c) &&
    unit(c.score) &&
    unit(c.lower) &&
    Number(c.lower) <= Number(c.score) &&
    isCount(c.samples) &&
    c.samples > 0 &&
    isDateText(c.computed_at)
  );
}
// 用于决策的置信度：有换算结果时使用实际准确率，否则使用模型自报分数。
export const triageScore = (j: TriageJob) => j.calibration?.score ?? j.answer?.confidence;
export const confidenceText = (value: number | null | undefined, kind: ConfidenceKind) =>
  value == null ? '未参与评估' : `${(value * 100).toFixed(1)}%（${confidenceKinds[kind]}）`;
export function validTriageJob(v: unknown): v is TriageJob {
  if (
    !isRecord(v) ||
    !isID(v.id) ||
    !validTriageRequest(v.request) ||
    !state(v.state) ||
    typeof v.cancel_requested !== 'boolean' ||
    v.template !== 'alert-triage/1' ||
    !validConfidenceKind(v) ||
    !isDateText(v.created_at) ||
    !isDateText(v.expires_at) ||
    !(v.started_at === null || isDateText(v.started_at)) ||
    !(v.finished_at === null || isDateText(v.finished_at))
  )
    return false;
  const e = v.evidence,
    r = v.result;
  if (
    !isRecord(e) ||
    e.event_id !== v.request.event_id ||
    e.raw_sha256 !== v.request.raw_sha256 ||
    !isDateText(e.observed_at) ||
    !isSHA256(e.sha256) ||
    typeof e.limited !== 'boolean' ||
    !Array.isArray(e.facts) ||
    e.facts.length < 3 ||
    e.facts.length > 18 ||
    new Set(e.facts.map(f => (isRecord(f) ? f.id : null))).size !== e.facts.length ||
    !e.facts.every(f => isRecord(f) && factIDs.includes(String(f.id)) && text(f.label, 32) && text(f.value, 2048)) ||
    !isLimitations(e.limitations)
  )
    return false;
  const facts = e.facts as TriageFact[];
  const endpoint = e.device_endpoint;
  if (
    endpoint !== undefined &&
    (!isRecord(endpoint) || !isID(endpoint.plugin_id) || !isID(endpoint.device_id) || !isID(endpoint.host_id))
  )
    return false;
  if (facts.some(f => f.id === 'device.endpoint') !== (endpoint !== undefined)) return false;
  if (!['event.time', 'sensor.id', 'sensor.registration'].every(required => facts.some(f => f.id === required)))
    return false;
  if (
    !isRecord(r) ||
    r.state !== v.state ||
    !text(r.code, 100) ||
    !(r.duration_ms === null || isCount(r.duration_ms)) ||
    !(r.returned_model === undefined || text(r.returned_model, 512)) ||
    !(
      r.http_status === undefined ||
      (Number.isInteger(r.http_status) && Number(r.http_status) >= 100 && Number(r.http_status) <= 599)
    ) ||
    r.text !== undefined
  )
    return false;
  if (
    r.usage !== null &&
    (!isRecord(r.usage) ||
      !isCount(r.usage.input_tokens) ||
      !isCount(r.usage.output_tokens) ||
      !isCount(r.usage.total_tokens) ||
      Number(r.usage.input_tokens) + Number(r.usage.output_tokens) !== r.usage.total_tokens)
  )
    return false;
  if (triageWorking(String(v.state)) ? v.finished_at !== null : v.finished_at === null) return false;
  return v.state === 'succeeded' ? validTriageAnswer(v.answer, e as unknown as TriageEvidence) : v.answer === null;
}
