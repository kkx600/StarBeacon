import { validApprovers, type ApproverLevel } from '../approvals/approvers';
import { goJSONDigest } from '@starbeacon/shared/utils/goJSONDigest.ts';
import { triageScore, validTriageJob, type ConfidenceKind, type TriageJob } from '../alerts/triage';
import { isDateText, isID, isLimitations, isRecord, isSHA256 } from '@starbeacon/shared/utils/validate.ts';
export const policyActions = {
  investigate: '继续调查',
  notify: '建议通知安全人员',
  block_source: '建议评估源 IP 封禁',
  isolate_host: '建议评估主机隔离',
  block_connection: '受控网关连接阻断',
} as const;
export type ResponseChannelAction = 'notify' | 'block_connection';
export function isResponseChannel(action: unknown): action is ResponseChannelAction {
  return action === 'notify' || action === 'block_connection';
}
export interface ResponseChannelRecord {
  action: ResponseChannelAction;
  record_id: string;
}
export function validResponseChannel(v: unknown): v is ResponseChannelRecord {
  return isRecord(v) && Object.keys(v).length === 2 && isResponseChannel(v.action) && policyID(v.record_id);
}
export function orderedResponseChannel(v: ResponseChannelRecord): ResponseChannelRecord {
  return { action: v.action, record_id: v.record_id };
}
export const policyStatuses = {
  matched: '策略命中',
  not_matched: '策略未命中',
  protected: '保护网段排除',
  abstained: '不参与决策',
} as const;
export const policyStatusTones = {
  matched: 'success',
  not_matched: 'neutral',
  protected: 'warning',
  abstained: 'neutral',
} as const;
export const policyReasons = {
  policy_inactive: '策略处于停用状态',
  triage_not_eligible: '研判未完成、已取消或已到期',
  evidence_outside_window: '材料观测时间超出策略范围',
  source_identity_unavailable: '源 IP 不可用于目标识别',
  protected_source: '源 IP 属于保护网段',
  expression_evaluation_failed: '表达式运行错误或超出计算额度',
  expression_matched: '表达式命中',
  expression_not_matched: '表达式未命中',
} as const;
export const policyModes = {
  shadow: '影子评估',
  approval: '持续评估与人工确认',
  automatic: '持续评估与自动执行',
} as const;
export const automationLevels = {
  observe: '仅观察',
  approval: '人机协同',
  conditional: '条件自动',
  full: '全自动',
} as const;
export type AutomationLevel = keyof typeof automationLevels;
export const decisionConfirmationWindowMs = 15 * 60 * 1000;
export const modeLevels: Record<keyof typeof policyModes, readonly AutomationLevel[]> = {
  shadow: ['observe'],
  approval: ['observe', 'approval'],
  automatic: ['observe', 'approval', 'conditional', 'full'],
};
export interface AutomaticConfig {
  sensor_id: string;
  registration_id: string;
  connector_id: string;
  config_sha256: string;
  ttl_seconds: number;
  cooldown_seconds: number;
  max_hourly_actions: number;
  accept_uncalibrated_score: boolean;
}
export interface TriageTrigger {
  severities: string[];
  max_daily_jobs: number;
  allow_model_context: true;
}
export interface ContinuousConfig {
  provider_id: string;
  provider_revision: number;
  automatic?: AutomaticConfig;
  trigger?: TriageTrigger;
  gateway?: { id: string; revision: number };
}
export interface PolicyDefinition {
  schema_version: 'decision-policy.v1';
  mode: keyof typeof policyModes;
  expression: string;
  threshold: number;
  candidate_action: keyof typeof policyActions;
  max_age_seconds: number;
  protected_prefixes: string[];
  continuous?: ContinuousConfig;
  automation_level?: AutomationLevel;
  small_block_max_seconds?: number;
  approval_count?: number;
  approver_ids?: ApproverLevel[];
}
export interface PolicyChange {
  id: string;
  expected_revision: number;
  name: string;
  description: string;
  active: boolean;
  definition: PolicyDefinition;
}
export interface PolicyRecord {
  tenant_id: string;
  id: string;
  revision: number;
  name: string;
  description: string;
  active: boolean;
  definition: PolicyDefinition;
  definition_sha256: string;
  created_by: string;
  created_at: string;
  expires_at: string;
}
export interface PolicyPage {
  items: PolicyRecord[];
  next_cursor: string;
}
export interface PolicyResult {
  schema_version: 'decision-shadow.v1';
  policy_id: string;
  policy_revision: number;
  definition_sha256: string;
  triage_id: string;
  provider_id: string;
  provider_revision: number;
  event_id: string;
  raw_sha256: string;
  evidence_sha256: string;
  evaluated_at: string;
  status: keyof typeof policyStatuses;
  confidence: number | null;
  confidence_kind: ConfidenceKind;
  candidate_action: keyof typeof policyActions;
  target_ip: string;
  execution_authorized: false;
  reasons: (keyof typeof policyReasons)[];
  limitations: string[];
  cost: number | null;
}
export const policyID = isID;
const text = (v: unknown, max: number, required = false, multiline = false): v is string =>
  typeof v === 'string' &&
  v === v.trim() &&
  (!required || v !== '') &&
  [...v].length <= max &&
  !/\p{Cc}/u.test(multiline ? v.replace(/[\n\t]/g, '') : v);
const revision = (v: unknown, min = 1) => Number.isSafeInteger(v) && Number(v) >= min && Number(v) <= 1000000;
export function orderedContinuous(c: ContinuousConfig): ContinuousConfig {
  const a = c.automatic,
    t = c.trigger;
  return {
    provider_id: c.provider_id,
    provider_revision: c.provider_revision,
    ...(a
      ? {
          automatic: {
            sensor_id: a.sensor_id,
            registration_id: a.registration_id,
            connector_id: a.connector_id,
            config_sha256: a.config_sha256,
            ttl_seconds: a.ttl_seconds,
            cooldown_seconds: a.cooldown_seconds,
            max_hourly_actions: a.max_hourly_actions,
            accept_uncalibrated_score: a.accept_uncalibrated_score,
          },
        }
      : {}),
    ...(t
      ? {
          trigger: {
            severities: [...t.severities],
            max_daily_jobs: t.max_daily_jobs,
            allow_model_context: t.allow_model_context,
          },
        }
      : {}),
    ...(c.gateway ? { gateway: { id: c.gateway.id, revision: c.gateway.revision } } : {}),
  };
}
export function validTriageTrigger(v: unknown): v is TriageTrigger {
  return (
    isRecord(v) &&
    Object.keys(v).length === 3 &&
    Array.isArray(v.severities) &&
    v.severities.length >= 1 &&
    v.severities.length <= 4 &&
    new Set(v.severities).size === v.severities.length &&
    v.severities.every(s => typeof s === 'string' && ['critical', 'high', 'medium', 'low'].includes(s)) &&
    Number.isSafeInteger(v.max_daily_jobs) &&
    Number(v.max_daily_jobs) >= 1 &&
    Number(v.max_daily_jobs) <= 1000 &&
    v.allow_model_context === true
  );
}
export function validContinuous(v: unknown, mode: string): v is ContinuousConfig {
  if (
    !isRecord(v) ||
    !policyID(v.provider_id) ||
    !Number.isSafeInteger(v.provider_revision) ||
    Number(v.provider_revision) < 1
  )
    return false;
  const gateway = Object.hasOwn(v, 'gateway') ? 1 : 0;
  if (
    gateway &&
    (!isRecord(v.gateway) ||
      !policyID(v.gateway.id) ||
      !Number.isSafeInteger(v.gateway.revision) ||
      Number(v.gateway.revision) < 1 ||
      Object.keys(v.gateway).length !== 2)
  )
    return false;
  if (mode === 'approval' || mode === 'shadow') return Object.keys(v).length === 2 + gateway;
  if (Object.hasOwn(v, 'trigger') && !validTriageTrigger(v.trigger)) return false;
  const a = v.automatic;
  return (
    mode === 'automatic' &&
    Object.keys(v).length === (Object.hasOwn(v, 'trigger') ? 4 : 3) + gateway &&
    isRecord(a) &&
    Object.keys(a).length === 8 &&
    policyID(a.sensor_id) &&
    policyID(a.registration_id) &&
    (a.connector_id === ''
      ? a.config_sha256 === '' && a.ttl_seconds === 0
      : policyID(a.connector_id) &&
        isSHA256(a.config_sha256) &&
        Number.isSafeInteger(a.ttl_seconds) &&
        Number(a.ttl_seconds) >= 30 &&
        Number(a.ttl_seconds) <= 3600) &&
    Number.isSafeInteger(a.cooldown_seconds) &&
    Number(a.cooldown_seconds) >= Math.max(30, Number(a.ttl_seconds)) &&
    Number(a.cooldown_seconds) <= 86400 &&
    Number.isSafeInteger(a.max_hourly_actions) &&
    Number(a.max_hourly_actions) >= 1 &&
    Number(a.max_hourly_actions) <= 100 &&
    typeof a.accept_uncalibrated_score === 'boolean'
  );
}
export function orderedPolicy(d: PolicyDefinition): PolicyDefinition {
  return {
    schema_version: d.schema_version,
    mode: d.mode,
    expression: d.expression,
    threshold: d.threshold,
    candidate_action: d.candidate_action,
    max_age_seconds: d.max_age_seconds,
    protected_prefixes: [...d.protected_prefixes],
    ...(d.continuous ? { continuous: orderedContinuous(d.continuous) } : {}),
    ...(d.automation_level ? { automation_level: d.automation_level } : {}),
    ...(d.small_block_max_seconds ? { small_block_max_seconds: d.small_block_max_seconds } : {}),
    ...(d.approval_count ? { approval_count: d.approval_count } : {}),
    ...(d.approver_ids?.length ? { approver_ids: d.approver_ids } : {}),
  };
}
export function validPolicyDefinition(v: unknown): v is PolicyDefinition {
  if (!isRecord(v) || !Object.hasOwn(policyModes, String(v.mode))) return false;
  const mode = v.mode as keyof typeof policyModes,
    continuous = Object.hasOwn(v, 'continuous'),
    level = Object.hasOwn(v, 'automation_level'),
    limit = Object.hasOwn(v, 'small_block_max_seconds'),
    approvals = Object.hasOwn(v, 'approval_count'),
    approvers = Object.hasOwn(v, 'approver_ids');
  return (
    Object.keys(v).length ===
      7 + Number(continuous) + Number(level) + Number(limit) + Number(approvals) + Number(approvers) &&
    v.schema_version === 'decision-policy.v1' &&
    (continuous
      ? validContinuous(v.continuous, mode) &&
        !!v.continuous.gateway === (v.candidate_action === 'block_connection' && mode !== 'shadow') &&
        (!v.continuous.automatic ||
          isResponseChannel(v.candidate_action) === (v.continuous.automatic.connector_id === ''))
      : mode === 'shadow') &&
    (!level || modeLevels[mode].includes(v.automation_level as AutomationLevel)) &&
    (!limit ||
      (Number.isSafeInteger(v.small_block_max_seconds) &&
        Number(v.small_block_max_seconds) >= 0 &&
        Number(v.small_block_max_seconds) <= 7200)) &&
    (!approvals ||
      (Number.isSafeInteger(v.approval_count) && Number(v.approval_count) >= 1 && Number(v.approval_count) <= 3)) &&
    (!approvers || validApprovers(v.approver_ids, Math.max(1, Number(v.approval_count ?? 1)))) &&
    text(v.expression, 2048, true, true) &&
    new TextEncoder().encode(v.expression).length <= 2048 &&
    typeof v.threshold === 'number' &&
    Number.isFinite(v.threshold) &&
    v.threshold > 0 &&
    v.threshold <= 1 &&
    (v.mode !== 'automatic' ||
      ((v.candidate_action === 'block_source' ||
        v.candidate_action === 'isolate_host' ||
        isResponseChannel(v.candidate_action)) &&
        v.threshold >= 0.5)) &&
    Object.hasOwn(policyActions, String(v.candidate_action)) &&
    Number.isSafeInteger(v.max_age_seconds) &&
    Number(v.max_age_seconds) >= 60 &&
    Number(v.max_age_seconds) <= 86400 &&
    Array.isArray(v.protected_prefixes) &&
    v.protected_prefixes.length <= 32 &&
    new Set(v.protected_prefixes).size === v.protected_prefixes.length &&
    v.protected_prefixes.every(p => text(p, 128, true) && /^[0-9a-f.:]+\/[0-9]{1,3}$/.test(p))
  );
}
export function policyChangeError(v: PolicyChange): string {
  if (!policyID(v.id) || !revision(v.expected_revision, 0) || v.expected_revision === 1000000)
    return '策略标识或期望修订无效。';
  if (!text(v.name, 128, true) || !text(v.description, 1000)) return '请填写策略名称，说明不能包含控制字符。';
  if (typeof v.active !== 'boolean' || (v.expected_revision === 0 && !v.active)) return '创建策略时须启用。';
  if (!validPolicyDefinition(v.definition)) return '请核对表达式、分数阈值、材料时限与保护网段。';
  return '';
}
export async function validPolicy(v: unknown, tenant: string): Promise<boolean> {
  return (
    isRecord(v) &&
    v.tenant_id === tenant &&
    policyID(v.id) &&
    revision(v.revision) &&
    text(v.name, 128, true) &&
    text(v.description, 1000) &&
    typeof v.active === 'boolean' &&
    validPolicyDefinition(v.definition) &&
    isSHA256(v.definition_sha256) &&
    policyID(v.created_by) &&
    isDateText(v.created_at) &&
    isDateText(v.expires_at) &&
    Date.parse(String(v.expires_at)) > Date.parse(String(v.created_at)) &&
    (await goJSONDigest(orderedPolicy(v.definition))) === v.definition_sha256
  );
}
export async function validPolicyPage(
  v: unknown,
  tenant: string,
  cursor: string,
  active: string,
  limit = 20,
): Promise<boolean> {
  if (
    !isRecord(v) ||
    !Array.isArray(v.items) ||
    v.items.length > limit ||
    typeof v.next_cursor !== 'string' ||
    (v.next_cursor !== '' &&
      (!policyID(v.next_cursor) ||
        v.items.length !== limit ||
        !isRecord(v.items.at(-1)) ||
        v.items.at(-1).id !== v.next_cursor))
  )
    return false;
  let prior = cursor;
  for (const row of v.items) {
    if (
      !isRecord(row) ||
      typeof row.id !== 'string' ||
      row.id <= prior ||
      (active !== '' && row.active !== (active === 'true')) ||
      !(await validPolicy(row, tenant))
    )
      return false;
    prior = row.id;
  }
  return true;
}
export async function validPolicyReceipt(v: unknown, tenant: string, input: PolicyChange): Promise<boolean> {
  return (
    isRecord(v) &&
    v.id === input.id &&
    v.revision === input.expected_revision + 1 &&
    v.name === input.name &&
    v.description === input.description &&
    v.active === input.active &&
    (await validPolicy(v, tenant)) &&
    (await goJSONDigest(orderedPolicy(input.definition))) === v.definition_sha256
  );
}
export async function validPolicyValidation(v: unknown, d: PolicyDefinition): Promise<boolean> {
  return (
    isRecord(v) &&
    v.valid === true &&
    v.schema_version === 'decision-policy.v1' &&
    v.execution_authorized === false &&
    (await goJSONDigest(orderedPolicy(d))) === v.definition_sha256
  );
}
export async function validShadowResult(v: unknown, p: PolicyRecord, j: TriageJob): Promise<boolean> {
  if (
    !validTriageJob(j) ||
    !isRecord(v) ||
    v.schema_version !== 'decision-shadow.v1' ||
    v.policy_id !== p.id ||
    v.policy_revision !== p.revision ||
    v.definition_sha256 !== p.definition_sha256 ||
    v.triage_id !== j.id ||
    v.provider_id !== j.request.provider_id ||
    v.provider_revision !== j.request.provider_revision ||
    v.event_id !== j.request.event_id ||
    v.raw_sha256 !== j.request.raw_sha256 ||
    v.evidence_sha256 !== j.evidence.sha256 ||
    !isDateText(v.evaluated_at) ||
    !Object.hasOwn(policyStatuses, String(v.status)) ||
    v.confidence_kind !== j.confidence_kind ||
    v.execution_authorized !== false ||
    v.candidate_action !== p.definition.candidate_action ||
    typeof v.target_ip !== 'string' ||
    v.target_ip.length > 128 ||
    !Array.isArray(v.reasons) ||
    v.reasons.length < 1 ||
    v.reasons.length > 3 ||
    !v.reasons.every(r => Object.hasOwn(policyReasons, String(r))) ||
    !isLimitations(v.limitations) ||
    !(v.cost === null || (Number.isSafeInteger(v.cost) && Number(v.cost) >= 0)) ||
    !(v.confidence === null || (typeof v.confidence === 'number' && v.confidence === triageScore(j)))
  )
    return false;
  const e = j.evidence;
  if (
    (await goJSONDigest({
      event_id: e.event_id,
      raw_sha256: e.raw_sha256,
      observed_at: e.observed_at,
      facts: e.facts.map(f => ({ id: f.id, label: f.label, value: f.value })),
      limitations: [...e.limitations],
      limited: e.limited,
      sha256: '',
    })) !== e.sha256
  )
    return false;
  const limitations = v.limitations as string[];
  if (!e.limitations.every((s, i) => limitations[i] === s)) return false;
  if (v.status === 'matched' || v.status === 'not_matched')
    return (
      v.confidence !== null &&
      v.cost !== null &&
      v.reasons.length === 1 &&
      v.reasons[0] === (v.status === 'matched' ? 'expression_matched' : 'expression_not_matched')
    );
  if (v.status === 'protected')
    return (
      v.confidence !== null &&
      v.cost === null &&
      v.reasons.length === 1 &&
      v.reasons[0] === 'protected_source' &&
      !!v.target_ip
    );
  return !v.reasons.some(r => r === 'expression_matched' || r === 'expression_not_matched' || r === 'protected_source');
}
