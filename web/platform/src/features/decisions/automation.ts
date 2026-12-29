import { session } from '../../session';
import { automationLevels, isResponseChannel, policyID, type AutomationLevel } from './decisionPolicies';
import { validApprovers, type ApproverLevel } from '../approvals/approvers';
import type { ContinuousRecord, DecisionPlanSummary } from './continuousDecisions';
import { validIsolationBinding } from './isolation';
import { isCount, isDateText, isRecord, isSHA256 } from '@starbeacon/shared/utils/validate.ts';

export const levelOptions = Object.entries(automationLevels).map(([value, label]) => ({
  value: value as AutomationLevel,
  label,
}));
export const automationLocation = { path: '/system/settings', query: { section: 'automation' } };
// 场景配置了自动执行，但目前会改为人工确认或不执行的原因。
export const automaticBlockers = {
  model_changed: '指定的模型已停用或修订变化，不会执行',
  score_degraded: '模型准确率下降，改为人工确认',
  score_samples: '人工结论不足 50 条，改为人工确认',
  sensor_offline: '采集器离线，不会执行',
  device_unavailable: '联动设备未就绪，不会执行',
  device_unverified: '联动设备没有验证过，改为人工确认',
  device_failing: '联动设备连续 3 次失败或结果未知，改为人工确认',
} as const;
export interface AutomationSettings {
  revision: number;
  ceiling: AutomationLevel;
  paused: boolean;
  emergency_stopped: boolean;
  manual_approvers: ApproverLevel[];
}
export interface AutomationScene {
  id: string;
  name: string;
  revision: number;
  active: boolean;
  level: AutomationLevel;
  effective: AutomationLevel;
  small_block_max_seconds: number;
  blockers: (keyof typeof automaticBlockers)[];
}
export interface AutomationState {
  settings: AutomationSettings;
  scenes: AutomationScene[];
}
export interface PlanMetrics {
  timezone: string;
  start: string;
  end: string;
  triage_count: number;
  triage_mean_ms: number | null;
  pending: number;
  executed: number;
  automatic: number;
  rejected: number;
  protected: number;
}
export const activityKinds = {
  triage: 'AI 研判',
  plan: '处置方案',
  protection: '保护名单拦截',
  review: '方案审核',
  automatic: '自动执行',
  manual: '人工确认执行',
  release: '设备解除回读',
} as const;
export interface PlanActivity {
  id: string;
  at: string;
  kind: keyof typeof activityKinds;
  state: string;
  object: string;
  code: string;
  task_id: string;
}
export interface PlanRow {
  run: ContinuousRecord;
  state: 'awaiting_confirmation';
  task_id: string;
  task_state: string;
}
export interface CursorPage<T> {
  items: T[];
  next_cursor: string;
}
const validLevel = (v: unknown): v is AutomationLevel => typeof v === 'string' && Object.hasOwn(automationLevels, v);
export function validSettings(v: unknown): v is AutomationSettings {
  return (
    isRecord(v) &&
    isCount(v.revision) &&
    validLevel(v.ceiling) &&
    typeof v.paused === 'boolean' &&
    typeof v.emergency_stopped === 'boolean' &&
    Array.isArray(v.manual_approvers) &&
    validApprovers(v.manual_approvers, v.manual_approvers.length)
  );
}
function validScene(v: unknown): v is AutomationScene {
  return (
    isRecord(v) &&
    policyID(v.id) &&
    typeof v.name === 'string' &&
    isCount(v.revision) &&
    v.revision > 0 &&
    typeof v.active === 'boolean' &&
    validLevel(v.level) &&
    validLevel(v.effective) &&
    isCount(v.small_block_max_seconds) &&
    v.small_block_max_seconds <= 7200 &&
    Array.isArray(v.blockers) &&
    v.blockers.every(code => typeof code === 'string' && Object.hasOwn(automaticBlockers, code))
  );
}
export async function readAutomation(signal: AbortSignal): Promise<AutomationState> {
  const data = await session.api.request<unknown>('/decision-automation', { signal });
  if (!isRecord(data) || !validSettings(data.settings) || !Array.isArray(data.scenes) || !data.scenes.every(validScene))
    throw new Error('自动处置设置未完整返回。');
  return { settings: data.settings, scenes: data.scenes };
}
export interface CalibrationBand {
  from: number;
  to: number;
  samples: number;
  correct: number;
  accuracy: number;
  lower: number;
}
export interface ModelCalibration {
  provider_id: string;
  provider_name: string;
  provider_revision: number;
  current: boolean;
  report: {
    samples: number;
    correct: number;
    bands: CalibrationBand[];
    qualified: boolean;
    recent_samples: number;
    recent_accuracy: number;
    expected_accuracy: number;
    degraded: boolean;
  };
  computed_at: string;
  suspended_at: string | null;
  resumed_at: string | null;
}
export interface CalibrationDirectory {
  items: ModelCalibration[];
  required_samples: number;
}
const rate = (v: unknown) => typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= 1.000001;
function validCalibration(v: unknown): v is ModelCalibration {
  if (!isRecord(v) || !isRecord(v.report) || !Array.isArray(v.report.bands)) return false;
  const r = v.report;
  return (
    policyID(v.provider_id) &&
    typeof v.provider_name === 'string' &&
    isCount(v.provider_revision) &&
    typeof v.current === 'boolean' &&
    isDateText(v.computed_at) &&
    (v.suspended_at === null || isDateText(v.suspended_at)) &&
    (v.resumed_at === null || isDateText(v.resumed_at)) &&
    [r.samples, r.correct, r.recent_samples].every(isCount) &&
    [r.recent_accuracy, r.expected_accuracy].every(rate) &&
    typeof r.qualified === 'boolean' &&
    typeof r.degraded === 'boolean' &&
    (v.report.bands as unknown[]).every(
      b => isRecord(b) && [b.from, b.to, b.accuracy, b.lower].every(rate) && isCount(b.samples) && isCount(b.correct),
    )
  );
}
export async function readCalibrations(signal: AbortSignal): Promise<CalibrationDirectory> {
  const data = await session.api.request<unknown>('/decision-calibrations', { signal });
  if (
    !isRecord(data) ||
    !isCount(data.required_samples) ||
    !Array.isArray(data.items) ||
    !data.items.every(validCalibration)
  )
    throw new Error('研判准确率未完整返回。');
  return { items: data.items, required_samples: data.required_samples };
}
export async function resumeCalibration(item: ModelCalibration): Promise<void> {
  await session.api.request<unknown>(
    '/decision-calibrations/' + encodeURIComponent(item.provider_id) + '/' + item.provider_revision + '/resume',
    { method: 'POST' },
  );
}
export function effectiveCeiling(value: AutomationSettings): AutomationLevel {
  return value.paused && (value.ceiling === 'conditional' || value.ceiling === 'full') ? 'approval' : value.ceiling;
}
export async function readMetrics(signal: AbortSignal): Promise<PlanMetrics> {
  const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  const data = await session.api.request<unknown>('/decision-plans/metrics?' + new URLSearchParams({ timezone }), {
    signal,
  });
  if (
    !isRecord(data) ||
    typeof data.timezone !== 'string' ||
    !isDateText(data.start) ||
    !isDateText(data.end) ||
    Date.parse(data.end) <= Date.parse(data.start) ||
    !['triage_count', 'pending', 'executed', 'automatic', 'rejected', 'protected'].every(key => isCount(data[key])) ||
    (data.triage_mean_ms !== null && !isCount(data.triage_mean_ms)) ||
    Number(data.automatic) > Number(data.executed)
  )
    throw new Error('处置统计未完整返回。');
  return data as unknown as PlanMetrics;
}
function validSummary(v: unknown): v is DecisionPlanSummary {
  const texts = (value: unknown) =>
    Array.isArray(value) && value.length <= 8 && value.every(x => typeof x === 'string');
  return (
    isRecord(v) &&
    validLevel(v.level) &&
    ['none', 'small', 'high'].includes(String(v.impact)) &&
    ((v.action === 'block_source' && v.isolation === undefined) ||
      (isResponseChannel(v.action) &&
        (v.impact === 'small' || (v.action === 'block_connection' && v.impact === 'high')) &&
        v.isolation === undefined) ||
      (v.action === 'isolate_host' && v.impact === 'high' && validIsolationBinding(v.isolation))) &&
    ['confirmed', 'undetermined', 'false_positive'].includes(String(v.verdict)) &&
    typeof v.confidence === 'number' &&
    v.confidence >= 0 &&
    v.confidence <= 1 &&
    isDateText(v.confirm_until) &&
    texts(v.references) &&
    texts(v.missing) &&
    isSHA256(v.evidence_sha256)
  );
}
export function planDeadline(run: ContinuousRecord) {
  return (
    run.plan?.confirm_until ??
    new Date(Math.min(Date.parse(run.created_at) + 15 * 60000, Date.parse(run.expires_at))).toISOString()
  );
}
export async function readPlans(cursor: string, limit: number, signal: AbortSignal): Promise<CursorPage<PlanRow>> {
  const user = session.current.value;
  const data = await session.api.request<unknown>(
    '/decision-plans?' + new URLSearchParams({ view: 'pending', cursor, limit: String(limit) }),
    { signal },
  );
  const valid = (v: unknown): v is PlanRow => {
    if (
      !user ||
      !isRecord(v) ||
      v.state !== 'awaiting_confirmation' ||
      v.task_id !== '' ||
      v.task_state !== '' ||
      !isRecord(v.run)
    )
      return false;
    const r = v.run;
    return (
      r.schema_version === 'decision-continuous.v1' &&
      r.tenant_id === user.tenant_id &&
      policyID(r.created_by) &&
      (user.decision_policy_access || r.created_by === user.id) &&
      r.state === 'awaiting_confirmation' &&
      policyID(r.id) &&
      policyID(r.evaluation_id) &&
      isSHA256(r.sha256) &&
      policyID(r.event_id) &&
      policyID(r.policy_id) &&
      isCount(r.policy_revision) &&
      typeof r.target_ip === 'string' &&
      isDateText(r.created_at) &&
      isDateText(r.expires_at) &&
      (r.plan === undefined || validSummary(r.plan))
    );
  };
  if (
    !isRecord(data) ||
    !Array.isArray(data.items) ||
    data.items.length > limit ||
    !data.items.every(valid) ||
    (data.next_cursor !== '' && !policyID(data.next_cursor))
  )
    throw new Error('待确认方案未完整返回。');
  return { items: data.items, next_cursor: data.next_cursor };
}
export async function readActivity(
  cursor: string,
  limit: number,
  signal: AbortSignal,
): Promise<CursorPage<PlanActivity>> {
  const data = await session.api.request<unknown>(
    '/decision-plans/activity?' + new URLSearchParams({ cursor, limit: String(limit) }),
    { signal },
  );
  const valid = (v: unknown): v is PlanActivity =>
    isRecord(v) &&
    policyID(v.id) &&
    isDateText(v.at) &&
    typeof v.kind === 'string' &&
    Object.hasOwn(activityKinds, v.kind) &&
    typeof v.state === 'string' &&
    typeof v.object === 'string' &&
    typeof v.code === 'string' &&
    (v.task_id === '' || policyID(v.task_id));
  if (
    !isRecord(data) ||
    !Array.isArray(data.items) ||
    data.items.length > limit ||
    !data.items.every(valid) ||
    typeof data.next_cursor !== 'string' ||
    !/^[a-zA-Z0-9_-]{0,112}$/.test(data.next_cursor)
  )
    throw new Error('处置流水未完整返回。');
  return { items: data.items, next_cursor: data.next_cursor };
}
