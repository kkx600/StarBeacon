import { session } from '../../session';
import { draftStepNames, type DraftStep } from '../analysis/analysis';
import { validAssessment, type AlertAssessment } from '../alerts/assessment';
import type { TriageJob, TriageRequest } from '../alerts/triage';
import {
  eligibleDecisionResponse,
  type DecisionResponseRequest,
  type DecisionResponseRecord,
} from '../decisions/decisionResponses';
import { validEvaluation, type EvaluationRecord } from '../decisions/decisionEvaluations';
import type { GatewayRecord } from '../gateway/gatewayBlocks';
import { validResponseHost, type ResponseHost } from '@starbeacon/shared/response.ts';

export const maxSteps = 16;
export const maxGraphSteps = 32;
export type StepKind = DraftStep['kind'] | 'record' | 'end';
export const stepNames = { ...draftStepNames, record: '记录', end: '结束' };
export const issueNames: Record<string, string> = {
  invalid_graph: '请核对步骤是否全部可达、出口是否完整，以及是否存在回路。',
  action_before_triage: '设备动作只能从完成研判的路径进入。',
  approver_current: '确认人已停用或缺少决策策略权限。',
  channel_current: '通知渠道已停用或未订阅处置事件。',
  model_binding: '请选择一个可用模型并填写置信度门槛。每条编排只使用一个研判步骤。',
  model_current: '模型配置已停用或修订已变化。',
  triage_required: '先添加 AI 研判，才能核对研判结论。',
  plugin_binding: '先添加 AI 研判，并选定人机协同策略、联动设备与生效时长。',
  plugin_current: '策略、模型修订或已登记设备与步骤配置不一致。',
  gateway_binding: '请选择经人工研判触发的网关策略。',
  gateway_current: '策略已停用、修订已变化、有效期已结束或启用了额外联动。',
  unbound_guard: '此步骤须与同一设备动作相邻。',
  action_guards: '动作前依次需要查保护名单和人工确认，动作后依次需要核验和到期解除。',
};
export const outcomeNames: Record<string, string> = {
  alert_verified: '原告警已核对',
  triage_observed: '已记录研判',
  triage_confirmed: '研判结论已核对',
  triage_failed: '研判未取得有效结果',
  below_threshold: '低于配置的置信度门槛',
  condition_met: '研判结论符合条件',
  condition_unmet: '研判结论不符合条件',
  protection_checked: '保护名单检查完成',
  protected: '命中保护名单',
  isolation_binding_unavailable: '终端绑定缺失、冲突或已变更',
  approved: '本步范围已确认',
  authorized: '已签发联动任务',
  requested: '已提交网关授权请求',
  authorization_denied: '原授权核对未通过',
  receipt_unknown: '设备回执无法核验',
  plugin_readback: '设备已回读租约',
  gateway_readback: '已回读网关规则',
  gateway_flow_paused: '出侧观察显示原连接已暂停',
  gateway_traffic_continued: '出侧仍有原连接流量',
  gateway_effect_unknown: '出侧效果待核对',
  expiry_recorded: '已记录租约解除期限',
  operator_notified: '已登记人工通知',
};
export interface Binding {
  id: string;
  revision: number;
}
export interface ModelBinding extends Binding {
  minimum_confidence: number;
}
export interface PluginBinding {
  policy: Binding;
  sensor_id: string;
  registration_id: string;
  connector_id: string;
  config_sha256: string;
  ttl_seconds: number;
  action?: 'isolate_host';
}
export interface Step {
  kind: StepKind;
  name: string;
  description: string;
  minimum_severity?: string;
  model?: ModelBinding;
  plugin?: PluginBinding;
  gateway?: Binding;
  flow?: StepFlow;
}
export const verdictNames = {
  confirmed: '真实攻击',
  suspicious: '可疑',
  false_positive: '误报',
  undetermined: '证据不足',
} as const;
export type Verdict = keyof typeof verdictNames;
export type AutomationLevel = 'observe' | 'approval' | 'conditional' | 'full';
export interface Automation {
  level: AutomationLevel;
  rule_ids?: string[];
  rule_families?: string[];
  asset_groups?: string[];
  network_domains?: string[];
  verdicts?: Verdict[];
  minimum_confidence?: number;
  cooldown_seconds: number;
  max_hourly_runs: number;
}
export interface StepFlow {
  id: string;
  next?: string;
  otherwise?: string;
  on_timeout?: string;
  on_failure?: string;
  verdict_routes?: { verdict: Verdict; next: string }[];
  condition?: 'confirmed' | 'high_severity' | 'confidence_met';
  approval_count?: number;
  approver_ids?: string[];
  channel_ids?: string[];
  timeout_seconds: number;
  max_attempts: number;
  scope?: { sources: string[]; destinations: string[] };
  compensation?: 'expiry' | 'release';
}
export interface PlaybookOption {
  id: string;
  name: string;
}
export interface PlaybookResources {
  models: (PlaybookOption & Binding)[];
  gateways: (PlaybookOption & Binding)[];
  approvers: PlaybookOption[];
  channels: PlaybookOption[];
}
export interface PlaybookApproval {
  sha256: string;
  step_id: string;
  action_id?: string;
  required: number;
  deadline: string;
  decisions: { actor_id: string; revision: number; at: string }[];
}
export interface PlaybookEffect {
  step_id: string;
  kind: 'plugin' | 'gateway';
  state: string;
  task_id?: string;
  lease_until?: string;
  undo_task_id?: string;
}
export interface PlaybookExecution {
  state: keyof typeof automaticRunStates;
  step_id?: string;
  code?: string;
  deadline?: string;
  attempt?: number;
  approval?: PlaybookApproval;
  effects?: PlaybookEffect[];
  merged_count?: number;
  cancelled_at?: string;
}
export interface PlaybookDefinition {
  name: string;
  steps: Step[];
  automation?: Automation;
}
export interface Playbook {
  id: string;
  owner_id: string;
  revision: number;
  published_revision: number;
  published_sha256?: string;
  definition: PlaybookDefinition;
  sha256: string;
  updated_at: string;
}
export interface PlaybookIssue {
  step: number;
  code: string;
}
export interface Page<T> {
  items: T[];
  next_cursor: string;
}
export interface AlertIdentity {
  event_id: string;
  raw_sha256: string;
}
export interface StepResult {
  kind: StepKind;
  at: string;
  reference?: string;
  task_id?: string;
  outcome: string;
  lease_until?: string;
  isolation?: ResponseHost;
  step_id?: string;
  attempt?: number;
  verdict?: Verdict;
  confidence?: number;
  approval?: PlaybookApproval;
  note?: string;
}
export interface PlaybookRun {
  id: string;
  playbook_id: string;
  revision: number;
  sha256: string;
  definition: PlaybookDefinition;
  alert: AlertIdentity & { source_ip: string; destination_ip: string; sensor_id: string };
  results: StepResult[];
  step_key?: string;
  state: keyof typeof automaticRunStates | 'stopped';
  created_at: string;
  automation?: PlaybookExecution;
}
export const runStates = { running: '进行中', completed: '已完成', stopped: '已停止' } as const;
export const automaticRunStates = {
  queued: '排队中',
  running: '运行中',
  awaiting_confirmation: '待确认',
  compensating: '运行中',
  completed: '已完成',
  failed: '失败',
  cancelled: '已取消',
  unknown: '结果未知',
  skipped: '已跳过',
} as const;
export const activePlaybookStates = ['queued', 'running', 'awaiting_confirmation', 'compensating'];
export const automaticOutcomes: Record<string, string> = {
  ...outcomeNames,
  hourly_quota: '超过启动上限',
  action_quota: '达到动作预算',
  authorization_revoked: '原授权已收回',
  scope_denied: '告警超出冻结的网络范围',
  step_timeout: '超过步骤时限',
  step_completed: '步骤已完成',
  trigger_not_matched: '研判结果未达触发条件',
  evidence_recorded: '已记录依据',
  action_queued: '已提交签名任务',
  device_unavailable: '设备当前不可用',
  notification_accepted: '通知渠道已接收',
  notification_failed: '通知投递失败',
  notification_unknown: '通知结果待核对',
  retry_waiting: '等待重试',
  model_result_unknown: '模型结果待核对',
  operator_cancelled: '操作员取消运行',
  operator_rejected: '确认人驳回',
  compensation_registered: '已登记补偿方式',
  compensation_unknown: '补偿需要人工核对',
  execution_window_closed: '运行有效期已结束',
  observation_only: '当前自动化上限为观察',
};
export const isDigest = (value: unknown): value is string => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
export const bindingValue = (b?: Binding) => (b ? b.id + '/' + b.revision : undefined);
export const deviceValue = (d?: {
  sensor_id: string;
  registration_id: string;
  connector_id: string;
  config_sha256: string;
}) => (d ? [d.sensor_id, d.registration_id, d.connector_id, d.config_sha256].join('/') : undefined);
export const errorText = (cause: unknown) =>
  cause instanceof Error ? cause.message : '编排请求暂未完成，请核对状态。';

export function newStep(kind: StepKind): Step {
  return { kind, name: stepNames[kind], description: '' };
}
export function newDefinition(automatic = false): PlaybookDefinition {
  return automatic
    ? {
        name: '',
        automation: { level: 'observe', cooldown_seconds: 300, max_hourly_runs: 10 },
        steps: [newFlowStep('trigger', 'trigger', 'end'), newFlowStep('end', 'end')],
      }
    : { name: '', steps: [newStep('trigger')] };
}
function newFlowStep(kind: StepKind, id: string, next?: string): Step {
  return {
    ...newStep(kind),
    flow: {
      id,
      next: kind === 'end' ? undefined : next,
      timeout_seconds: kind === 'approval' ? 900 : 120,
      max_attempts: 1,
      ...(kind === 'compensate' ? { compensation: 'expiry' as const } : {}),
      ...(kind === 'condition' ? { condition: 'confirmed' as const, otherwise: next } : {}),
    },
  };
}
export function insertFlowSteps(steps: Step[], selected: number, kind: StepKind): Step[] {
  const preceding = steps[selected]?.flow?.next ? steps[selected] : steps.find(row => row.kind === 'trigger');
  const linked = preceding?.flow;
  if (!linked) return [];
  const added = actionSteps(kind);
  if (steps.length + added.length > maxGraphSteps) return [];
  const used = new Set(steps.map(step => step.flow?.id));
  const ids = added.map(() => {
    let n = 1;
    while (used.has('s' + n)) n++;
    const id = 's' + n;
    used.add(id);
    return id;
  });
  const next = linked.next;
  if (kind !== 'end') linked.next = ids[0];
  return added.map((step, i) => newFlowStep(step.kind, ids[i]!, ids[i + 1] ?? next));
}
export function automaticApprovalStep(run: PlaybookRun) {
  const pending = run.automation?.approval;
  if (!pending) return undefined;
  const current = run.definition.steps.find(step => step.flow?.id === pending.step_id);
  if (current?.kind === 'gateway' || current?.kind === 'plugin') {
    return (
      run.definition.steps.find(step => step.kind === 'approval' && step.flow?.next === pending.step_id)?.flow ??
      current.flow
    );
  }
  return current?.flow;
}
export function canConfirmPlaybook(run: PlaybookRun, actor?: string, now = Date.now()) {
  const approval = run.automation?.approval;
  if (
    !actor ||
    !approval ||
    run.automation?.state !== 'awaiting_confirmation' ||
    Date.parse(approval.deadline) <= now ||
    approval.decisions.some(decision => decision.actor_id === actor)
  )
    return false;
  const next = automaticApprovalStep(run)?.approver_ids?.[approval.decisions.length];
  return !next || next === actor;
}
export function actionSteps(kind: StepKind): Step[] {
  return (
    kind === 'plugin' || kind === 'gateway'
      ? (['protection', 'approval', kind, 'verify', 'compensate'] as const)
      : [kind]
  ).map(newStep);
}
export function adoptDraft(steps: DraftStep[]): Step[] {
  return steps.map(step => ({ ...newStep(step.kind), description: step.description }));
}
export function request<T>(path: string, method: 'POST' | 'PUT', input: unknown, key?: string, signal?: AbortSignal) {
  return session.api.request<T>(path, {
    method,
    headers: key ? { 'Idempotency-Key': key } : undefined,
    body: input,
    signal,
  });
}

export function beginTriage(run: PlaybookRun, model: ModelBinding, signal: AbortSignal) {
  const input: TriageRequest = {
    event_id: run.alert.event_id,
    raw_sha256: run.alert.raw_sha256,
    provider_id: model.id,
    provider_revision: model.revision,
    note: '编排人工研判',
    allow_context: true,
    manual_only: true,
  };
  return request<TriageJob>('/alerts/' + run.alert.event_id + '/triage', 'POST', input, run.step_key, signal);
}
export async function authorizePlugin(run: PlaybookRun, config: PluginBinding, signal: AbortSignal) {
  const triage = run.results.find(item => item.kind === 'triage');
  if (!triage?.reference || triage.outcome !== 'triage_confirmed' || !run.step_key)
    throw new Error('请先核对本次模型研判。');
  const key = 'pb_eval_' + run.id + '_' + run.results.length;
  const e = await request<EvaluationRecord>(
    '/decision-evaluations',
    'POST',
    { policy_id: config.policy.id, expected_revision: config.policy.revision, triage_id: triage.reference },
    key,
    signal,
  );
  const actor = session.current.value;
  const isolation = config.action === 'isolate_host' ? run.results.at(-2)?.isolation : undefined;
  if (
    !actor ||
    !(await validEvaluation(e, actor.tenant_id, actor.id)) ||
    e.result.event_id !== run.alert.event_id ||
    e.result.raw_sha256 !== run.alert.raw_sha256 ||
    !eligibleDecisionResponse(e) ||
    (config.action === 'isolate_host' &&
      (!validResponseHost(isolation) ||
        !e.isolation ||
        isolation.asset_id !== e.isolation.asset_id ||
        isolation.asset_revision !== e.isolation.asset_revision ||
        isolation.host_id !== e.isolation.host_id)) ||
    (config.action !== 'isolate_host' && e.result.candidate_action !== 'block_source')
  )
    throw new Error('原策略、告警材料或评估结论不满足处置确认条件。');
  const input: DecisionResponseRequest = {
    evaluation_sha256: e.sha256,
    sensor_id: config.sensor_id,
    registration_id: config.registration_id,
    connector_id: config.connector_id,
    config_sha256: config.config_sha256,
    ttl_seconds: config.ttl_seconds,
    reason: '操作员核对编排中的原告警与设备范围',
    confirmed: true,
    ...(isolation ? { asset: { asset_id: isolation.asset_id, asset_revision: isolation.asset_revision } } : {}),
  };
  return request<DecisionResponseRecord>(
    '/decision-evaluations/' + e.id + '/response',
    'POST',
    input,
    run.step_key,
    signal,
  );
}
export async function authorizeGateway(run: PlaybookRun, policy: Binding, signal: AbortSignal) {
  if (session.current.value?.role !== 'admin') {
    return request<GatewayRecord>('/playbook-runs/' + run.id + '/gateway-review', 'POST', {}, undefined, signal);
  }
  const root = '/alerts/' + run.alert.event_id;
  const a = await session.api.request<AlertAssessment>(root + '/assessment?sha256=' + run.alert.raw_sha256, { signal });
  if (
    !validAssessment(a) ||
    a.event_id !== run.alert.event_id ||
    a.raw_sha256 !== run.alert.raw_sha256 ||
    a.spec.verdict !== 'confirmed'
  )
    throw new Error('请先保存此告警的人工确认研判。');
  return request<GatewayRecord>(
    root + '/gateway-blocks',
    'POST',
    {
      policy_id: policy.id,
      policy_revision: policy.revision,
      assessment_revision: a.revision,
      raw_sha256: run.alert.raw_sha256,
    },
    run.step_key,
    signal,
  );
}
