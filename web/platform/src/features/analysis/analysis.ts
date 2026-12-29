import { modelJobStates } from '@starbeacon/shared/types.ts';
import type { Overview } from '../overview/overview';
import type { ModelResult } from '../models/models';
import type { ActionResult, AssistantAction } from './actions';
import { validAttachment, type AttachmentRecord } from './attachments';
import { isDateText, isRecord } from '@starbeacon/shared/utils/validate.ts';
export type AnalysisKind = 'chat' | 'daily' | 'weekly' | 'monthly' | 'topic';
export interface AnalysisRequest {
  kind: AnalysisKind;
  provider_id: string;
  provider_revision: number;
  thread_id: string;
  parent_id: string;
  question: string;
  title?: string;
  window: { start: string; end: string };
  period: string;
  timezone: string;
  allow_context: boolean;
  purpose?: 'playbook_draft';
  attachments?: string[];
  web_search?: boolean;
}
/** 一次提问实际发送的内容，由平台在提交时记录。 */
export interface ChatContext {
  attachments: (AttachmentRecord & { sent_tokens: number })[];
  turns: number;
  dropped_turns: number;
  input_tokens: number;
  context_tokens: number;
  web_search: boolean;
}
export const draftStepNames = {
  trigger: '触发器',
  triage: 'AI 研判',
  condition: '条件',
  approval: '人工确认',
  protection: '保护名单检查',
  plugin: '联动插件',
  gateway: '网关阻断',
  verify: '核验',
  notify: '通知',
  compensate: '补偿',
} as const;
export interface DraftStep {
  kind: keyof typeof draftStepNames;
  description: string;
}
export interface AnalysisAnswer {
  summary: string;
  observations: { text: string; sources: string[] }[];
  recommendations: { text: string; sources: string[] }[];
  steps?: DraftStep[];
  /** 对话回答为 Markdown，报告与草稿没有这一项。 */
  text?: string;
  links?: { title: string; url: string }[];
  unverified?: number;
  /** 等待用户确认的操作建议，以及没有通过校验、已经去掉的数量。 */
  actions?: AssistantAction[];
  rejected_actions?: number;
}
export interface AnalysisJob {
  id: string;
  revision: number;
  request: AnalysisRequest;
  state: string;
  cancel_requested: boolean;
  template: string;
  evidence: { window: { start: string; end: string }; segments: Overview[]; sha256: string; chat?: ChatContext };
  answer: AnalysisAnswer | null;
  result: ModelResult;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  expires_at: string;
  executed?: ActionResult[];
}
export interface AnalysisSummary {
  id: string;
  kind: AnalysisKind;
  thread_id: string;
  title: string;
  state: string;
  revision: number;
  window: { start: string; end: string };
  created_at: string;
  cancel_requested: boolean;
  publication_state?: ReportPublicationState;
  publication_revision?: number;
  report_owner?: boolean;
}
export type ReportPublicationState = 'draft' | 'pending' | 'approved' | 'published';
export type ReportPublicationAction = 'submit' | 'approve' | 'return' | 'publish';
export const publicationLabels: Record<ReportPublicationState, string> = {
  draft: '草稿',
  pending: '待复核',
  approved: '已确认',
  published: '已完成',
};
export interface AnalysisThread {
  id: string;
  title: string;
  updated_at: string;
  last_job_id: string;
  state: string;
}
export interface Conversation {
  id: string;
  title: string;
  jobs: AnalysisJob[];
  next_cursor: string;
}
export interface AnalysisPage {
  items: AnalysisSummary[];
  next_cursor: string;
  model_execution_available: boolean;
}
export interface ThreadPage {
  items: AnalysisThread[];
  next_cursor: string;
}
export const kindNames: Record<AnalysisKind, string> = {
  chat: '智能对话',
  daily: '安全日报',
  weekly: '安全周报',
  monthly: '安全月报',
  topic: '安全专题报告',
};
export const stateNames: Record<string, string> = modelJobStates;
export const analysisCodes: Record<string, string> = {
  awaiting_execution: '作业等待执行',
  statistics_only: '已生成统计报告，未调用模型',
  invalid_analysis_output: '模型的回答没有通过格式与来源核对，已丢弃。可以重新提问或更换模型',
  authorization_revoked: '作业所有者已失去执行权限',
  provider_revision_changed: '模型配置修订已改变，调用未执行',
  provider_disabled: '模型已停用，调用未执行',
  provider_config_unavailable: '模型配置或凭据异常，调用未执行',
  analysis_input_invalid: '分析输入校验未通过，调用未执行',
  queue_wait_expired: '等待执行超时，调用未执行',
  cancelled_before_execution: '作业在模型调用前取消',
  context_exceeded: '内容超出模型的上下文大小，请减少附件或新建对话',
  empty_response: '模型没有返回内容，可以重新提问',
};
export function working(state: string) {
  return state === 'queued' || state === 'running';
}
export function totalAlerts(job: AnalysisJob) {
  return job.evidence.segments.reduce((sum, s) => sum + BigInt(s.events.total), 0n).toString();
}
function id(value: unknown) {
  return typeof value === 'string' && /^[a-zA-Z0-9_-]{1,128}$/.test(value);
}
function cursor(value: unknown) {
  return value === '' || id(value);
}
function text(value: unknown, maximum: number) {
  return typeof value === 'string' && [...value].length <= maximum;
}
function window(value: unknown): value is { start: string; end: string } {
  return (
    isRecord(value) &&
    isDateText(value.start) &&
    isDateText(value.end) &&
    Date.parse(String(value.end)) > Date.parse(String(value.start))
  );
}
function count(value: unknown) {
  return typeof value === 'string' && /^(0|[1-9][0-9]{0,18})$/.test(value) && BigInt(value) <= 9223372036854775807n;
}
function state(value: unknown) {
  return typeof value === 'string' && Object.hasOwn(stateNames, value);
}
function kind(value: unknown) {
  return typeof value === 'string' && Object.hasOwn(kindNames, value);
}
export function validPublication(value: unknown): value is ReportPublicationState {
  return typeof value === 'string' && Object.hasOwn(publicationLabels, value);
}
function unique(values: unknown[]) {
  return new Set(values).size === values.length;
}
export function validPage(value: unknown, limit = 50): value is AnalysisPage {
  return (
    isRecord(value) &&
    typeof value.model_execution_available === 'boolean' &&
    cursor(value.next_cursor) &&
    Array.isArray(value.items) &&
    value.items.length <= limit &&
    unique(value.items.map(row => (isRecord(row) ? row.id : null))) &&
    value.items.every(
      row =>
        isRecord(row) &&
        id(row.id) &&
        kind(row.kind) &&
        state(row.state) &&
        Number.isSafeInteger(row.revision) &&
        Number(row.revision) > 0 &&
        cursor(row.thread_id) &&
        text(row.title, 80) &&
        window(row.window) &&
        isDateText(row.created_at) &&
        typeof row.cancel_requested === 'boolean' &&
        (row.publication_state === undefined || validPublication(row.publication_state)) &&
        (row.publication_revision === undefined ||
          (Number.isSafeInteger(row.publication_revision) && Number(row.publication_revision) > 0)) &&
        (row.report_owner === undefined || typeof row.report_owner === 'boolean'),
    )
  );
}
export function validThreads(value: unknown, limit = 20): value is ThreadPage {
  return (
    isRecord(value) &&
    cursor(value.next_cursor) &&
    Array.isArray(value.items) &&
    value.items.length <= limit &&
    unique(value.items.map(row => (isRecord(row) ? row.id : null))) &&
    value.items.every(
      row =>
        isRecord(row) &&
        id(row.id) &&
        text(row.title, 80) &&
        isDateText(row.updated_at) &&
        id(row.last_job_id) &&
        state(row.state),
    )
  );
}
export function validConversation(value: unknown, expectedID: string): value is Conversation {
  return (
    isRecord(value) &&
    value.id === expectedID &&
    id(value.id) &&
    text(value.title, 80) &&
    cursor(value.next_cursor) &&
    Array.isArray(value.jobs) &&
    value.jobs.length <= 10 &&
    unique(value.jobs.map(job => (isRecord(job) ? job.id : null))) &&
    value.jobs.every(job => validJob(job) && job.request.kind === 'chat' && job.request.thread_id === expectedID)
  );
}
export function validJob(value: unknown): value is AnalysisJob {
  if (
    !isRecord(value) ||
    !id(value.id) ||
    !state(value.state) ||
    !Number.isSafeInteger(value.revision) ||
    Number(value.revision) < 1 ||
    typeof value.cancel_requested !== 'boolean' ||
    !isDateText(value.created_at) ||
    !isDateText(value.expires_at) ||
    !isRecord(value.request) ||
    !kind(value.request.kind) ||
    (value.request.kind === 'topic' && (!text(value.request.title, 80) || !String(value.request.title).trim())) ||
    !window(value.request.window) ||
    !isRecord(value.result) ||
    !state(value.result.state) ||
    !text(value.result.code, 128) ||
    !isRecord(value.evidence) ||
    !window(value.evidence.window) ||
    typeof value.evidence.sha256 !== 'string' ||
    !/^[a-f0-9]{64}$/.test(value.evidence.sha256)
  )
    return false;
  const segments = value.evidence.segments;
  const draft = value.request.purpose === 'playbook_draft';
  if (
    !Array.isArray(segments) ||
    (draft ? segments.length !== 0 : segments.length < 1 || segments.length > 2) ||
    (draft
      ? value.request.kind !== 'chat' || value.template !== 'playbook-draft.v1'
      : value.request.purpose !== undefined)
  )
    return false;
  let boundary = value.evidence.window.start;
  for (const s of segments) {
    if (
      !isRecord(s) ||
      !window(s.window) ||
      s.window.start !== boundary ||
      !isDateText(s.observed_at) ||
      !isRecord(s.events) ||
      !isRecord(s.inventory) ||
      !count(s.events.total) ||
      !(['assets', 'groups', 'networks', 'sensors', 'online', 'offline', 'disabled'] as const).every(key =>
        count((s.inventory as Record<string, unknown>)[key]),
      )
    )
      return false;
    for (const key of ['severity', 'protocols', 'rules', 'sensors'] as const) {
      const distribution = s.events[key];
      if (
        !isRecord(distribution) ||
        !count(distribution.other) ||
        !count(distribution.error_upper_bound) ||
        !Array.isArray(distribution.buckets) ||
        distribution.buckets.length > 10 ||
        !distribution.buckets.every(b => isRecord(b) && text(b.key, 128) && count(b.count))
      )
        return false;
    }
    boundary = s.window.end;
  }
  if (
    (!draft && boundary !== value.evidence.window.end) ||
    value.request.window.start !== value.evidence.window.start ||
    value.request.window.end !== value.evidence.window.end
  )
    return false;
  const sent = value.evidence.chat;
  if (
    sent !== undefined &&
    (!isRecord(sent) ||
      !Array.isArray(sent.attachments) ||
      !sent.attachments.every(validAttachment) ||
      !['turns', 'dropped_turns', 'input_tokens', 'context_tokens'].every(key => Number.isSafeInteger(sent[key])))
  )
    return false;
  const usage = value.result.usage;
  if (
    usage !== null &&
    (!isRecord(usage) ||
      !['input_tokens', 'output_tokens', 'total_tokens'].every(
        key => Number.isSafeInteger(usage[key]) && Number(usage[key]) >= 0,
      ) ||
      Number(usage.input_tokens) + Number(usage.output_tokens) !== usage.total_tokens)
  )
    return false;
  if (
    value.result.duration_ms != null &&
    (!Number.isSafeInteger(value.result.duration_ms) || Number(value.result.duration_ms) < 0)
  )
    return false;
  const answer = value.answer;
  if (answer === null) return true;
  if (
    !isRecord(answer) ||
    !text(answer.summary, 1200) ||
    !Array.isArray(answer.observations) ||
    !Array.isArray(answer.recommendations) ||
    answer.observations.length > 10 ||
    answer.recommendations.length > 10
  )
    return false;
  if (draft) {
    return (
      text(answer.summary, 240) &&
      !!answer.summary &&
      answer.observations.length === 0 &&
      answer.recommendations.length === 0 &&
      Array.isArray(answer.steps) &&
      answer.steps.length >= 1 &&
      answer.steps.length <= 12 &&
      answer.steps[0]?.kind === 'trigger' &&
      answer.steps.every(
        step =>
          isRecord(step) &&
          typeof step.kind === 'string' &&
          Object.hasOwn(draftStepNames, step.kind) &&
          text(step.description, 240) &&
          !!step.description,
      )
    );
  }
  if (answer.steps !== undefined) return false;
  if (answer.text !== undefined)
    return (
      value.request.kind === 'chat' &&
      typeof answer.text === 'string' &&
      !!answer.text &&
      (answer.links === undefined ||
        (Array.isArray(answer.links) &&
          answer.links.every(
            link =>
              isRecord(link) && text(link.title, 200) && typeof link.url === 'string' && /^https?:\/\//.test(link.url),
          )))
    );
  const sources = new Set(analysisFacts(value as unknown as AnalysisJob).map(f => f.id));
  return [...answer.observations, ...answer.recommendations].every(
    row =>
      isRecord(row) &&
      text(row.text, 512) &&
      Array.isArray(row.sources) &&
      row.sources.length > 0 &&
      row.sources.length <= 5 &&
      unique(row.sources) &&
      row.sources.every(source => typeof source === 'string' && sources.has(source)),
  );
}
export function analysisFacts(job: AnalysisJob) {
  if (job.request.purpose === 'playbook_draft') return [];
  const facts = [
    { id: 'window', label: '完整统计范围', value: `${job.evidence.window.start} — ${job.evidence.window.end}` },
    { id: 'alerts.total', label: '已索引告警总数', value: totalAlerts(job) },
  ];
  for (const [sIndex, s] of job.evidence.segments.entries()) {
    facts.push({ id: `segment.${sIndex}.window`, label: '分段统计范围', value: `${s.window.start} — ${s.window.end}` });
    for (const key of ['severity', 'protocols', 'rules', 'sensors'] as const) {
      const label = key === 'severity' ? '告警级别' : key === 'protocols' ? '协议' : key === 'rules' ? '规则' : '探针';
      facts.push(
        { id: `segment.${sIndex}.${key}.other`, label: label + '分布其他数量', value: s.events[key].other },
        { id: `segment.${sIndex}.${key}.error`, label: label + '分布误差上界', value: s.events[key].error_upper_bound },
      );
      s.events[key].buckets.forEach((b, index) =>
        facts.push({ id: `segment.${sIndex}.${key}.${index}`, label: label + '：' + b.key, value: b.count }),
      );
    }
  }
  const latest = job.evidence.segments.at(-1)!;
  facts.push(
    { id: 'inventory.assets', label: '登记资产（生成时）', value: latest.inventory.assets },
    { id: 'inventory.online', label: '在线探针（生成时）', value: latest.inventory.online },
    { id: 'inventory.offline', label: '离线探针（生成时）', value: latest.inventory.offline },
    { id: 'observed_at', label: '末段观测时间', value: latest.observed_at },
  );
  return facts;
}
export function blankRequest(kind: AnalysisKind): AnalysisRequest {
  return {
    kind,
    provider_id: '',
    provider_revision: 0,
    thread_id: '',
    parent_id: '',
    question: '',
    window: { start: '0001-01-01T00:00:00Z', end: '0001-01-01T00:00:00Z' },
    period: '',
    timezone: '',
    allow_context: false,
  };
}
