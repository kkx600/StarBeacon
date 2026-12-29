import { isCount, isDateText, isRecord } from '@starbeacon/shared/utils/validate.ts';
import { session } from '../../session';
import { requestLocation } from '../approvals/responseRequests';
import type { AnalysisJob } from './analysis';

export interface AssistantAction {
  kind: 'assess_alert' | 'create_incident' | 'block_ip' | 'create_report';
  record?: string;
  verdict?: 'confirmed' | 'false_positive' | 'suspicious';
  title?: string;
  severity?: string;
  target_ip?: string;
  minutes?: number;
  period?: 'daily' | 'weekly' | 'monthly';
  date?: string;
  reason: string;
}
const resultNames = {
  assessment: '结论已登记',
  incident: '事件已创建，查看事件',
  task: '封禁任务已签发，查看任务',
  request: '已提交审批，查看处置申请',
  report: '报告正在生成，查看报告',
} as const;
export interface ActionResult {
  ordinal: number;
  kind: keyof typeof resultNames;
  object: string;
  at: string;
}
export const actionNames = {
  assess_alert: '登记告警结论',
  create_incident: '创建事件',
  block_ip: '限时封禁',
  create_report: '生成报告',
} as const;
const verdicts = { confirmed: '真实攻击', false_positive: '误报', suspicious: '可疑' } as const;
const periods = { daily: '日报', weekly: '周报', monthly: '月报' } as const;

export function describeAction(action: AssistantAction, job: AnalysisJob): string {
  const record = job.evidence.chat?.attachments.find(item => item.id === action.record)?.name ?? '此前引用的告警';
  switch (action.kind) {
    case 'assess_alert':
      return `${record}：${verdicts[action.verdict!]}`;
    case 'create_incident':
      return `${action.title}（${record}）`;
    case 'block_ip':
      return `${action.target_ip}，${action.minutes} 分钟`;
    case 'create_report':
      return `${action.date} 所在周期的${periods[action.period!]}`;
  }
}
export function resultLink(result: ActionResult) {
  const text = resultNames[result.kind];
  switch (result.kind) {
    case 'assessment':
      return { text, to: undefined };
    case 'incident':
      return { text, to: { path: '/incidents', query: { incident_id: result.object } } };
    case 'task':
      return { text, to: { path: '/response/actions', query: { task: result.object } } };
    case 'request':
      return { text, to: requestLocation };
    case 'report':
      return { text, to: { path: '/reports/records' } };
  }
}
export async function runAction(
  job: AnalysisJob,
  ordinal: number,
  body: Record<string, string>,
  signal: AbortSignal,
): Promise<ActionResult> {
  const result = await session.api.request<unknown>(`/analysis/jobs/${encodeURIComponent(job.id)}/actions/${ordinal}`, {
    method: 'POST',
    body,
    signal,
  });
  if (
    !isRecord(result) ||
    !isCount(result.ordinal) ||
    result.ordinal !== ordinal ||
    typeof result.kind !== 'string' ||
    !Object.hasOwn(resultNames, result.kind) ||
    typeof result.object !== 'string' ||
    !isDateText(result.at)
  )
    throw new Error('执行结果不完整，请刷新对话后核对。');
  return result as unknown as ActionResult;
}
