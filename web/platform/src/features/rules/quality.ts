import { isInteger } from '@starbeacon/shared/utils/validate.ts';

export const triggerNames = {
  engine: '检测引擎退出或重启',
  resources: '内存或处理器持续超过告警线',
  inspection: '检测内存不足或告警队列已满',
  alerts: '告警量激增',
} as const;
export type QualityTrigger = keyof typeof triggerNames;
const decisions = {
  quality_sustained_loss: '持续丢包',
  quality_engine_restarted: triggerNames.engine,
  quality_resources: triggerNames.resources,
  quality_inspection: triggerNames.inspection,
  quality_alert_surge: triggerNames.alerts,
} as const;
export interface QualityPolicy {
  drop_bps: number;
  increase_bps: number;
  duration_seconds: number;
  min_packets: number;
  observation_seconds: number;
  triggers?: QualityTrigger[];
  alert_ratio?: number;
  min_alerts?: number;
}
export interface QualityObservation {
  policy: QualityPolicy;
  baseline: { packets: string; drops: string };
  packets: string;
  drops: string;
  sustained_packets: string;
  decision?: string;
  rollback_task_id?: string;
}
export interface QualityDraft {
  enabled: boolean;
  drop?: number;
  increase?: number;
  duration?: number;
  packets?: number;
  observation: number;
  triggers: QualityTrigger[];
  ratio?: number;
  alerts?: number;
}
export const qualityDraft = (): QualityDraft => ({ enabled: false, observation: 60, triggers: [] });
export function qualityInput(form: QualityDraft, observation = form.observation): QualityPolicy | undefined {
  if (!form.enabled) return;
  return {
    drop_bps: Math.round(Number(form.drop) * 100),
    increase_bps: Math.round(Number(form.increase) * 100),
    duration_seconds: Number(form.duration),
    min_packets: Number(form.packets),
    observation_seconds: observation,
    ...(form.triggers.length ? { triggers: [...form.triggers] } : {}),
    ...(form.triggers.includes('alerts') ? { alert_ratio: Number(form.ratio), min_alerts: Number(form.alerts) } : {}),
  };
}
function validTriggers(q: QualityPolicy) {
  const list = q.triggers ?? [];
  if (!Array.isArray(list) || new Set(list).size !== list.length || !list.every(t => Object.hasOwn(triggerNames, t)))
    return false;
  if (!list.includes('alerts')) return q.alert_ratio === undefined && q.min_alerts === undefined;
  return isInteger(q.alert_ratio, 2, 1000) && isInteger(q.min_alerts, 1, 1_000_000);
}
export function validPolicy(q?: QualityPolicy): boolean {
  if (q === undefined) return true;
  return (
    !!q &&
    [q.drop_bps, q.increase_bps].every(n => Number.isInteger(n) && n >= 1 && n <= 10000) &&
    Number.isSafeInteger(q.min_packets) &&
    q.min_packets > 0 &&
    Number.isInteger(q.observation_seconds) &&
    q.observation_seconds >= 30 &&
    q.observation_seconds <= 3600 &&
    Number.isInteger(q.duration_seconds) &&
    q.duration_seconds > 0 &&
    q.duration_seconds <= q.observation_seconds &&
    validTriggers(q)
  );
}
export function samePolicy(a?: QualityPolicy, b?: QualityPolicy): boolean {
  return (
    a === b ||
    (!!a &&
      !!b &&
      a.drop_bps === b.drop_bps &&
      a.increase_bps === b.increase_bps &&
      a.min_packets === b.min_packets &&
      a.observation_seconds === b.observation_seconds &&
      a.duration_seconds === b.duration_seconds &&
      a.alert_ratio === b.alert_ratio &&
      a.min_alerts === b.min_alerts &&
      (a.triggers ?? []).join() === (b.triggers ?? []).join())
  );
}
export function validObservation(q?: QualityObservation) {
  if (q === undefined) return true;
  return (
    !!q &&
    !!q.policy &&
    validPolicy(q.policy) &&
    !!q.baseline &&
    [q.baseline.packets, q.baseline.drops, q.packets, q.drops, q.sustained_packets].every(
      n => typeof n === 'string' && /^\d{1,20}$/.test(n),
    ) &&
    (q.rollback_task_id === undefined || /^[a-z0-9][a-z0-9_-]{0,63}$/.test(q.rollback_task_id))
  );
}
export const qualityError = '请填写全部回退条件，持续时间不能超过观察时间。';
export const policySummary = (p: QualityPolicy) =>
  `观察 ${p.observation_seconds} 秒，丢包率达到 ${p.drop_bps / 100}%，较基线增加至少 ${p.increase_bps / 100} 个百分点，持续 ${p.duration_seconds} 秒且至少覆盖 ${p.min_packets} 个包时回退。` +
  (p.triggers?.length
    ? `同样回退的异常：${p.triggers.map(t => (t === 'alerts' ? `告警量达到基线 ${p.alert_ratio} 倍且每分钟不少于 ${p.min_alerts} 条` : triggerNames[t])).join('、')}。`
    : '');
export const qualitySummary = (q: QualityObservation) =>
  `基线丢包 ${q.baseline.drops}／${q.baseline.packets}，观察期丢包 ${q.drops}／${q.packets}，连续达标 ${q.sustained_packets} 个包。` +
  (q.decision && Object.hasOwn(decisions, q.decision)
    ? `回退原因：${decisions[q.decision as keyof typeof decisions]}。`
    : '');
