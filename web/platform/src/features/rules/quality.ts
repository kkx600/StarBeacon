export interface QualityPolicy {
  drop_bps: number;
  increase_bps: number;
  duration_seconds: number;
  min_packets: number;
  observation_seconds: number;
}
export interface QualityObservation {
  policy: QualityPolicy;
  baseline: { packets: string; drops: string };
  packets: string;
  drops: string;
  sustained_packets: string;
  rollback_task_id?: string;
}
export interface QualityDraft {
  enabled: boolean;
  drop?: number;
  increase?: number;
  duration?: number;
  packets?: number;
  observation: number;
}
export const qualityDraft = (): QualityDraft => ({ enabled: false, observation: 60 });
export function qualityInput(form: QualityDraft, observation = form.observation): QualityPolicy | undefined {
  if (!form.enabled) return;
  return {
    drop_bps: Math.round(Number(form.drop) * 100),
    increase_bps: Math.round(Number(form.increase) * 100),
    duration_seconds: Number(form.duration),
    min_packets: Number(form.packets),
    observation_seconds: observation,
  };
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
    q.duration_seconds <= q.observation_seconds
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
      a.duration_seconds === b.duration_seconds)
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
  `观察 ${p.observation_seconds} 秒，丢包率达到 ${p.drop_bps / 100}%，较基线增加至少 ${p.increase_bps / 100} 个百分点，持续 ${p.duration_seconds} 秒且至少覆盖 ${p.min_packets} 个包。`;
export const qualitySummary = (q: QualityObservation) =>
  `基线丢包 ${q.baseline.drops}／${q.baseline.packets}，观察期丢包 ${q.drops}／${q.packets}，连续达标 ${q.sustained_packets} 个包。`;
