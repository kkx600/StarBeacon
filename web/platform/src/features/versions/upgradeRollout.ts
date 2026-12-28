import { upgradeSteps } from '@starbeacon/shared/upgrades.ts';
import { isCount, isDateText, isID, isRecord } from '@starbeacon/shared/utils/validate.ts';

export const upgradeProducts = { collector: '采集器程序', engine: '检测引擎' } as const;
export type UpgradeProduct = keyof typeof upgradeProducts;
export interface UpgradeSpec {
  name: string;
  product: UpgradeProduct;
  version?: string;
  sensors: string[];
  auto_rollback: boolean;
  canary_count: number;
  batch_size: number;
  observation_seconds: number;
  timeout_seconds: number;
}
export interface UpgradeTarget {
  ordinal: number;
  batch: number;
  sensor_id: string;
  sensor_name: string;
  state: keyof typeof targetStates;
  code: string;
  message: string;
  from_version: string;
  to_version: string;
  started_at: string | null;
  upgraded_at: string | null;
  finished_at: string | null;
}
export interface UpgradeRollout {
  id: string;
  spec: UpgradeSpec;
  creator_name: string;
  state: keyof typeof rolloutStates;
  code: string;
  current_batch: number;
  created_at: string;
  deadline: string;
  observation_started_at: string | null;
  finished_at: string | null;
  stop_reason: string;
  targets?: UpgradeTarget[];
}
export const rolloutStates = {
  running: { value: '正在升级', tone: 'info' },
  observing: { value: '正在观察', tone: 'info' },
  stopping: { value: '正在停止', tone: 'warning' },
  succeeded: { value: '全部完成', tone: 'success' },
  stopped: { value: '已停止', tone: 'neutral' },
  blocked: { value: '异常停止', tone: 'danger' },
} as const;
export const targetStates = {
  queued: { value: '等待', tone: 'neutral' },
  active: { value: '准备开始', tone: 'info' },
  sending: { value: '传送升级包', tone: 'info' },
  running: { value: '正在升级', tone: 'info' },
  observing: { value: '正在观察', tone: 'info' },
  reverting: { value: '正在回退', tone: 'warning' },
  succeeded: { value: '已升级', tone: 'success' },
  failed: { value: '没有成功', tone: 'danger' },
  reverted: { value: '已回退', tone: 'warning' },
  revert_failed: { value: '回退失败', tone: 'danger' },
  stopped: { value: '没有开始', tone: 'neutral' },
} as const;
const codes: Record<string, string> = {
  operator_stopped: '管理员停止，不再开始后面的采集器。',
  deadline_exceeded: '超过执行期限，不再开始后面的采集器。',
  owner_unavailable: '创建人的账号已停用或不再是管理员。',
  target_failed: '有采集器没有升级成功，后面的批次没有开始。',
  target_anomaly: '有采集器升级后运行异常，后面的批次没有开始。',
  console_disconnected: '采集器没有建立管理通道，没有开始升级',
  upgrade_timeout: '15 分钟内没有得到结果，请到采集器主机上查看状态',
  already_current: '已经是最新版本，没有改动',
  observation_incomplete: '升级成功，任务停止时还没有观察完',
  heartbeat_lost: '升级后没有心跳',
  version_changed: '运行的版本不是目标版本',
  engine_health_failed: '检测引擎没有正常检测',
  resources_exceeded: '内存或处理器超过告警线',
  packet_loss: '丢包率比升级前明显升高',
  errors_reported: '采集器报告了新的错误',
  sensor_identity_changed: '采集器已停用或重新注册',
};
export const rolloutNote = (item: UpgradeRollout) => codes[item.code] ?? '';
// 升级过程中的说明是采集器返回的阶段名称。
export const targetNote = (item: UpgradeTarget) =>
  upgradeSteps.find(step => step.phase === item.message)?.title ?? (item.message || codes[item.code] || '');
export const finished = (item: UpgradeRollout) => item.finished_at !== null;

const optionalDate = (v: unknown) => v === null || isDateText(v);
function validTarget(v: unknown): v is UpgradeTarget {
  return (
    isRecord(v) &&
    isCount(v.ordinal) &&
    isCount(v.batch) &&
    isID(v.sensor_id) &&
    [v.sensor_name, v.code, v.message, v.from_version, v.to_version].every(s => typeof s === 'string') &&
    Object.hasOwn(targetStates, String(v.state)) &&
    [v.started_at, v.upgraded_at, v.finished_at].every(optionalDate)
  );
}
export function validUpgradeRollout(v: unknown): v is UpgradeRollout {
  if (!isRecord(v) || !isRecord(v.spec)) return false;
  const s = v.spec;
  return (
    isID(v.id) &&
    typeof s.name === 'string' &&
    Object.hasOwn(upgradeProducts, String(s.product)) &&
    Array.isArray(s.sensors) &&
    s.sensors.every(isID) &&
    [s.canary_count, s.batch_size, s.observation_seconds, s.timeout_seconds, v.current_batch].every(isCount) &&
    Object.hasOwn(rolloutStates, String(v.state)) &&
    [v.creator_name, v.code, v.stop_reason].every(t => typeof t === 'string') &&
    isDateText(v.created_at) &&
    isDateText(v.deadline) &&
    optionalDate(v.observation_started_at) &&
    optionalDate(v.finished_at) &&
    (v.targets === undefined || (Array.isArray(v.targets) && v.targets.every(validTarget)))
  );
}
export const productVersion = (spec: UpgradeSpec) =>
  spec.product === 'collector' ? `采集器 ${spec.version}` : '检测引擎';
