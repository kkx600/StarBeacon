import { ref, shallowRef } from 'vue';
import type { StatusTerm } from '../../../web/packages/shared/src/terms';
import type { BlockingChannel } from './connectionBlocking';

export const reviewRoles = ['安全分析员', '响应审批员', '租户管理员'] as const;

interface AutomationDraft {
  severity: string;
  rule: string;
  assetGroup: string;
  network: string;
  verdict: string;
  confidence: number | null;
  cooldown: number | null;
  perHour: number | null;
  unmatchedBranch: string;
  firstRole: string;
  secondRole: string;
  approvalMinutes: number | null;
  timeoutBranch: string;
  channel: BlockingChannel;
  actionMinutes: number | null;
  compensation: string;
}

// 草稿只在原型会话中保存。运行记录引用各自固定的发布修订。
export const automationDraft = shallowRef<AutomationDraft>({
  severity: '高危',
  rule: 'H-001 高危访问',
  assetGroup: '业务应用组',
  network: '业务网络',
  verdict: '真实攻击',
  confidence: 90,
  cooldown: 20,
  perHour: 12,
  unmatchedBranch: '转人工复核',
  firstRole: reviewRoles[0],
  secondRole: reviewRoles[1],
  approvalMinutes: 15,
  timeoutBranch: '结束并通知',
  channel: 'gateway',
  actionMinutes: 5,
  compensation: '通知值班组复核',
});

export type RunMode = '自动运行' | '人工启动' | '演练';
type Review = {
  role: string;
  reviewer: string;
  status: Extract<StatusTerm, '待确认' | '未执行' | '已确认' | '已驳回'>;
  time: string;
};
type Compensation = { name: string; status: Extract<StatusTerm, '已撤销' | '结果未知'>; note: string };
interface PreviewRun {
  id: string;
  mode: RunMode;
  revision: number;
  source: string;
  time: string;
  branch: string;
  step: string;
  status: StatusTerm;
  reviews: Review[];
  compensation: Compensation[];
  receipt: string;
  observation: string;
}

// 切换工作区时保留本次原型会话的运行记录。
export const playbookRuns = ref<PreviewRun[]>([
  {
    id: 'RUN-105',
    mode: '自动运行',
    revision: 3,
    source: 'ALT-042',
    time: '11-29 10:04',
    branch: '保护名单核对通过，研判达到触发条件',
    step: '等待第二人确认',
    status: '待确认',
    reviews: [
      { role: '安全分析员', reviewer: '林悦', status: '已确认', time: '10:06' },
      { role: '响应审批员', reviewer: '陈宁', status: '待确认', time: '10:21 前' },
    ],
    compensation: [],
    receipt: '等待全部确认，在此之前未执行。',
    observation: '等待执行后再独立观察。',
  },
  {
    id: 'RUN-104',
    mode: '自动运行',
    revision: 3,
    source: 'ALT-038',
    time: '11-29 09:55',
    branch: '条件满足，按顺序确认',
    step: '回读与流量观察',
    status: '已完成',
    reviews: [
      { role: '安全分析员', reviewer: '林悦', status: '已确认', time: '09:59' },
      { role: '响应审批员', reviewer: '陈宁', status: '已确认', time: '10:05' },
    ],
    compensation: [],
    receipt: '受控网关回读已验证，见阻断记录 BLK-004。',
    observation: '观察窗内无后续流量。',
  },
  {
    id: 'RUN-103',
    mode: '自动运行',
    revision: 3,
    source: 'ALT-036',
    time: '11-29 09:50',
    branch: '条件满足，执行阶段由值班员取消',
    step: '补偿待复核',
    status: '已取消',
    reviews: [
      { role: '安全分析员', reviewer: '林悦', status: '已确认', time: '09:53' },
      { role: '响应审批员', reviewer: '陈宁', status: '已确认', time: '09:57' },
    ],
    compensation: [
      { name: '撤销后续通知安排', status: '已撤销', note: '收到取消回执。' },
      { name: '核对网关限时租约', status: '结果未知', note: '缺少解除回读，交值班组复核。' },
    ],
    receipt: '受控网关曾返回条目回执，取消后等待解除回读。',
    observation: '观察数据不足，待人工核查。',
  },
  {
    id: 'RUN-102',
    mode: '自动运行',
    revision: 3,
    source: 'ALT-029',
    time: '11-29 09:43',
    branch: '命中保护名单，转人工复核',
    step: '人工复核',
    status: '待复核',
    reviews: [],
    compensation: [],
    receipt: '未执行受控动作。',
    observation: '等待人工补充证据。',
  },
  {
    id: 'RUN-101',
    mode: '人工启动',
    revision: 2,
    source: '值班员林悦',
    time: '11-29 09:30',
    branch: '人工发起检查',
    step: '告警复核',
    status: '已完成',
    reviews: [],
    compensation: [],
    receipt: '仅核对告警信息。',
    observation: '已登记复核说明。',
  },
]);
