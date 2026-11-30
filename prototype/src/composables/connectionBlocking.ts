import { reactive } from 'vue';
import type { StatusTerm } from '../../../web/packages/shared/src/terms';

export const blockingChannels = {
  gateway: {
    label: '受控网关',
    observation: '网关回读与出侧观察',
    description: '核对限时条目的设备回读，再独立查看出侧流量。',
  },
  bypass: {
    label: '受管设备阻断',
    observation: '执行网关回读与出侧观察',
    description: '镜像采集器提供观测证据，已登记执行网关应用限时条目并回读。',
  },
} as const;

export type BlockingChannel = keyof typeof blockingChannels;

export const blockingChannelOptions = (Object.keys(blockingChannels) as BlockingChannel[]).map(value => ({
  value,
  label: blockingChannels[value].label,
}));

export const blockingSettings = reactive({ enabled: true, limit: 10 });

export const blockingScopes = ['业务应用组', '办公应用组', '测试应用组'];
export const blockingTriggers = ['规则触发', '研判后触发'];
export const followUpOptions = ['未预授权', '通知值班组', '待人工确认'];

export interface BlockingPolicy {
  id: string;
  channel: BlockingChannel;
  name: string;
  trigger: string;
  scope: string;
  observer: string;
  executor: string;
  followUp: string;
  owner: string;
  hours: number;
  expires: string;
  status: Extract<StatusTerm, '启用' | '停用'>;
}

export const blockingPolicies = reactive<BlockingPolicy[]>([
  {
    id: 'BP-001',
    channel: 'gateway',
    name: '业务入口保护',
    trigger: blockingTriggers[1]!,
    scope: blockingScopes[0]!,
    observer: '业务网关 01',
    executor: '业务网关 01',
    followUp: followUpOptions[1]!,
    owner: '林悦',
    hours: 8,
    expires: '11-29 18:00',
    status: '启用',
  },
  {
    id: 'BP-002',
    channel: 'bypass',
    name: '办公应用连接核对',
    trigger: blockingTriggers[0]!,
    scope: blockingScopes[1]!,
    observer: '办公镜像 01',
    executor: '办公网关 01',
    followUp: followUpOptions[2]!,
    owner: '陈宁',
    hours: 4,
    expires: '11-29 14:00',
    status: '停用',
  },
]);
