import { reactive } from 'vue';
import type { StatusTerm } from '../../../web/packages/shared/src/terms';

export const blockingChannels = {
  gateway: {
    label: '受控网关',
    observation: '网关回读与出侧观察',
    description: '核对限时条目的设备回读，再独立查看出侧流量。',
  },
  bypass: {
    label: '旁路 RST 注入',
    observation: '探针回执与流量观察',
    description: '核对探针回执，再查看目标连接是否仍有流量。',
  },
} as const;

export type BlockingChannel = keyof typeof blockingChannels;

export const blockingChannelOptions = (Object.keys(blockingChannels) as BlockingChannel[]).map(value => ({
  value,
  label: blockingChannels[value].label,
}));

export const blockingSettings = reactive({
  gateway: { enabled: true, limit: 10 },
  bypass: { enabled: false, limit: 6 },
});

export const blockingScopes = ['业务应用组', '办公应用组', '测试应用组'];
export const blockingTriggers = ['规则触发', '研判后触发'];
export const followUpOptions = ['未预授权', '通知值班组', '待人工确认'];

export interface BlockingPolicy {
  id: string;
  channel: BlockingChannel;
  name: string;
  trigger: string;
  scope: string;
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
    followUp: followUpOptions[2]!,
    owner: '陈宁',
    hours: 4,
    expires: '11-29 14:00',
    status: '停用',
  },
]);
