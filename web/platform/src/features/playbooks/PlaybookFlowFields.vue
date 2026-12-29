<script setup lang="ts">
import { computed } from 'vue';
import { InputNumber, Select } from 'ant-design-vue';
import type { SelectValue } from 'ant-design-vue/es/select';
import ApprovalLevels from '../approvals/ApprovalLevels.vue';
import { approvalLevels, encodeLevels } from '../approvals/approvers';
import {
  verdictNames,
  type Automation,
  type PlaybookOption,
  type Step,
  type StepFlow,
  type Verdict,
} from './playbooks';

const props = defineProps<{
  step: Step;
  flow: StepFlow;
  automation: Automation;
  steps: Step[];
  approvers: PlaybookOption[];
  channels: PlaybookOption[];
  disabled?: boolean;
}>();
const levels = [
  { value: 'observe', label: '观察' },
  { value: 'approval', label: '人机协同' },
  { value: 'conditional', label: '条件自动' },
  { value: 'full', label: '全自动' },
];
const triggerFilters = [
  { key: 'rule_ids', label: '规则编号' },
  { key: 'rule_families', label: '规则族' },
  { key: 'asset_groups', label: '资产组编号' },
  { key: 'network_domains', label: '网络域' },
] as const;
const reviewers = computed({
  get: () => approvalLevels(props.flow.approval_count ?? 1, props.flow.approver_ids),
  set: value => {
    props.flow.approval_count = value.length;
    props.flow.approver_ids = encodeLevels(value);
  },
});
const conditions = [
  { value: 'confirmed', label: '研判为真实攻击' },
  { value: 'high_severity', label: '告警为高危及以上' },
  { value: 'confidence_met', label: '模型置信度达到门槛' },
];
const compensation = [
  { value: 'expiry', label: '到期解除并回读' },
  { value: 'release', label: '立即解除并回读' },
];
const verdicts = Object.entries(verdictNames).map(([value, label]) => ({ value: value as Verdict, label }));
const action = computed(() => props.step.kind === 'plugin' || props.step.kind === 'gateway');
const targets = computed(() =>
  props.steps.flatMap(row =>
    row.flow && row.kind !== 'trigger' && row.flow.id !== props.flow.id
      ? [{ value: row.flow.id, label: row.name + ' · ' + row.flow.id }]
      : [],
  ),
);
const exitFields = computed(
  () =>
    [
      { key: 'next', label: props.step.kind === 'condition' ? '满足时进入' : '下一步', required: true },
      ...(props.step.kind === 'condition'
        ? [{ key: 'otherwise' as const, label: '不满足时进入', required: true }]
        : []),
      { key: 'on_timeout', label: '超时后进入', required: false },
      { key: 'on_failure', label: '失败后进入', required: false },
    ] as const,
);
function routeVerdict(verdict: Verdict, value: SelectValue) {
  props.flow.verdict_routes = [
    ...(props.flow.verdict_routes ?? []).filter(route => route.verdict !== verdict),
    ...(typeof value === 'string' && value ? [{ verdict, next: value }] : []),
  ];
}
function setScope(side: 'sources' | 'destinations', value: SelectValue) {
  props.flow.scope = { sources: [], destinations: [], ...props.flow.scope, [side]: value };
}
</script>

<template>
  <template v-if="step.kind === 'trigger'">
    <label for="flow-level">编排自动化级别</label>
    <Select id="flow-level" v-model:value="automation.level" :options="levels" :disabled="disabled" />
    <template v-for="item in triggerFilters" :key="item.key">
      <label :for="'flow-' + item.key">{{ item.label }}</label>
      <Select
        :id="'flow-' + item.key"
        v-model:value="automation[item.key]"
        mode="tags"
        placeholder="全部，输入后按回车添加条件"
        :disabled="disabled"
      />
    </template>
    <label for="flow-verdicts">研判结论</label>
    <Select
      id="flow-verdicts"
      v-model:value="automation.verdicts"
      mode="multiple"
      :options="verdicts"
      placeholder="全部"
      :disabled="disabled"
    />
    <div class="flow-pair">
      <label
        >置信度下限
        <InputNumber
          v-model:value="automation.minimum_confidence"
          :min="0"
          :max="1"
          :step="0.05"
          :disabled="disabled"
        />
      </label>
      <label
        >每小时启动上限
        <InputNumber v-model:value="automation.max_hourly_runs" :min="1" :max="60" :disabled="disabled" />
      </label>
      <label
        >冷却间隔（秒）
        <InputNumber v-model:value="automation.cooldown_seconds" :min="30" :max="86400" :disabled="disabled" />
      </label>
    </div>
  </template>

  <template v-if="step.kind === 'condition'">
    <label for="flow-condition">判断条件</label>
    <Select id="flow-condition" v-model:value="flow.condition" :options="conditions" :disabled="disabled" />
  </template>
  <template v-if="step.kind === 'approval'">
    <span>审批级别</span>
    <ApprovalLevels v-model:levels="reviewers" :approvers="approvers" :disabled="disabled" />
    <p class="muted">各级由不同的人依次确认。联动设备的决策策略指定了审批人时，以策略为准。</p>
  </template>
  <template v-if="action">
    <label for="flow-sources">来源网段</label>
    <Select
      id="flow-sources"
      :value="flow.scope?.sources"
      mode="tags"
      placeholder="输入 CIDR 后按回车"
      :disabled="disabled"
      @update:value="value => setScope('sources', value)"
    />
    <label for="flow-destinations">目的网段</label>
    <Select
      id="flow-destinations"
      :value="flow.scope?.destinations"
      mode="tags"
      placeholder="输入 CIDR 后按回车"
      :disabled="disabled"
      @update:value="value => setScope('destinations', value)"
    />
  </template>
  <template v-if="step.kind === 'compensate'">
    <label for="flow-undo">补偿方式</label>
    <Select id="flow-undo" v-model:value="flow.compensation" :options="compensation" :disabled="disabled" />
  </template>
  <template v-if="step.kind === 'notify'">
    <label for="flow-channels">通知渠道</label>
    <Select
      id="flow-channels"
      v-model:value="flow.channel_ids"
      mode="multiple"
      :options="channels.map(item => ({ value: item.id, label: item.name }))"
      placeholder="留空时使用处置通知订阅"
      :disabled="disabled"
    />
  </template>
  <template v-if="step.kind !== 'end'">
    <template v-for="exit in exitFields" :key="exit.key">
      <label :for="'flow-' + exit.key">{{ exit.label }}</label>
      <Select
        :id="'flow-' + exit.key"
        v-model:value="flow[exit.key]"
        :options="targets"
        :allow-clear="!exit.required"
        :disabled="disabled"
        :placeholder="exit.required ? '选择步骤' : '结束运行'"
      />
    </template>
    <template v-if="step.kind === 'triage'">
      <template v-for="verdict in verdicts" :key="verdict.value">
        <label :for="'flow-' + verdict.value">{{ verdict.label }}时进入</label>
        <Select
          :id="'flow-' + verdict.value"
          :value="flow.verdict_routes?.find(item => item.verdict === verdict.value)?.next"
          :options="targets"
          allow-clear
          placeholder="下一步"
          :disabled="disabled"
          @update:value="value => routeVerdict(verdict.value, value)"
        />
      </template>
    </template>
    <div class="flow-pair">
      <label
        >步内时限（秒）
        <InputNumber v-model:value="flow.timeout_seconds" :min="1" :max="3600" :disabled="disabled" />
      </label>
      <label
        >最大尝试次数
        <InputNumber v-model:value="flow.max_attempts" :min="1" :max="4" :disabled="disabled" />
      </label>
    </div>
  </template>
</template>

<style scoped>
.flow-pair {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: var(--related-gap);
}
.flow-pair label {
  display: grid;
  gap: var(--related-gap);
}
.flow-pair :deep(.ant-input-number) {
  width: 100%;
}
</style>
