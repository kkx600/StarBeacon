<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue';
import { PlusOutlined } from '@ant-design/icons-vue';
import ListTable from '../../../web/packages/shared/src/components/ListTable.vue';
import StatePanel from '../../../web/packages/shared/src/components/StatePanel.vue';
import StatusTag from '../../../web/packages/shared/src/components/StatusTag.vue';
import { useFeedback } from '../../../web/packages/shared/src/composables/useFeedback';
import { tablePagination } from '../../../web/packages/shared/src/pagination';
import { statusTerms } from '../../../web/packages/shared/src/terms';
import {
  blockingChannels,
  blockingChannelOptions,
  blockingPolicies,
  blockingScopes,
  blockingSettings,
  blockingTriggers,
  followUpOptions,
  type BlockingChannel,
  type BlockingPolicy,
} from '../composables/connectionBlocking';
import { expiryFromDuration } from '../composables/formValues';
import type { PreviewState } from '../models';

const props = defineProps<{ state: PreviewState }>();
const emit = defineEmits<{ state: [value: PreviewState] }>();
const feedback = useFeedback();
const channel = ref<BlockingChannel>('gateway');
const draft = reactive({ ...blockingSettings, limit: blockingSettings.limit as number | null });
const current = computed(() => blockingChannels[channel.value]);
const policies = computed(() =>
  props.state === 'empty' ? [] : blockingPolicies.filter(policy => policy.channel === channel.value),
);
const columns = [
  { title: '编号', dataIndex: 'id', key: 'id', width: 74 },
  { title: '策略名称', dataIndex: 'name', key: 'name', ellipsis: true },
  { title: '执行网关', dataIndex: 'executor', key: 'executor', width: 118, ellipsis: true },
  { title: '授权截止', dataIndex: 'expires', key: 'expires', width: 119 },
  { title: '状态', key: 'status', width: 76 },
  { title: '操作', key: 'actions', width: 104, fixed: 'right' as const },
];

function saveSettings() {
  const { enabled, limit } = draft;
  if (limit === null || !Number.isInteger(limit) || limit < 1 || limit > 60) {
    feedback.error('每分钟限额需为 1–60 次。');
    return;
  }
  Object.assign(blockingSettings, { enabled, limit });
  feedback.success('连接阻断的共享参数已保存。');
}

function blankPolicy(channel: BlockingChannel) {
  return {
    name: '',
    trigger: blockingTriggers[0]!,
    scope: blockingScopes[0]!,
    observer: channel === 'gateway' ? '业务网关 01' : '办公镜像 01',
    executor: channel === 'gateway' ? '业务网关 01' : '办公网关 01',
    followUp: followUpOptions[0]!,
    hours: 1 as number | null,
    confirmed: false,
  };
}
const editing = ref<BlockingPolicy>();
const editingChannel = ref<BlockingChannel>('gateway');
const open = ref(false);
const policyDraft = ref(blankPolicy('gateway'));
const options = (values: string[]) => values.map(value => ({ value, label: value }));

function editPolicy(record?: BlockingPolicy) {
  editingChannel.value = channel.value;
  editing.value = record;
  policyDraft.value = record ? { ...record, confirmed: false } : blankPolicy(channel.value);
  open.value = true;
}
function close() {
  open.value = false;
  if (props.state === 'action' || props.state === 'detail') emit('state', 'data');
}
function savePolicy() {
  const { name, trigger, scope, observer, executor, followUp, hours, confirmed } = policyDraft.value;
  if (!confirmed || !name.trim() || hours === null || !Number.isInteger(hours) || hours < 1 || hours > 24) {
    feedback.error('请填写策略名称和 1–24 小时的有效期，并确认授权范围。');
    return;
  }
  const values = {
    name: name.trim(),
    trigger,
    scope,
    observer,
    executor: editingChannel.value === 'gateway' ? observer : executor,
    followUp,
    hours,
    owner: '陈宁',
    expires: expiryFromDuration(`${hours} 小时`, '2026-11-29T10:30:00Z')?.slice(5, 16) ?? '—',
  };
  if (editing.value) {
    Object.assign(editing.value, values);
  } else {
    const next = blockingPolicies.length + 1;
    blockingPolicies.unshift({
      id: `BP-${String(next).padStart(3, '0')}`,
      channel: editingChannel.value,
      status: '启用',
      ...values,
    });
  }
  close();
  if (props.state === 'empty') emit('state', 'data');
  feedback.success('示例策略已保存。');
}
function togglePolicy(record: BlockingPolicy) {
  record.status = record.status === '启用' ? '停用' : '启用';
}

watch(
  () => props.state,
  state => {
    if (state === 'action') editPolicy();
    else if (state === 'detail') editPolicy(policies.value[0]);
    else open.value = false;
  },
  { immediate: true },
);
</script>

<template>
  <div class="channel-settings">
    <a-radio-group v-model:value="channel" aria-label="设置通道">
      <a-radio-button v-for="option in blockingChannelOptions" :key="option.value" :value="option.value">
        {{ option.label }}
      </a-radio-button>
    </a-radio-group>
    <p class="muted channel-description">{{ current.description }}</p>
    <a-form layout="vertical" class="channel-form">
      <a-form-item label="连接阻断总开关" html-for="blocking-enabled">
        <a-switch
          id="blocking-enabled"
          v-model:checked="draft.enabled"
          checked-children="启用"
          un-checked-children="停用"
        />
      </a-form-item>
      <a-form-item label="共享每分钟限额" html-for="blocking-limit">
        <a-input-number id="blocking-limit" v-model:value="draft.limit" :min="1" :max="60" class="full-width">
          <template #addonAfter>次</template>
        </a-input-number>
      </a-form-item>
      <a-form-item label="核对依据">
        <span class="observation">{{ current.observation }}</span>
      </a-form-item>
    </a-form>
    <a-button type="primary" @click="saveSettings">保存参数</a-button>
  </div>

  <section class="channel-policies">
    <header>
      <h3>{{ current.label }}策略</h3>
      <a-button size="small" @click="editPolicy()"><PlusOutlined />新建策略</a-button>
    </header>
    <ListTable v-if="policies.length" :columns="columns" :data-source="policies" :pagination="tablePagination()">
      <template #bodyCell="{ column, record, text }">
        <span v-if="column.key === 'id' || column.key === 'expires'" class="tabular">{{ text }}</span>
        <StatusTag v-else-if="column.key === 'status'" :value="record.status" :tone="statusTerms[record.status]" />
        <a-space v-else-if="column.key === 'actions'" :size="4">
          <a-button type="link" size="small" @click="editPolicy(record)">编辑</a-button>
          <a-button type="link" size="small" @click="togglePolicy(record)">
            {{ record.status === '启用' ? '停用' : '启用' }}
          </a-button>
        </a-space>
      </template>
    </ListTable>
    <StatePanel v-else empty title="暂无阻断策略" />
  </section>

  <a-modal
    :open="open"
    :title="editing ? '编辑阻断策略' : '新建阻断策略'"
    :width="560"
    ok-text="保存策略"
    cancel-text="取消"
    :ok-button-props="{ disabled: !policyDraft.confirmed }"
    @ok="savePolicy"
    @cancel="close"
  >
    <p class="muted">{{ blockingChannels[editingChannel].label }} · 合成示例</p>
    <a-form layout="vertical">
      <a-form-item label="策略名称" html-for="blocking-policy-name" required>
        <a-input id="blocking-policy-name" v-model:value="policyDraft.name" :maxlength="40" />
      </a-form-item>
      <a-form-item label="触发条件" html-for="blocking-trigger">
        <a-select id="blocking-trigger" v-model:value="policyDraft.trigger" :options="options(blockingTriggers)" />
      </a-form-item>
      <a-form-item label="观测采集器" html-for="blocking-observer">
        <a-select
          id="blocking-observer"
          v-model:value="policyDraft.observer"
          :options="
            options(editingChannel === 'gateway' ? ['业务网关 01', '业务网关 02'] : ['办公镜像 01', '办公镜像 02'])
          "
        />
      </a-form-item>
      <a-form-item v-if="editingChannel === 'bypass'" label="已登记执行网关" html-for="blocking-executor">
        <a-select
          id="blocking-executor"
          v-model:value="policyDraft.executor"
          :options="options(['办公网关 01', '办公网关 02'])"
        />
      </a-form-item>
      <a-form-item label="资产组" html-for="blocking-scope" extra="保护名单内的对象始终排除。">
        <a-select id="blocking-scope" v-model:value="policyDraft.scope" :options="options(blockingScopes)" />
      </a-form-item>
      <a-form-item label="观察后的后续处理" html-for="blocking-follow-up">
        <a-select id="blocking-follow-up" v-model:value="policyDraft.followUp" :options="options(followUpOptions)" />
      </a-form-item>
      <a-form-item label="示例授权有效期" html-for="blocking-hours">
        <a-input-number id="blocking-hours" v-model:value="policyDraft.hours" :min="1" :max="24" class="full-width">
          <template #addonAfter>小时</template>
        </a-input-number>
      </a-form-item>
      <a-checkbox v-model:checked="policyDraft.confirmed">我已核对通道、资产组和授权期限</a-checkbox>
    </a-form>
  </a-modal>
</template>

<style scoped>
.channel-settings,
.channel-policies {
  min-width: 0;
  padding: var(--panel-inset);
}
.channel-description {
  margin: var(--related-gap) 0 var(--section-gap);
}
.channel-form {
  display: grid;
  grid-template-columns: minmax(70px, 1fr) minmax(118px, 1.2fr) minmax(112px, 1.8fr);
  gap: 0 var(--field-gap);
  max-width: 630px;
}
.channel-policies {
  border-top: 1px solid var(--line);
}
.channel-policies > header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: var(--related-gap);
  margin-bottom: var(--related-gap);
}
.channel-policies h3 {
  margin: 0;
  font-size: 14px;
}
.full-width {
  width: 100%;
}
.observation {
  font-size: 13px;
}
</style>
