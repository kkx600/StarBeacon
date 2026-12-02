<script setup lang="ts">
import { computed, reactive, ref, shallowRef, watch } from 'vue';
import {
  Descriptions as ADescriptions,
  InputNumber as AInputNumber,
  Modal as AModal,
  Select as ASelect,
} from 'ant-design-vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { formatTime } from '@starbeacon/shared/types.ts';
import { session } from '../../session';

const ADescriptionsItem = ADescriptions.Item;
interface Sample {
  event_id: string;
  sensor_id: string;
  sampled_at: string;
}
interface MarkedFrame {
  original_ordinal: string;
  captured_at: string;
}
interface Trace {
  event_id: string;
  sensor_id: string;
  can_annotate: boolean;
  evidence: { scope: 'session' | 'transaction'; archive_id: string; first: MarkedFrame; ready: MarkedFrame } | null;
  source_observed_at: string;
  ingress_at: string;
  sampled_at: string;
  written_at: string | null;
  searchable_at: string | null;
  provider_accepted_at: string | null;
  first_failure_at: string | null;
}
const props = defineProps<{ samples: Sample[] }>();
const emit = defineEmits<{ close: []; annotated: [] }>();
const selected = ref(props.samples[0]?.event_id ?? ''),
  retry = ref(0);
const trace = shallowRef<Trace>();
const loading = ref(false),
  saving = ref(false),
  editing = ref(false),
  failure = ref(''),
  saveFailure = ref('');
const input = reactive({ archive_id: '', first_frame: 1, ready_frame: 1, scope: 'transaction' });
const scopes = [
  { value: 'transaction', label: '事务' },
  { value: 'session', label: '会话' },
];
const choices = computed(() =>
  props.samples.map(sample => ({
    label: `${formatTime(sample.sampled_at)} · ${sample.event_id}`,
    value: sample.event_id,
  })),
);
const path = computed(() => `/pipeline-latency/${encodeURIComponent(selected.value)}`);
const marked = computed(() => trace.value?.evidence ?? null);
const stages = computed(() =>
  trace.value
    ? [
        {
          label: marked.value?.scope === 'session' ? '会话首包' : marked.value ? '事务首包' : '首包',
          stamp: marked.value?.first.captured_at,
        },
        { label: '证据齐备', stamp: marked.value?.ready.captured_at },
        { label: '探针读到告警', stamp: trace.value.source_observed_at },
        { label: '平台接收', stamp: trace.value.ingress_at },
        { label: '样本登记', stamp: trace.value.sampled_at },
        { label: '索引写入', stamp: trace.value.written_at },
        { label: '确认可检索', stamp: trace.value.searchable_at },
        { label: '首个渠道受理', stamp: trace.value.provider_accepted_at },
        { label: '首次写入失败', stamp: trace.value.first_failure_at },
      ]
    : [],
);
const valid = computed(
  () => input.archive_id.trim() && input.first_frame > 0 && input.ready_frame >= input.first_frame,
);
let controller: AbortController;

watch(
  [selected, retry],
  async (_, __, onCleanup) => {
    controller = new AbortController();
    const current = controller;
    onCleanup(() => current.abort());
    trace.value = undefined;
    editing.value = false;
    loading.value = true;
    failure.value = '';
    saveFailure.value = '';
    Object.assign(input, { archive_id: '', first_frame: 1, ready_frame: 1, scope: 'transaction' });
    try {
      const found = await session.api.request<Trace>(path.value, { signal: current.signal });
      if (!current.signal.aborted) trace.value = found;
    } catch (error) {
      if (!current.signal.aborted) failure.value = error instanceof Error ? error.message : '告警样本读取失败';
    } finally {
      if (!current.signal.aborted) loading.value = false;
    }
  },
  { immediate: true },
);

async function annotate() {
  if (!valid.value || !trace.value?.can_annotate || saving.value) return;
  const current = controller;
  saving.value = true;
  saveFailure.value = '';
  try {
    const updated = await session.api.request<Trace>(path.value, {
      method: 'POST',
      body: { ...input, archive_id: input.archive_id.trim() },
      signal: current.signal,
    });
    if (current.signal.aborted) return;
    trace.value = updated;
    editing.value = false;
    emit('annotated');
  } catch (error) {
    if (!current.signal.aborted) saveFailure.value = error instanceof Error ? error.message : '原包标注未保存';
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <a-modal title="告警样本追踪" :width="760" :open="true" :footer="null" @cancel="emit('close')">
    <a-select
      v-model:value="selected"
      :options="choices"
      :disabled="saving"
      aria-label="选择告警样本"
      show-search
      option-filter-prop="label"
      class="sample-select section-gap"
    />
    <StatePanel :loading="loading" :error="failure" @retry="retry++">
      <template v-if="trace">
        <a-descriptions bordered :column="2" size="small">
          <a-descriptions-item label="探针编号" :span="2">
            <span class="technical">{{ trace.sensor_id }}</span>
          </a-descriptions-item>
          <a-descriptions-item
            v-for="(stage, index) in stages"
            :key="stage.label"
            :label="stage.label"
            :span="index === stages.length - 1 ? 2 : 1"
          >
            {{ stage.stamp ? formatTime(stage.stamp) : '未提供' }}
          </a-descriptions-item>
          <a-descriptions-item v-if="marked" label="原包标注" :span="2">
            <span class="technical">{{ marked.archive_id }}</span> · 原序号 {{ marked.first.original_ordinal }} 至
            {{ marked.ready.original_ordinal }}
          </a-descriptions-item>
        </a-descriptions>
        <p class="page-description section-gap">
          首包与证据齐备来自标注原包。探针和平台各自记录时间，页面按同一时钟计算分段时延。
        </p>
        <a-button v-if="trace.can_annotate && !editing" @click="editing = true">标注原包</a-button>
        <a-form v-if="editing" layout="vertical" :model="input" @finish="annotate">
          <a-form-item label="同一探针的归档编号" required>
            <a-input v-model:value="input.archive_id" :maxlength="64" :disabled="saving" aria-label="归档编号" />
          </a-form-item>
          <div class="trace-form">
            <a-form-item label="首包范围">
              <a-select v-model:value="input.scope" :options="scopes" :disabled="saving" aria-label="首包范围" />
            </a-form-item>
            <a-form-item label="首包帧编号" required>
              <a-input-number
                v-model:value="input.first_frame"
                :min="1"
                :max="10000000"
                :precision="0"
                :disabled="saving"
                aria-label="首包帧编号"
              />
            </a-form-item>
            <a-form-item label="证据齐备帧编号" required>
              <a-input-number
                v-model:value="input.ready_frame"
                :min="input.first_frame"
                :max="10000000"
                :precision="0"
                :disabled="saving"
                aria-label="证据齐备帧编号"
              />
            </a-form-item>
          </div>
          <a-alert v-if="saveFailure" type="error" show-icon :message="saveFailure" class="section-gap" />
          <div class="filter-actions">
            <a-button type="primary" html-type="submit" :disabled="!valid" :loading="saving">核对并保存</a-button>
            <a-button :disabled="saving" @click="editing = false">取消</a-button>
          </div>
        </a-form>
      </template>
    </StatePanel>
  </a-modal>
</template>

<style scoped>
.sample-select {
  width: 100%;
}
.trace-form {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: var(--section-gap);
}
.trace-form :deep(.ant-input-number) {
  width: 100%;
}
</style>
