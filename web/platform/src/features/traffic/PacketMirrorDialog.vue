<script setup lang="ts">
import { computed, onScopeDispose, reactive, ref, shallowRef } from 'vue';
import { Descriptions as ADescriptions, Modal as AModal } from 'ant-design-vue';
import type { ApiClient } from '@starbeacon/shared/api.ts';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import { formatTime } from '@starbeacon/shared/types.ts';
import { formatBitRate, formatBytes, formatNumber } from '@starbeacon/shared/utils/format.ts';

const ADescriptionsItem = ADescriptions.Item;

interface Side {
  packets: number;
  bytes: number;
  truncated: number;
  average_bps?: number;
}
interface Upstream {
  source: string;
  input_frames: string;
  output_frames: string;
  output_octets: string;
  target_bps: string;
}
interface Comparison {
  start: string;
  end: string;
  matched: number;
  reference_only: number;
  observed_only: number;
  reference: Side;
  observed: Side;
  upstream?: Upstream & { input_only: string; output_only: string; average_bps?: number };
}
const props = defineProps<{ api: ApiClient; archive: string }>();
const emit = defineEmits<{ close: [] }>();
const reference = ref(''),
  observed = ref(props.archive),
  working = ref(false),
  error = ref('');
const result = shallowRef<Comparison>();
const counterDetails = ref<HTMLDetailsElement>();
const counts = reactive<Upstream>({
  source: '',
  input_frames: '',
  output_frames: '',
  output_octets: '',
  target_bps: '',
});
const counterFields = [
  { key: 'input_frames', label: '入口帧数差值' },
  { key: 'output_frames', label: '出口帧数差值' },
  { key: 'output_octets', label: '出口字节数差值' },
  { key: 'target_bps', label: '测试带宽（bit/s）' },
] as const;
const countersReady = computed(
  () =>
    !!counts.source.trim() &&
    counterFields.every(field => /^[0-9]{1,20}$/.test(counts[field.key])) &&
    Number(counts.target_bps) > 0,
);
const controller = new AbortController();
onScopeDispose(() => controller.abort());
const columns = [
  { title: '观测角色', dataIndex: 'role', width: 100 },
  { title: '归档编号', dataIndex: 'id', width: 130, ellipsis: true, className: 'technical' },
  { title: '原包数', key: 'packets', width: 88 },
  { title: '记录体量', key: 'bytes', width: 98 },
  { title: '平均速率', key: 'rate', width: 118 },
  { title: '截断包', key: 'truncated', width: 85 },
  { title: '仅此侧出现', key: 'unmatched', width: 95 },
];
const rows = computed(() =>
  result.value
    ? [
        {
          role: '独立参照',
          id: reference.value.trim(),
          unmatched: result.value.reference_only,
          ...result.value.reference,
        },
        {
          role: '待核对点',
          id: observed.value.trim(),
          unmatched: result.value.observed_only,
          ...result.value.observed,
        },
      ]
    : [],
);
const valid = computed(
  () => reference.value.trim() && observed.value.trim() && reference.value.trim() !== observed.value.trim(),
);

function rate(bps?: number) {
  return bps === undefined ? '—' : formatBitRate(bps);
}
async function compare(includeCounters = false) {
  if (!valid.value || working.value || (includeCounters && (!result.value || !countersReady.value))) return;
  working.value = true;
  error.value = '';
  const interval = result.value;
  if (!includeCounters) result.value = undefined;
  try {
    const data = await props.api.request<{ comparison: Comparison }>('/packet-analysis/mirror/compare', {
      method: 'POST',
      body: {
        reference_archive_id: reference.value.trim(),
        observed_archive_id: observed.value.trim(),
        ...(includeCounters && interval
          ? { upstream: { ...counts, source: counts.source.trim(), start: interval.start, end: interval.end } }
          : {}),
      },
      signal: controller.signal,
    });
    if (!controller.signal.aborted) {
      result.value = data.comparison;
      if (includeCounters && data.comparison.upstream && counterDetails.value) counterDetails.value.open = false;
    }
  } catch (cause) {
    if (!controller.signal.aborted) error.value = cause instanceof Error ? cause.message : '镜像对比未完成';
  } finally {
    if (!controller.signal.aborted) working.value = false;
  }
}
</script>

<template>
  <a-modal title="镜像对比" :open="true" :width="790" :footer="null" :mask-closable="false" @cancel="emit('close')">
    <p class="page-description">
      选取同一观测窗口内的两份归档。按链路类型和原始字节匹配完整报文，差异归因需核对时钟、网卡与镜像口。
    </p>
    <a-form layout="vertical" :model="{ reference, observed }" @finish="compare()">
      <a-form-item label="参照归档编号" required
        ><a-input
          v-model:value="reference"
          :maxlength="64"
          :disabled="working"
          aria-label="参照归档编号"
          @change="result = undefined"
      /></a-form-item>
      <a-form-item label="待核对归档编号" required
        ><a-input
          v-model:value="observed"
          :maxlength="64"
          :disabled="working"
          aria-label="待核对归档编号"
          @change="result = undefined"
      /></a-form-item>
      <a-button html-type="submit" type="primary" :loading="working" :disabled="!valid">对比归档</a-button>
    </a-form>
    <a-alert v-if="error" type="error" :message="error" show-icon class="section-gap" />
    <template v-if="result">
      <p class="page-description section-gap">
        {{ formatTime(result.start) }} 至 {{ formatTime(result.end) }} · 匹配 {{ formatNumber(result.matched) }} 包
      </p>
      <ListTable :data-source="rows" :columns="columns" :pagination="false" row-key="id">
        <template #bodyCell="{ column, record }">
          <span v-if="column.key === 'bytes'">{{ formatBytes(record.bytes) }}</span>
          <span v-else-if="column.key === 'rate'" class="technical">{{ rate(record.average_bps) }}</span>
          <span
            v-else-if="column.key === 'packets' || column.key === 'truncated' || column.key === 'unmatched'"
            class="technical"
            >{{ formatNumber(record[column.key]) }}</span
          >
        </template>
      </ListTable>
      <details ref="counterDetails" class="section-gap">
        <summary>上游镜像端口计数</summary>
        <p class="page-description section-gap">填写与上方窗口一致的独立端口计数差值。</p>
        <a-form :model="counts" layout="vertical" :disabled="working" @finish="compare(true)">
          <a-form-item label="来源" required
            ><a-input v-model:value="counts.source" :maxlength="192" aria-label="上游端口计数来源"
          /></a-form-item>
          <div class="mirror-counters">
            <a-form-item v-for="field in counterFields" :key="field.key" :label="field.label" required>
              <a-input
                v-model:value="counts[field.key]"
                :maxlength="20"
                inputmode="numeric"
                :aria-label="field.label"
              />
            </a-form-item>
          </div>
          <a-button html-type="submit" :disabled="!countersReady" :loading="working">核对上游计数</a-button>
        </a-form>
      </details>
      <a-descriptions v-if="result.upstream" class="section-gap" size="small" :column="2" bordered>
        <a-descriptions-item label="上游计数来源">{{ result.upstream.source }}</a-descriptions-item>
        <a-descriptions-item label="测试带宽">{{ formatBitRate(result.upstream.target_bps) }}</a-descriptions-item>
        <a-descriptions-item label="出口平均速率">{{ rate(result.upstream.average_bps) }}</a-descriptions-item>
        <a-descriptions-item label="出口少于入口"
          >{{ formatNumber(BigInt(result.upstream.input_only)) }} 帧</a-descriptions-item
        >
        <a-descriptions-item label="出口多于入口"
          >{{ formatNumber(BigInt(result.upstream.output_only)) }} 帧</a-descriptions-item
        >
      </a-descriptions>
    </template>
  </a-modal>
</template>

<style scoped>
.mirror-counters {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  column-gap: var(--field-gap);
}
</style>
