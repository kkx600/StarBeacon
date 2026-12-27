<script setup lang="ts">
import RefreshControl from '@starbeacon/shared/components/RefreshControl.vue';
import { computed, ref, shallowRef, watch } from 'vue';
import { Select as ASelect } from 'ant-design-vue';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { formatTime } from '@starbeacon/shared/types.ts';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';
import { session } from '../session';
import PipelineTraceDialog from '../features/traffic/PipelineTraceDialog.vue';

const stageDescriptions = {
  searchable: { name: '告警可检索', basis: '样本登记至授权检索返回' },
  refresh: { name: '索引可见', basis: '索引写入至授权检索返回' },
  provider_accepted: { name: '渠道受理', basis: '样本登记至渠道受理回执落盘' },
  replay_execution: { name: '重放执行', basis: '采集器回执中的离线引擎耗时' },
  session_first_to_observed: { name: '会话首包', basis: '标注首包至同一探针读到告警' },
  transaction_first_to_observed: { name: '事务首包', basis: '标注首包至同一探针读到告警' },
  evidence_to_observed: { name: '证据齐备', basis: '标注末包至同一探针读到告警' },
};
interface Stage {
  name: keyof typeof stageDescriptions;
  mode: 'capture' | 'replay';
  deadline_seconds: number;
  eligible: number;
  completed: number;
  within: number;
  failed: number;
  pending: number;
  unknown: number;
  suppressed: number;
  timed_out: number;
  oldest_pending_seconds: number | null;
  oldest_failure_seconds: number | null;
  p50: number | null;
  p95: number | null;
  p99: number | null;
}
interface Report {
  start: string;
  end: string;
  observed_at: string;
  stages: Stage[];
  recent_samples: { event_id: string; sensor_id: string; sampled_at: string }[];
}

const windows = [
  { value: 1, label: '最近 1 小时' },
  { value: 24, label: '最近 24 小时' },
  { value: 168, label: '最近 7 天' },
];
const hours = ref(24),
  refresh = ref(0),
  result = shallowRef<Report>();
const loading = ref(false),
  error = ref('');
const traceOpen = ref(false);
watch(
  [hours, refresh],
  async ([window], _, onCleanup) => {
    const controller = new AbortController();
    onCleanup(() => controller.abort());
    loading.value = true;
    error.value = '';
    try {
      const end = new Date();
      const start = new Date(end.getTime() - window * 3600000);
      const report = await session.api.request<Report>('/pipeline-latency', {
        method: 'POST',
        body: { start: start.toISOString(), end: end.toISOString() },
        signal: controller.signal,
      });
      if (!controller.signal.aborted) result.value = report;
    } catch (cause) {
      if (!controller.signal.aborted) error.value = cause instanceof Error ? cause.message : '处理性能读取失败';
    } finally {
      if (!controller.signal.aborted) loading.value = false;
    }
  },
  { immediate: true },
);

const groups = computed(() => [
  { name: '采集链路', mode: 'capture', rows: (result.value?.stages ?? []).filter(stage => stage.mode === 'capture') },
  { name: '离线重放', mode: 'replay', rows: (result.value?.stages ?? []).filter(stage => stage.mode === 'replay') },
]);
const columns = [
  { title: '观测阶段', key: 'stage', width: 170 },
  { title: '完成样本时延', key: 'distribution', width: 170 },
  { title: '区间结果', key: 'outcomes', width: 205 },
  { title: '等待与失败时长', key: 'ages', width: 150 },
];
const decimal = new Intl.NumberFormat('zh-CN', { maximumFractionDigits: 2 });
function seconds(value: number | null) {
  return value === null ? '未提供' : `${decimal.format(value)} 秒`;
}
</script>

<template>
  <PageHeader
    title="处理性能"
    description="采集链路每租户每接收分钟记录一条告警样本。常规索引刷新后查询确认可检索时间，样本探测等待计入时延。离线重放使用采集器独立回执。"
  >
    <a-select v-model:value="hours" :options="windows" aria-label="观测窗口" />
    <RefreshControl :loading="loading" @refresh="refresh++" />
    <a-button :disabled="!result?.recent_samples.length" @click="traceOpen = true">样本追踪</a-button>
  </PageHeader>
  <StatePanel :loading="loading" :error="error" @retry="refresh++">
    <template v-if="result">
      <p class="page-description section-gap">
        {{ formatTime(result.start) }} 至 {{ formatTime(result.end) }} · 统计于 {{ formatTime(result.observed_at) }}
      </p>
      <section
        v-for="group in groups"
        :key="group.mode"
        class="panel performance-section section-gap"
        :aria-label="group.name"
      >
        <h2>{{ group.name }}</h2>
        <StatePanel
          :empty="group.rows.every(row => !row.eligible && !row.suppressed)"
          description="当前窗口暂无观测样本"
        >
          <ListTable :columns="columns" :data-source="group.rows" row-key="name" :pagination="false">
            <template #bodyCell="{ column, record }">
              <template v-if="column.key === 'stage'">
                <strong>{{ stageDescriptions[record.name as Stage['name']].name }}</strong>
                <p class="metric-detail">{{ stageDescriptions[record.name as Stage['name']].basis }}</p>
              </template>
              <template v-else-if="column.key === 'distribution'">
                <div>
                  P50 <span class="technical">{{ seconds(record.p50) }}</span>
                </div>
                <div>
                  P95 <span class="technical">{{ seconds(record.p95) }}</span>
                </div>
                <div>
                  P99 <span class="technical">{{ seconds(record.p99) }}</span>
                </div>
              </template>
              <template v-else-if="column.key === 'outcomes'">
                <div>
                  {{ record.deadline_seconds }} 秒内完成 {{ formatNumber(record.within) }} /
                  {{ formatNumber(record.eligible) }}
                </div>
                <div>已完成 {{ formatNumber(record.completed) }} · 超时 {{ formatNumber(record.timed_out) }}</div>
                <div>待处理 {{ formatNumber(record.pending) }} · 失败 {{ formatNumber(record.failed) }}</div>
                <div>
                  未知 {{ formatNumber(record.unknown)
                  }}<span v-if="record.suppressed"> · 已抑制 {{ formatNumber(record.suppressed) }}</span>
                </div>
              </template>
              <template v-else-if="column.key === 'ages'">
                <div>最久待处理 {{ seconds(record.oldest_pending_seconds) }}</div>
                <div>最早失败 {{ seconds(record.oldest_failure_seconds) }}</div>
              </template>
            </template>
          </ListTable>
        </StatePanel>
      </section>
    </template>
  </StatePanel>
  <PipelineTraceDialog
    v-if="traceOpen && result"
    :samples="result.recent_samples"
    @close="traceOpen = false"
    @annotated="refresh++"
  />
</template>

<style scoped>
.performance-section {
  min-width: 0;
  padding: var(--panel-inset);
}
.metric-detail {
  margin: 4px 0 0;
  color: var(--muted);
}
</style>
