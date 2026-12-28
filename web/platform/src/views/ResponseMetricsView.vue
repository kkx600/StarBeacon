<script setup lang="ts">
import RefreshControl from '@starbeacon/shared/components/RefreshControl.vue';
import { computed, ref, shallowRef, watch } from 'vue';
import { Select as ASelect } from 'ant-design-vue';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import MetricBar from '@starbeacon/shared/components/MetricBar.vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import { session } from '../session';

interface Distribution {
  samples: number;
  p50: number | null;
  p95: number | null;
  p99: number | null;
}
interface SLA extends Distribution {
  target_seconds: number;
  within: number;
  breached: number;
  pending: number;
  overdue: number;
  unknown: number;
}
interface Metrics {
  start: string;
  end: string;
  observed_at: string;
  funnel: { ingested: number; reviewed: number; confirmed: number; escalated: number; closed: number };
  triage: SLA;
  closure: SLA;
  approval: Distribution & { started: number; waiting: number; unknown: number };
  device: Distribution & {
    authorized: number;
    verified: number;
    failed: number;
    unknown: number;
    pending: number;
    cancelled: number;
    execution: Distribution;
  };
}
const windows = [
  { value: 1, label: '最近 24 小时' },
  { value: 7, label: '最近 7 天' },
  { value: 30, label: '最近 30 天' },
];
const days = ref(7),
  revision = ref(0),
  result = shallowRef<Metrics>(),
  loading = ref(false),
  error = ref('');
watch(
  [days, revision],
  async ([window], _, onCleanup) => {
    const controller = new AbortController();
    onCleanup(() => controller.abort());
    loading.value = true;
    error.value = '';
    try {
      const end = new Date();
      const start = new Date(end.getTime() - window * 86400000);
      const body = await session.api.request<Metrics>('/incidents/response-metrics', {
        method: 'POST',
        body: { start: start.toISOString(), end: end.toISOString() },
        signal: controller.signal,
      });
      if (!controller.signal.aborted) result.value = body;
    } catch (e) {
      if (!controller.signal.aborted) error.value = e instanceof Error ? e.message : '响应效能读取失败';
    } finally {
      if (!controller.signal.aborted) loading.value = false;
    }
  },
  { immediate: true },
);
const funnel = computed(() => {
  const data = result.value?.funnel;
  return data
    ? [
        { label: '已入库', value: data.ingested },
        { label: '已人工研判', value: data.reviewed },
        { label: '确认威胁', value: data.confirmed },
        { label: '已建案', value: data.escalated },
        { label: '已结案', value: data.closed },
      ]
    : [];
});
// 目标按整天、整小时或整分钟显示。
function targetText(seconds: number) {
  for (const [size, unit] of [
    [86400, '天'],
    [3600, '小时'],
    [60, '分钟'],
  ] as const)
    if (seconds >= size && seconds % size === 0) return `${seconds / size} ${unit}`;
  return timeValue(seconds);
}
const service = computed(() =>
  result.value
    ? [
        { label: '首次研判', item: result.value.triage },
        { label: '事件结案', item: result.value.closure },
      ]
    : [],
);
const rows = computed(() => {
  const data = result.value;
  return data
    ? [
        { stage: '首次研判', basis: '平台接收 → 首次人工研判', ...data.triage },
        { stage: '顺序审批', basis: '首条审批 → 响应授权', ...data.approval },
        { stage: '设备执行', basis: '设备回执的开始 → 完成', ...data.device.execution },
        { stage: '设备回读', basis: '签名任务创建 → 平台收到回读', ...data.device },
        { stage: '事件结案', basis: '建案 → 当前一轮结案', ...data.closure },
      ]
    : [];
});
const columns = [
  { title: '场景', dataIndex: 'stage', width: 100 },
  { title: '计时口径', dataIndex: 'basis', width: 220 },
  { title: 'P50', key: 'p50', width: 90, align: 'right' as const },
  { title: 'P95', key: 'p95', width: 90, align: 'right' as const },
  { title: 'P99', key: 'p99', width: 90, align: 'right' as const },
  { title: '样本数', key: 'samples', width: 90, align: 'right' as const },
];
const decimal = new Intl.NumberFormat('zh-CN', { maximumFractionDigits: 2 });
function timeValue(value: number | null) {
  return value === null ? '—' : decimal.format(value) + ' 秒';
}
function exportMetrics() {
  const data = result.value;
  if (!data || loading.value || error.value) return;
  const lines = [
    ['观测窗口开始 UTC', data.start],
    ['观测窗口结束 UTC', data.end],
    ['统计时间 UTC', data.observed_at],
    [],
    ['漏斗阶段', '告警数'],
    ...funnel.value.map(item => [item.label, item.value]),
    [],
    ['SLA', '目标秒数', '达标', '超时完成', '待处理', '已超时未完成', '结果未知'],
    ...service.value.map(({ label, item }) => [
      label,
      item.target_seconds,
      item.within,
      item.breached,
      item.pending,
      item.overdue,
      item.unknown,
    ]),
    [],
    ['设备授权', '回读确认', '失败', '结果未知', '进行中', '已取消'],
    [
      data.device.authorized,
      data.device.verified,
      data.device.failed,
      data.device.unknown,
      data.device.pending,
      data.device.cancelled,
    ],
    [],
    ['顺序审批已发起', '待确认', '结果未知'],
    [data.approval.started, data.approval.waiting, data.approval.unknown],
    [],
    ['场景', '计时口径', 'P50 秒', 'P95 秒', 'P99 秒', '样本数'],
    ...rows.value.map(row => [row.stage, row.basis, row.p50, row.p95, row.p99, row.samples]),
  ];
  const content = lines
    .map(row => row.map(cell => '"' + String(cell ?? '').replaceAll('"', '""') + '"').join(','))
    .join('\r\n');
  const url = URL.createObjectURL(new Blob(['\ufeff', content], { type: 'text/csv;charset=utf-8' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = 'starbeacon-response-metrics.csv';
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
</script>

<template>
  <div class="response-metrics">
    <PageHeader
      title="响应效能"
      description="告警按发生时间入组，事件和设备任务分别按创建时间入组。SLA 按连续自然时间计时。"
    >
      <a-select v-model:value="days" :options="windows" aria-label="观测窗口" />
      <RefreshControl :loading="loading" @refresh="revision++" />
      <a-button :disabled="!result || loading || !!error" @click="exportMetrics">导出统计</a-button>
    </PageHeader>
    <StatePanel :loading="loading" :error="error" @retry="revision++">
      <template v-if="result">
        <p class="muted metric-window">
          {{ formatTime(result.start) }} — {{ formatTime(result.end) }} · 统计于 {{ formatTime(result.observed_at) }}
        </p>
        <div class="metrics-grid">
          <section class="panel response-panel">
            <h2>处置漏斗</h2>
            <ol class="funnel">
              <li v-for="item in funnel" :key="item.label">
                <span>{{ item.label }}</span>
                <span class="funnel-track" aria-hidden="true"
                  ><span
                    :style="{
                      width: (result.funnel.ingested ? (item.value / result.funnel.ingested) * 100 : 0) + '%',
                    }"
                /></span>
                <strong>{{ formatNumber(item.value) }}</strong>
              </li>
            </ol>
          </section>
          <section class="panel response-panel">
            <div class="response-heading">
              <h2>SLA 达成情况</h2>
              <router-link
                v-if="session.current.value?.role === 'admin'"
                :to="{ path: '/system/settings', query: { section: 'incident-workflow' } }"
                >目标设置</router-link
              >
            </div>
            <div v-for="{ label, item } in service" :key="label" class="sla-line">
              <span
                ><strong>{{ label }}</strong>
                <span class="muted">目标 {{ targetText(item.target_seconds) }}</span></span
              >
              <MetricBar
                embedded
                :items="[
                  { label: '达标', value: item.within },
                  { label: '超时完成', value: item.breached, tone: 'warning' },
                  { label: '待处理', value: item.pending },
                  { label: '已超时', value: item.overdue, tone: 'danger' },
                  { label: '结果未知', value: item.unknown },
                ]"
              />
            </div>
          </section>
        </div>
        <section class="panel response-panel section-gap">
          <h2>设备回执</h2>
          <MetricBar
            embedded
            :items="[
              { label: '已授权', value: result.device.authorized },
              { label: '回读确认', value: result.device.verified },
              { label: '失败', value: result.device.failed, tone: 'danger' },
              { label: '结果未知', value: result.device.unknown, tone: 'warning' },
              { label: '运行与等待', value: result.device.pending },
              { label: '已取消', value: result.device.cancelled },
            ]"
          />
        </section>
        <section class="panel table-panel">
          <div class="table-toolbar">
            <div>
              <h2>响应耗时</h2>
              <span class="muted">分位数使用具备起止时刻的样本</span>
            </div>
            <span class="muted"
              >审批待确认 {{ formatNumber(result.approval.waiting) }} · 结果未知
              {{ formatNumber(result.approval.unknown) }}</span
            >
          </div>
          <ListTable :columns="columns" :data-source="rows" row-key="stage" :scroll="{ x: 680 }">
            <template #bodyCell="{ column, record }">
              <template v-if="column.key === 'p50' || column.key === 'p95' || column.key === 'p99'">{{
                timeValue(record[column.key])
              }}</template>
              <template v-else-if="column.key === 'samples'">{{ formatNumber(record.samples) }}</template>
            </template>
          </ListTable>
        </section>
      </template>
    </StatePanel>
  </div>
</template>

<style scoped>
.response-metrics {
  min-width: 0;
}
.metric-window {
  margin: 0 0 var(--related-gap);
}
.metrics-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: var(--section-gap);
}
.response-panel {
  padding: var(--panel-inset);
}
.response-heading {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: var(--field-gap);
}
.response-panel h2 {
  margin: 0 0 var(--related-gap);
  font-size: 15px;
  font-weight: 600;
}
.funnel {
  margin: 0;
  padding: 0;
  list-style: none;
  display: grid;
  gap: var(--related-gap);
}
.funnel li {
  display: grid;
  grid-template-columns: 84px minmax(48px, 1fr) max-content;
  gap: var(--related-gap);
  align-items: center;
}
.funnel-track {
  display: block;
  height: 8px;
  border-radius: 4px;
  overflow: hidden;
  background: var(--chart-grid);
}
.funnel-track span {
  display: block;
  height: 100%;
  background: var(--primary);
}
.sla-line {
  display: grid;
  gap: 4px;
  padding: var(--related-gap) 0;
}
.sla-line .muted {
  margin-inline-start: var(--related-gap);
}
.sla-line + .sla-line {
  border-top: 1px solid var(--line);
}
.response-panel :deep(.metric-item:first-child) {
  padding-inline-start: 0;
}
.response-panel :deep(.metric-bar) {
  padding-bottom: 0;
}
@media (min-width: 1024px) {
  :global(body:has(.response-metrics)),
  :global(.app-shell:has(.response-metrics)) {
    min-width: 0;
  }
}
</style>
