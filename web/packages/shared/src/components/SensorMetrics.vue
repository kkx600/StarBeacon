<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref, shallowRef, watch } from 'vue';
import { Select as ASelect } from 'ant-design-vue';
import type { EChartsCoreOption } from 'echarts/core';
import ChartView from './ChartView.vue';
import MetricBar from './MetricBar.vue';
import StatePanel from './StatePanel.vue';
import { useAutoRefresh } from '../composables/useAutoRefresh';
import { interfaceTotal, ratio, validHostTrend, type HostSample, type HostTrend } from '../hostMetrics';
import { palette } from '../theme';
import type { MetricSpec } from '../types';
import { formatTime } from '../types';
import { formatBitRate, formatBytes, formatNumber } from '../utils/format';

export interface MetricRange {
  value: string;
  label: string;
  seconds: number; // 时间跨度
  refresh: number; // 刷新间隔，秒
}
const props = defineProps<{
  ranges: readonly MetricRange[];
  load: (range: MetricRange, signal: AbortSignal) => Promise<unknown>;
  mirrors: readonly string[];
  embedded?: boolean; // 位于弹窗页签内，标题与边框由外层提供
}>();

const range = ref(props.ranges[0]!.value);
const target = ref('');
const trend = shallowRef<HostTrend>();
const pending = ref(false),
  error = ref(''),
  loadedAt = ref(0);
const active = computed(() => props.ranges.find(item => item.value === range.value) ?? props.ranges[0]!);
const latest = computed(() => trend.value?.items.at(-1));

const interfaces = computed(() => {
  const names = new Set<string>();
  for (const sample of trend.value?.items ?? []) for (const row of sample.interfaces) names.add(row.name);
  return [...names].sort();
});
const mirrored = computed(() => props.mirrors.filter(name => interfaces.value.includes(name)));
const targets = computed(() => [
  ...(mirrored.value.length ? [{ value: '', label: `镜像口（${mirrored.value.join('、')}）` }] : []),
  ...interfaces.value.map(name => ({ value: name, label: name })),
]);
const selected = computed(() =>
  targets.value.some(item => item.value === target.value) ? target.value : (targets.value[0]?.value ?? ''),
);
const names = computed(() => (selected.value ? [selected.value] : mirrored.value));

let controller: AbortController | undefined;
async function refresh() {
  controller?.abort();
  const current = new AbortController();
  controller = current;
  pending.value = true;
  try {
    const result = await props.load(active.value, current.signal);
    if (current.signal.aborted) return;
    if (!validHostTrend(result)) throw new Error('运行数据未能完整返回。');
    trend.value = result;
    loadedAt.value = Date.now();
    error.value = '';
  } catch (cause) {
    if (!current.signal.aborted) error.value = cause instanceof Error ? cause.message : '无法读取运行数据。';
  } finally {
    if (controller === current) pending.value = false;
  }
}
const timer = useAutoRefresh(refresh, { seconds: () => active.value.refresh, blocked: () => pending.value });
onMounted(refresh);
onScopeDispose(() => controller?.abort());
watch(range, () => {
  trend.value = undefined;
  timer.touch();
  void refresh();
});
defineExpose({ refresh });

const metrics = computed<MetricSpec[]>(() => {
  const sample = latest.value;
  if (!sample) return [];
  const rate = interfaceTotal(sample, names.value);
  const peak = Math.max(0, ...trend.value!.items.map(row => interfaceTotal(row, names.value)?.rx_peak_bps ?? 0));
  const percent = (value: number) => `${value.toFixed(1)}%`;
  return [
    {
      label: '接收流量',
      value: rate ? formatBitRate(rate.rx_bps) : null,
      note: rate ? `时段峰值 ${formatBitRate(peak)}` : undefined,
      missingReason: '没有可统计的网卡',
    },
    {
      label: '接收包速率',
      value: rate ? `${formatNumber(Math.round(rate.rx_pps))} 包/秒` : null,
      note: rate ? `网卡丢弃 ${formatNumber(Math.round(rate.rx_drop_pps))} 包/秒` : undefined,
      missingReason: '没有可统计的网卡',
    },
    { label: 'CPU', value: percent(sample.cpu_percent), note: `${sample.cores} 核 · 负载 ${sample.load1.toFixed(2)}` },
    {
      label: '内存',
      value: percent(ratio(sample.memory_used, sample.memory_total)),
      note: `${formatBytes(sample.memory_used)} / ${formatBytes(sample.memory_total)}`,
    },
    {
      label: '磁盘',
      value: percent(ratio(sample.disk_used, sample.disk_total)),
      note: `${formatBytes(sample.disk_used)} / ${formatBytes(sample.disk_total)}`,
    },
  ];
});

interface Line {
  name: string;
  color: string;
  pick: (sample: HostSample) => number | null;
  dashed?: boolean;
  area?: boolean;
}
function chart(lines: Line[], format: (value: number) => string, max?: number): EChartsCoreOption {
  const items = trend.value?.items ?? [];
  const step = (trend.value?.step_seconds ?? 5) * 1000;
  const end = Math.max(loadedAt.value, items.length ? Date.parse(items.at(-1)!.at) : 0);
  return {
    grid: { top: 34, right: 16, bottom: 26, left: 8, containLabel: true },
    legend: {
      top: 0,
      right: 0,
      icon: 'roundRect',
      itemWidth: 12,
      itemHeight: 3,
      textStyle: { color: palette.muted, fontSize: 12 },
    },
    tooltip: {
      trigger: 'axis',
      valueFormatter: (value: unknown) => (typeof value === 'number' ? format(value) : '无数据'),
    },
    xAxis: {
      type: 'time',
      min: end - active.value.seconds * 1000,
      max: end,
      axisLabel: {
        hideOverlap: true,
        color: palette.muted,
        formatter: active.value.seconds > 86400 ? '{MM}-{dd} {HH}:{mm}' : '{HH}:{mm}',
      },
      axisLine: { lineStyle: { color: palette.chartGrid } },
      splitLine: { show: false },
    },
    yAxis: {
      type: 'value',
      min: 0,
      max,
      splitNumber: 3,
      interval: max === 100 ? 25 : undefined,
      axisLabel: { color: palette.muted, formatter: format },
      splitLine: { lineStyle: { color: palette.chartGrid } },
    },
    series: lines.map(line => {
      const data: [number, number | null][] = [];
      let prior = 0;
      for (const sample of items) {
        const at = Date.parse(sample.at);
        // 上报中断的时段断开曲线，不连成直线。
        if (prior && at - prior > step * 2.5) data.push([prior + step, null]);
        data.push([at, line.pick(sample)]);
        prior = at;
      }
      return {
        name: line.name,
        type: 'line',
        data,
        showSymbol: data.length < 2,
        lineStyle: { color: line.color, width: 2, type: line.dashed ? 'dashed' : 'solid' },
        itemStyle: { color: line.color },
        areaStyle: line.area ? { color: line.color, opacity: 0.08 } : undefined,
      };
    }),
  };
}
const percentLabel = (value: number) => `${Number(value.toFixed(1))}%`;
const packetLabel = (value: number) => `${formatNumber(Math.round(value))} 包/秒`;
const rate = (key: 'rx_bps' | 'tx_bps' | 'rx_pps' | 'rx_drop_pps' | 'rx_peak_bps') => (sample: HostSample) =>
  interfaceTotal(sample, names.value)?.[key] ?? null;
const share = (value: number | undefined, sample: HostSample) =>
  value === undefined ? null : value / Math.max(1, sample.cores);
const charts = computed(() => [
  {
    title: '网卡流量',
    option: chart(
      [
        { name: '接收', color: palette.primary, pick: rate('rx_bps'), area: true },
        { name: '发送', color: palette.teal, pick: rate('tx_bps') },
        ...(trend.value && trend.value.step_seconds > 15
          ? [{ name: '接收峰值', color: palette.chartNeutral, pick: rate('rx_peak_bps'), dashed: true }]
          : []),
      ],
      formatBitRate,
    ),
  },
  {
    title: '数据包速率',
    option: chart(
      [
        { name: '接收', color: palette.primary, pick: rate('rx_pps'), area: true },
        { name: '网卡丢弃', color: palette.chartOrange, pick: rate('rx_drop_pps') },
      ],
      packetLabel,
    ),
  },
  {
    title: 'CPU',
    option: chart(
      [
        { name: '主机', color: palette.primary, pick: sample => sample.cpu_percent, area: true },
        { name: '检测引擎', color: palette.violet, pick: sample => share(sample.engine?.cpu_percent, sample) },
        { name: '采集程序', color: palette.teal, pick: sample => share(sample.agent?.cpu_percent, sample) },
      ],
      percentLabel,
    ),
  },
  {
    title: '内存与磁盘',
    option: chart(
      [
        {
          name: '内存',
          color: palette.primary,
          pick: sample => ratio(sample.memory_used, sample.memory_total),
          area: true,
        },
        {
          name: '检测引擎内存',
          color: palette.violet,
          pick: sample => (sample.engine ? ratio(sample.engine.memory_bytes, sample.memory_total) : null),
        },
        { name: '磁盘', color: palette.chartOrange, pick: sample => ratio(sample.disk_used, sample.disk_total) },
      ],
      percentLabel,
      100,
    ),
  },
]);
</script>

<template>
  <section class="sensor-metrics" :class="{ panel: !embedded }" :data-embedded="embedded || undefined">
    <div class="panel-header metrics-header">
      <h2 v-if="!embedded">运行监控</h2>
      <span v-if="latest" class="page-description">
        {{ formatTime(latest.at) }} 观测 · 每 {{ active.refresh }} 秒刷新
      </span>
      <div class="metrics-tools">
        <a-select
          :value="selected"
          :options="targets"
          :disabled="!targets.length"
          aria-label="统计网卡"
          class="metrics-interface"
          @change="target = String($event)"
        />
        <a-select
          v-model:value="range"
          :options="ranges.map(({ value, label }) => ({ value, label }))"
          aria-label="监控时间范围"
          class="metrics-range"
        />
      </div>
    </div>
    <a-alert
      v-if="error && trend"
      type="warning"
      show-icon
      :message="error + ' 以下为上次取得的数据。'"
      class="metrics-warning"
    />
    <StatePanel
      :loading="pending && !trend"
      :error="trend ? '' : error"
      :empty="!trend?.items.length"
      description="所选时间范围内没有运行数据。采集器运行约一分钟后开始上报。"
      @retry="refresh"
    >
      <MetricBar :items="metrics" embedded />
      <div class="metrics-charts">
        <figure v-for="item in charts" :key="item.title">
          <figcaption>{{ item.title }}</figcaption>
          <ChartView :option="item.option" :label="active.label + item.title + '曲线'" />
        </figure>
      </div>
    </StatePanel>
  </section>
</template>

<style scoped>
.sensor-metrics[data-embedded] .metrics-header {
  padding-inline: 0;
}
.sensor-metrics[data-embedded] .metrics-charts {
  padding-inline: 0;
}
/* 五项指标的数值长度不同，标签统一独占一行才能对齐。 */
.sensor-metrics :deep(.metric-label) {
  flex-basis: 100%;
}
.metrics-header {
  display: flex;
  align-items: center;
  gap: var(--section-gap);
}
.metrics-tools {
  display: flex;
  gap: var(--related-gap);
  margin-left: auto;
}
.metrics-interface {
  width: 200px;
}
.metrics-range {
  width: 130px;
}
.metrics-warning {
  margin: 0 var(--panel-inset) var(--section-gap);
}
.metrics-charts {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: var(--panel-inset);
  padding: var(--related-gap) var(--panel-inset) var(--panel-inset);
}
.metrics-charts figure {
  min-width: 0;
  margin: 0;
}
.metrics-charts figcaption {
  font-size: 13px;
  font-weight: 600;
}
.metrics-charts :deep(.chart-view) {
  height: 190px;
  margin-top: -18px;
}
</style>
