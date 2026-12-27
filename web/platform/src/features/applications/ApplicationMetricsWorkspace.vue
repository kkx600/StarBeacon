<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref, shallowRef, watch } from 'vue';
import { useRouter } from 'vue-router';
import { Checkbox, Input, Select } from 'ant-design-vue';
import type { EChartsCoreOption } from 'echarts/core';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { applicationStatuses } from '@starbeacon/shared/application.ts';
import { defaultPageSize } from '@starbeacon/shared/pagination.ts';
import { palette } from '@starbeacon/shared/theme.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { formatBitRate, formatBytes, formatNumber } from '@starbeacon/shared/utils/format.ts';
import { session } from '../../session';
import ChartView from '@starbeacon/shared/components/ChartView.vue';
import ProtocolDistribution from '../traffic/ProtocolDistribution.vue';
import { defaultTrafficFilters, validTrafficResult, type ProtocolCount, type TrafficQuery } from '../traffic/traffic';
import { validMeterPage, type MeterPage, type MeterRank } from './applicationMetrics';

const data = shallowRef<MeterPage>();
const router = useRouter();
const protocols = shallowRef<ProtocolCount[]>([]);
const pending = ref(false),
  error = ref('');
const range = ref<'live' | 'day' | 'history'>('live'),
  automatic = ref(true),
  domain = ref('');
const start = ref(''),
  end = ref('');
const category = ref<'products' | 'categories' | 'assets' | 'statuses'>('products');
const page = ref(1),
  pageSize = ref(defaultPageSize);
const ranking = computed(() => data.value?.[category.value] ?? []);
const columns = [
  { title: '编号', dataIndex: 'id', width: 210, ellipsis: true, className: 'technical' },
  { title: '名称', key: 'name', ellipsis: true },
  { title: 'IP 流量', key: 'bytes', width: 140, align: 'right' as const },
];
const label: Record<string, string> = { ...applicationStatuses, mixed: applicationStatuses.conflict, other: '其他' };
function rowName(row: MeterRank) {
  return category.value === 'statuses' ? (label[row.id] ?? row.id) : (row.name ?? row.id);
}
let active: AbortController | undefined;
function interval(): [number, number] {
  const now = Math.floor(Date.now() / 5000) * 5000;
  if (range.value === 'history') return [Date.parse(start.value), Date.parse(end.value)];
  const duration = range.value === 'live' ? 5 * 60_000 : 24 * 3600_000;
  return [now - duration, now];
}
// 协议分布来自会话摘要，与计量窗口分开统计；读取失败不影响流量曲线。
async function loadProtocols(from: number, to: number, signal: AbortSignal) {
  const query: TrafficQuery = {
    ...defaultTrafficFilters(),
    start: new Date(Math.max(from, to - 31 * 86400_000)).toISOString(),
    end: new Date(to).toISOString(),
    page: 1,
    page_size: 10,
  };
  try {
    const result = await session.api.request<unknown>('/traffic/search', {
      method: 'POST',
      body: { ...query, with_protocols: true },
      signal,
    });
    if (!signal.aborted)
      protocols.value = validTrafficResult(result, query, session.current.value?.tenant_id ?? '')
        ? (result.protocols ?? [])
        : [];
  } catch {
    if (!signal.aborted) protocols.value = [];
  }
}
async function refresh() {
  active?.abort();
  const [from, to] = interval();
  if (!Number.isFinite(from) || !Number.isFinite(to) || to <= from || to > Date.now() || to - from > 180 * 86400_000) {
    pending.value = false;
    error.value = '请选择过去 180 天以内的有效统计范围。';
    return;
  }
  const current = new AbortController();
  active = current;
  pending.value = true;
  error.value = '';
  try {
    const params = new URLSearchParams({
      start: new Date(from).toISOString(),
      end: new Date(to).toISOString(),
      network_domain: domain.value.trim(),
    });
    const result = await session.api.request<unknown>('/traffic/application-metrics?' + params, {
      signal: current.signal,
    });
    void loadProtocols(from, to, current.signal);
    if (current.signal.aborted) return;
    if (!validMeterPage(result)) throw new Error('应用流量结果未能完整返回。');
    data.value = result;
    page.value = Math.min(page.value, Math.max(1, Math.ceil(result[category.value].length / pageSize.value)));
  } catch (cause) {
    if (!current.signal.aborted) error.value = cause instanceof Error ? cause.message : '无法读取应用流量。';
  } finally {
    if (active === current) pending.value = false;
  }
}
const trend = computed<EChartsCoreOption>(() => {
  const result = data.value;
  const step = (result?.step_seconds ?? 5) * 1000;
  const points: Array<[number, number | null]> = [];
  let prior = 0;
  for (const sample of result?.series ?? []) {
    const at = Date.parse(sample.start);
    if (prior && at - prior > step) points.push([prior + step, null]);
    points.push([at, (8 * Number(sample.ip_bytes)) / (step / 1000)]);
    prior = at;
  }
  return {
    grid: { top: 16, bottom: 28, left: 14, right: 20, containLabel: true },
    xAxis: { type: 'time', axisLabel: { hideOverlap: true } },
    yAxis: { type: 'value', min: 0, axisLabel: { formatter: formatBitRate } },
    series: [
      {
        name: 'IP 流量（bit/s）',
        type: 'line',
        data: points,
        showSymbol: points.length < 2,
        itemStyle: { color: palette.primary },
      },
    ],
  };
});
function refreshVisible() {
  if (!document.hidden && !pending.value && automatic.value && range.value === 'live') void refresh();
}
let timer: ReturnType<typeof setInterval> | undefined;
onMounted(() => {
  void refresh();
  timer = setInterval(refreshVisible, 5000);
  document.addEventListener('visibilitychange', refreshVisible);
});
onScopeDispose(() => {
  active?.abort();
  clearInterval(timer);
  document.removeEventListener('visibilitychange', refreshVisible);
});
watch(category, () => (page.value = 1));
watch(range, value => {
  if (value !== 'history') void refresh();
});
watch(session.current, (current, previous) => {
  if (current?.id === previous?.id && current?.tenant_id === previous?.tenant_id) return;
  active?.abort();
  data.value = undefined;
  domain.value = '';
  page.value = 1;
  if (current) void refresh();
});
</script>

<template>
  <PageHeader title="应用流量" description="按主观测点汇总双向 IP 流量，查看应用归因、资产排行和采集质量。" />
  <form class="panel metric-filters" @submit.prevent="refresh">
    <Select
      v-model:value="range"
      aria-label="统计时间范围"
      :options="[
        { value: 'live', label: '最近 5 分钟' },
        { value: 'day', label: '最近 24 小时' },
        { value: 'history', label: '自选时间' },
      ]"
    />
    <template v-if="range === 'history'">
      <Input v-model:value="start" type="datetime-local" aria-label="开始时间" />
      <Input v-model:value="end" type="datetime-local" aria-label="结束时间" />
    </template>
    <Input v-model:value="domain" aria-label="计量域" placeholder="全部计量域" allow-clear />
    <Checkbox v-if="range === 'live'" v-model:checked="automatic">自动刷新</Checkbox>
    <a-button html-type="submit" :loading="pending">查询</a-button>
  </form>
  <a-alert v-if="error && data" type="warning" show-icon class="section-gap" :message="error + ' 下方保留上次结果。'" />
  <StatePanel
    :loading="pending && !data"
    :error="data ? '' : error"
    :empty="!!data && data.windows === 0"
    description="所选时段未收到计量窗口。首次使用需由管理员在“系统设置 → 计量域”指定主观测接口。"
    class="panel"
    @retry="refresh"
  >
    <template v-if="data && data.windows > 0">
      <dl class="panel metric-totals">
        <div>
          <dt>IP 流量</dt>
          <dd>{{ formatBytes(data.ip_bytes) }}</dd>
        </div>
        <div>
          <dt>最近窗口活跃会话</dt>
          <dd>{{ formatNumber(BigInt(data.active_sessions)) }}</dd>
        </div>
        <div>
          <dt>新增会话</dt>
          <dd>{{ formatNumber(BigInt(data.new_sessions)) }}</dd>
        </div>
        <div>
          <dt>计量域</dt>
          <dd>{{ data.network_domains.length }}</dd>
        </div>
      </dl>
      <section class="panel metric-trend">
        <div class="panel-header">
          <h2>带宽趋势</h2>
          <span>{{ data.step_seconds }} 秒统计间隔</span>
        </div>
        <p class="muted">
          {{ data.latest ? '最新窗口 ' + formatTime(data.latest) + ' · ' : '' }}
          共 {{ formatNumber(data.windows) }} 个计量窗口 · 明细受限 {{ formatNumber(data.limited_windows) }} 个 ·
          已观测丢包 {{ formatNumber(BigInt(data.drops)) }} · 未采集丢包计数
          {{ formatNumber(data.unknown_drop_windows) }} 个窗口
        </p>
        <ChartView :option="trend" label="按时间展示观测 IP 带宽，缺失窗口留空。" />
      </section>
      <ProtocolDistribution
        :items="protocols"
        unit=" 会话"
        @select="protocol => router.push({ path: '/traffic/events', query: { protocol } })"
      />
      <section class="panel table-panel">
        <div class="table-toolbar">
          <h2>流量分布</h2>
          <Select
            v-model:value="category"
            aria-label="分布维度"
            :options="[
              { value: 'products', label: '产品排行' },
              { value: 'categories', label: '类别排行' },
              { value: 'assets', label: '资产排行' },
              { value: 'statuses', label: '归因状态' },
            ]"
          />
        </div>
        <ListTable :columns="columns" :data-source="ranking.slice((page - 1) * pageSize, page * pageSize)">
          <template #bodyCell="{ column, record }">
            <template v-if="column.key === 'name'">{{ rowName(record) }}</template>
            <span v-else-if="column.key === 'bytes'" :title="record.ip_bytes + ' B'">{{
              formatBytes(record.ip_bytes)
            }}</span>
          </template>
        </ListTable>
        <ListPager v-model:page="page" v-model:page-size="pageSize" :total="ranking.length" />
      </section>
    </template>
  </StatePanel>
</template>

<style scoped>
@media (min-width: 1024px) {
  :global(body:has(.metric-filters)),
  :global(.app-shell:has(.metric-filters)) {
    min-width: 0;
  }
}

.metric-filters {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--field-gap);
  padding: var(--panel-inset);
}
.metric-filters :deep(.ant-input),
.metric-filters :deep(.ant-input-affix-wrapper) {
  width: 168px;
}
/* 带秒的本地时间需要更宽，否则末尾会被日历图标遮住。 */
.metric-filters :deep(.ant-input[type='datetime-local']) {
  width: 214px;
}
.metric-filters :deep(.ant-select),
.table-toolbar :deep(.ant-select) {
  min-width: 132px;
}
.metric-totals {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: var(--section-gap);
  padding: var(--panel-inset);
}
.metric-totals dt {
  color: var(--muted);
}
.metric-totals dd {
  margin: var(--label-gap) 0 0;
  font-size: 22px;
  font-variant-numeric: tabular-nums;
}
.metric-trend > p {
  margin: var(--related-gap) var(--panel-inset);
}
</style>
