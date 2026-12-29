<script setup lang="ts">
import { refreshing } from '@starbeacon/shared/refresh.ts';
import RefreshControl from '@starbeacon/shared/components/RefreshControl.vue';
import { computed, defineAsyncComponent, ref } from 'vue';
import { useRouter } from 'vue-router';
import {
  ApartmentOutlined,
  CheckCircleOutlined,
  ClusterOutlined,
  DesktopOutlined,
  DisconnectOutlined,
  StopOutlined,
} from '@ant-design/icons-vue';
import { Modal as AModal, Select as ASelect } from 'ant-design-vue';
import type { EChartsCoreOption } from 'echarts/core';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { formatTime } from '@starbeacon/shared/types.ts';
import { protocolGroupName, protocolName } from '@starbeacon/shared/protocolNames.ts';
import { palette } from '@starbeacon/shared/theme.ts';
import { countText, percentage, severityName, type Bucket, type Distribution } from './overview';
import { useOverview } from './useOverview';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import OverviewPriorities from './OverviewPriorities.vue';
import AlertSourceProgress from './AlertSourceProgress.vue';
import DataThroughNote from './DataThroughNote.vue';
import AlertOrigins from './AlertOrigins.vue';
import AttackSituation from './AttackSituation.vue';
import RankList from './RankList.vue';
import CaptureOutage from './CaptureOutage.vue';
const GroupAssetImpact = defineAsyncComponent(() => import('./GroupAssetImpact.vue'));
const GroupAlerts = defineAsyncComponent(() => import('./GroupAlerts.vue'));
const GroupOperations = defineAsyncComponent(() => import('./GroupOperations.vue'));
const GroupRiskSummary = defineAsyncComponent(() => import('./GroupRiskSummary.vue'));
const GroupAssetSummary = defineAsyncComponent(() => import('./GroupAssetSummary.vue'));
const MonitoringCoverage = defineAsyncComponent(() => import('./MonitoringCoverage.vue'));
const ChartView = defineAsyncComponent(() => import('@starbeacon/shared/components/ChartView.vue'));
const state = useOverview(),
  router = useRouter(),
  { data, pending, error, hours } = state;
const scope = computed(() =>
  data.value
    ? [
        { label: '在线探针', value: data.value.inventory.online, path: '/sensors', icon: CheckCircleOutlined },
        {
          label: '离线探针',
          value: data.value.inventory.offline,
          path: '/sensors',
          icon: DisconnectOutlined,
          attention: true,
        },
        { label: '停用探针', value: data.value.inventory.disabled, path: '/sensors', icon: StopOutlined },
        { label: '登记资产', value: data.value.inventory.assets, path: '/inventory/list', icon: DesktopOutlined },
        { label: '资产组', value: data.value.inventory.groups, path: '/inventory/groups', icon: ClusterOutlined },
        { label: '网段', value: data.value.inventory.networks, path: '/inventory/networks', icon: ApartmentOutlined },
      ]
    : [],
);
const trend = computed<EChartsCoreOption>(() => ({
  grid: { left: 16, right: 24, top: 16, bottom: 12, containLabel: true },
  tooltip: { trigger: 'axis' },
  xAxis: {
    type: 'category',
    data: data.value?.events.trend.map(b => formatTime(b.key)) ?? [],
    axisLabel: {
      hideOverlap: true,
      formatter: (value: string) => (value.length >= 19 ? value.slice(5, 16) : value),
    },
  },
  yAxis: { type: 'value', min: 0, minInterval: 1, splitLine: { lineStyle: { color: palette.chartGrid } } },
  series: [
    {
      type: 'line',
      name: '告警数',
      data: data.value?.events.trend.map(b => Number(b.count)) ?? [],
      showSymbol: data.value?.events.trend.length === 1,
      lineStyle: { color: palette.primary, width: 2 },
      itemStyle: { color: palette.primary },
      areaStyle: {
        color: {
          type: 'linear',
          x: 0,
          y: 0,
          x2: 0,
          y2: 1,
          colorStops: [
            { offset: 0, color: palette.primary + '52' },
            { offset: 1, color: palette.primary + '05' },
          ],
        },
      },
    },
  ],
}));
// 引擎没有识别出协议的告警有多种写法，合并为一项。
const protocolBuckets = computed<Bucket[]>(() => {
  const rows = data.value?.events.protocols.buckets ?? [];
  const missing = rows.filter(row => !protocolName(row.key)).reduce((sum, row) => sum + BigInt(row.count), 0n);
  const named = rows.filter(row => protocolName(row.key)).map(row => ({ ...row, name: protocolGroupName(row.key) }));
  const all = missing ? [...named, { key: 'unknown', name: '未识别', count: String(missing) }] : named;
  return all.sort((a, b) => Number(BigInt(b.count) - BigInt(a.count)));
});
const protocolDistribution = computed(() => ({ ...data.value!.events.protocols, buckets: protocolBuckets.value }));
const bucketName = (row: Bucket) => row.name ?? severityName[row.key] ?? row.key;
const ranked = (buckets: readonly Bucket[]) =>
  buckets.map(row => ({ key: row.key, label: bucketName(row), count: Number(row.count) }));
const protocols = computed(() => ranked(protocolBuckets.value).slice(0, 8));
const rules = computed(() => ranked(data.value?.events.rules.buckets ?? []).slice(0, 8));
const severityOrder = ['critical', 'high', 'medium', 'low'];
// 级别按危险程度排列，条形表示占全部告警的比例。
const severities = computed(() =>
  ranked(data.value?.events.severity.buckets ?? [])
    .map(row => ({
      ...row,
      color: severityColor(row.key),
      note: percentage(String(row.count), data.value!.events.total).toFixed(1) + '%',
    }))
    .sort((a, b) => ((severityOrder.indexOf(a.key) + 5) % 5) - ((severityOrder.indexOf(b.key) + 5) % 5)),
);
function severityColor(level: string) {
  if (level === 'critical') return palette.critical;
  if (level === 'high') return palette.dangerDot;
  if (level === 'medium') return palette.warningDot;
  if (level === 'low') return palette.lowDot;
  return palette.chartNeutral;
}
// 日粒度由服务端按 UTC 自然日分桶，刻度仍按浏览器时区标出每个桶的起点。
const trendInterval = computed(() => (data.value?.events.interval === 'day' ? '按天（UTC 日界）' : '按小时'));
const trendLabel = computed(() =>
  data.value
    ? `已索引告警趋势，${formatTime(data.value.window.start)} 至 ${formatTime(data.value.window.end)}，${trendInterval.value}汇总，${data.value.alert_progress?.state === 'complete' ? '共' : '已观测'} ${data.value.events.total} 条告警。图形用于近似展示。`
    : '暂无告警趋势数据',
);
const detail = ref<Distribution | null>(null),
  detailTitle = ref('');
function show(title: string, value: Distribution) {
  detailTitle.value = title;
  detail.value = value;
}
function alerts() {
  if (data.value)
    void router.push({ path: '/alerts', query: { start: data.value.window.start, end: data.value.window.end } });
}
</script>
<template>
  <section class="overview-workspace">
    <PageHeader
      title="态势总览"
      description="先核对风险事件、关键资产、逾期任务和采集异常。选择一项查看明细和统计范围。探针状态取当前观测。"
    >
      <div class="filter-actions">
        <a-select
          v-model:value="hours"
          aria-label="统计时间范围"
          :options="[
            { label: '最近 24 小时', value: 24 },
            { label: '最近 48 小时', value: 48 },
            { label: '最近 7 天', value: 168 },
            { label: '最近 30 天', value: 720 },
          ]"
          @change="state.refresh"
        /><RefreshControl :loading="pending" @refresh="state.refresh" /><a-button
          @click="router.push('/overview/screen')"
          >态势大屏</a-button
        >
      </div>
    </PageHeader>
    <a-alert
      v-if="error && data"
      type="error"
      :message="`${error}。下方为上次成功观测的数据。`"
      show-icon
      class="section-gap"
    />
    <StatePanel :loading="pending && !data" :error="!data ? error : ''" :empty="false" @retry="state.refresh">
      <template v-if="data">
        <CaptureOutage :observed="data.observed_at" />
        <DataThroughNote v-if="data.data_through" :value="data.data_through" />
        <OverviewPriorities :window="data.window" />
        <AttackSituation :hours="hours" />
        <a-alert
          v-if="data.events.total === '0'"
          type="info"
          message="该时间范围内暂无已索引告警，请核对监测范围与采集状态。"
          show-icon
          class="section-gap"
        />
        <div class="overview-grid">
          <section class="panel overview-wide">
            <div class="panel-header">
              <button class="overview-total" type="button" title="查看告警列表" @click="alerts">
                <h2>告警趋势</h2>
                <strong :title="data.events.total">{{ countText(data.events.total) }}</strong>
                <span
                  >{{ formatTime(data.window.start).slice(5, 16) }} 至
                  {{ formatTime(data.window.end).slice(5, 16) }}</span
                >
              </button>
              <span class="muted">{{ trendInterval }}</span>
            </div>
            <ChartView
              v-if="data.events.total !== '0' && data.events.trend.length"
              :option="trend"
              :label="trendLabel"
            />
            <p v-else class="muted overview-empty">暂无告警趋势数据</p>
          </section>
          <section class="panel overview-side">
            <div class="panel-header">
              <h2>告警级别</h2>
              <a-button type="link" size="small" @click="show('告警级别', data.events.severity)">查看分布</a-button>
            </div>
            <RankList :rows="severities" :scale="Number(data.events.total)" empty="暂无告警级别数据" />
          </section>
          <section class="panel">
            <div class="panel-header">
              <h2>规则命中</h2>
              <a-button type="link" size="small" @click="show('规则命中分布', data.events.rules)">查看分布</a-button>
            </div>
            <RankList :rows="rules" empty="暂无规则命中数据" />
          </section>
          <section class="panel">
            <div class="panel-header">
              <h2>应用协议</h2>
              <a-button type="link" size="small" @click="show('协议分布', protocolDistribution)">查看分布</a-button>
            </div>
            <RankList :rows="protocols" empty="暂无协议数据" />
          </section>
          <section class="panel">
            <div class="panel-header">
              <h2>监测范围</h2>
              <a-button type="link" size="small" @click="show('探针告警分布', data.events.sensors)"
                >探针告警分布</a-button
              >
            </div>
            <div class="overview-scope">
              <button v-for="item in scope" :key="item.label" type="button" @click="router.push(item.path)">
                <component :is="item.icon" aria-hidden="true" />
                <span>{{ item.label }}</span><strong
                  :data-attention="(item.attention && item.value !== '0') || undefined"
                  :title="item.value"
                  >{{ countText(item.value) }}</strong
                >
              </button>
            </div>
          </section>
        </div>
        <AlertSourceProgress :progress="data.alert_progress" />
        <AlertOrigins :window="data.window" />
        <MonitoringCoverage :window="data.window" />
        <section class="panel overview-group" aria-label="集团汇总与统计口径">
          <GroupAssetSummary
            v-if="data.group_assets && !error"
            v-show="!pending || refreshing"
            :summary="data.group_assets"
          />
          <GroupRiskSummary v-if="!error && (!pending || refreshing)" :as-of="data.window.end" />
          <GroupAssetImpact v-if="!error && (!pending || refreshing)" :window="data.window" />
          <GroupAlerts v-if="!error && (!pending || refreshing)" :window="data.window" />
          <GroupOperations v-if="!error && (!pending || refreshing)" :window="data.window" />
          <details class="panel overview-limits">
            <summary>统计口径与观测限制</summary>
            <ul>
              <li v-for="limit in data.limitations" :key="limit">{{ limit }}</li>
            </ul>
            <p>
              图形使用近似数值展示趋势；分布详情保留完整整数计数。观测时间
              {{ formatTime(data.observed_at) }}，探针状态为当前状态。
            </p>
          </details>
        </section>
      </template>
    </StatePanel>
    <a-modal :open="!!detail" :title="detailTitle" :footer="null" :width="620" @cancel="detail = null"
      ><template v-if="detail"
        ><p class="muted">
          其他：{{ countText(detail.other) }} · 分布误差上界：{{ countText(detail.error_upper_bound) }}
        </p>
        <ListTable
          :data-source="detail.buckets.map(item => ({ ...item, name: bucketName(item) }))"
          :columns="[
            { title: '分布项', dataIndex: 'name' },
            { title: '告警数', dataIndex: 'count' },
          ]"
          row-key="key"
          :scroll="{ x: 420 }" /></template
    ></a-modal>
  </section>
</template>
<style scoped>
.overview-workspace {
  min-width: 0;
}
.overview-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: var(--section-gap);
  margin-bottom: var(--section-gap);
}
.overview-wide {
  grid-column: span 2;
}
.overview-grid .panel {
  margin: 0;
}
.overview-wide :deep(.chart-view) {
  height: 240px;
}
.overview-side {
  display: flex;
  flex-direction: column;
}
.overview-side > :last-child {
  flex: 1;
  align-content: space-evenly;
}
.overview-total {
  display: flex;
  gap: 12px;
  align-items: baseline;
  padding: 0;
  font-size: 13px;
  color: var(--muted);
  cursor: pointer;
  background: none;
  border: 0;
}
.overview-total h2,
.overview-total strong {
  color: var(--text);
}
.overview-total strong {
  font-size: 24px;
  line-height: 1.2;
}
.overview-total:hover strong {
  color: var(--link);
}
.overview-scope {
  display: grid;
  padding: 0 var(--panel-inset) 10px;
}
.overview-scope button {
  display: flex;
  gap: 10px;
  align-items: center;
  padding: 9px 2px;
  font-size: 14px;
  color: var(--record-text);
  text-align: left;
  cursor: pointer;
  background: none;
  border: 0;
}
.overview-scope button + button {
  border-top: 1px solid var(--line);
}
.overview-scope :deep(.anticon) {
  font-size: 16px;
  color: var(--primary);
}
.overview-scope strong {
  margin-left: auto;
  font-size: 16px;
  font-variant-numeric: tabular-nums;
}
.overview-scope button:hover {
  color: var(--link);
}
.overview-scope strong[data-attention] {
  color: var(--danger);
}
.overview-empty {
  display: grid;
  place-items: center;
  min-height: 116px;
}
/* 集团四项默认折叠，合在一个面板里逐行列出。 */
.overview-group > :deep(.panel) {
  margin: 0;
  padding: 0;
  border: 0;
  border-radius: 0;
  box-shadow: none;
}
.overview-group > :deep(.panel + .panel) {
  border-top: 1px solid var(--line);
}
.overview-group > :deep(.panel > summary) {
  padding: 12px var(--panel-inset);
  font-weight: 600;
  cursor: pointer;
}
.overview-limits > :not(summary) {
  margin: 0;
  padding-inline: var(--panel-inset);
  color: var(--muted);
  font-size: 13px;
  line-height: 1.8;
}
.overview-limits > ul {
  padding-inline-start: 34px;
}
.overview-limits > p {
  padding-bottom: var(--panel-inset);
}
.overview-group > :deep(.panel > summary:hover) {
  background: var(--row-hover);
}
@media (max-width: 1180px) {
  .overview-grid {
    grid-auto-flow: dense;
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
</style>
