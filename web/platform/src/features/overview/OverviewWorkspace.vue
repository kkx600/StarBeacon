<script setup lang="ts">
import { refreshing } from '@starbeacon/shared/refresh.ts';
import RefreshControl from '@starbeacon/shared/components/RefreshControl.vue';
import { useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import { computed, defineAsyncComponent, onMounted, onScopeDispose, ref } from 'vue';
import { useRouter } from 'vue-router';
import {
  Modal as AModal,
  Progress as AProgress,
  Checkbox as ACheckbox,
  Collapse as ACollapse,
  Select as ASelect,
  ConfigProvider as AConfigProvider,
  theme,
} from 'ant-design-vue';
import type { EChartsCoreOption } from 'echarts/core';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { formatTime } from '@starbeacon/shared/types.ts';
import { palette, screenChartPalette } from '@starbeacon/shared/theme.ts';
import { countText, percentage, severityName, type Bucket, type Distribution } from './overview';
import { useOverview } from './useOverview';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import { RightOutlined } from '@ant-design/icons-vue';
import OverviewPriorities from './OverviewPriorities.vue';
import AlertSourceProgress from './AlertSourceProgress.vue';
const GroupAssetImpact = defineAsyncComponent(() => import('./GroupAssetImpact.vue'));
const GroupOperations = defineAsyncComponent(() => import('./GroupOperations.vue'));
const GroupRiskSummary = defineAsyncComponent(() => import('./GroupRiskSummary.vue'));
const GroupAssetSummary = defineAsyncComponent(() => import('./GroupAssetSummary.vue'));
const MonitoringCoverage = defineAsyncComponent(() => import('./MonitoringCoverage.vue'));
const ChartView = defineAsyncComponent(() => import('@starbeacon/shared/components/ChartView.vue'));
const message = useFeedback();
const props = withDefaults(defineProps<{ screen?: boolean }>(), { screen: false });
const ACollapsePanel = ACollapse.Panel;
const state = useOverview(),
  router = useRouter(),
  screenElement = ref<HTMLElement>(),
  { data, pending, error, hours, automatic } = state;
// 全屏只呈现当前元素的子树，时间选择、说明与明细浮层需要留在大屏内。
const screenContainer = () => screenElement.value ?? document.body;
const screenTheme = {
  inherit: false,
  algorithm: theme.darkAlgorithm,
  token: {
    colorPrimary: palette.screenBlue,
    colorLink: palette.screenLink,
    colorBgContainer: palette.screenPanel,
    colorBgElevated: palette.screenMetric,
    colorBorderSecondary: palette.screenLine,
    colorText: palette.screenText,
    colorTextSecondary: palette.screenMuted,
    colorTextHeading: palette.screenText,
    borderRadius: 8,
    controlHeight: 34,
  },
};
const axis = computed(() =>
  props.screen
    ? {
        axisLabel: { color: palette.screenMuted },
        nameTextStyle: { color: palette.screenMuted },
        axisLine: { lineStyle: { color: palette.screenLine } },
        splitLine: { lineStyle: { color: palette.screenLine } },
      }
    : {},
);
const lineColor = computed(() => (props.screen ? screenChartPalette[0]! : palette.primary));
const metrics = computed(() =>
  data.value
    ? [
        { label: '已索引告警', value: data.value.events.total, path: '/alerts' },
        { label: '登记资产', value: data.value.inventory.assets, path: '/inventory/list' },
        { label: '在线探针', value: data.value.inventory.online, path: '/sensors' },
        { label: '离线探针', value: data.value.inventory.offline, path: '/sensors' },
      ]
    : [],
);
const trend = computed<EChartsCoreOption>(() => ({
  grid: { left: 50, right: 12, top: 32, bottom: 45 },
  xAxis: {
    ...axis.value,
    type: 'category',
    data: data.value?.events.trend.map(b => formatTime(b.key)) ?? [],
    axisLabel: {
      ...axis.value.axisLabel,
      hideOverlap: true,
      formatter: (value: string) => (value.length >= 19 ? value.slice(5, 16) : value),
    },
  },
  yAxis: { ...axis.value, type: 'value', min: 0, minInterval: 1, name: '告警数' },
  series: [
    {
      type: 'line',
      data: data.value?.events.trend.map(b => Number(b.count)) ?? [],
      showSymbol: data.value?.events.trend.length === 1,
      lineStyle: { color: lineColor.value, width: 3 },
      itemStyle: { color: lineColor.value },
      areaStyle: { color: lineColor.value, opacity: 0.08 },
    },
  ],
}));
function rankOption(buckets: readonly Bucket[], color: string): EChartsCoreOption {
  return {
    grid: { left: 100, right: 24, top: 12, bottom: 28, containLabel: false },
    xAxis: { ...axis.value, type: 'value', min: 0, minInterval: 1 },
    yAxis: {
      ...axis.value,
      type: 'category',
      inverse: true,
      data: buckets.map(b => b.key),
      axisLabel: { ...axis.value.axisLabel, width: 85, overflow: 'truncate' },
    },
    series: [
      {
        type: 'bar',
        data: buckets.map(b => Number(b.count)),
        itemStyle: { color, borderRadius: [0, 4, 4, 0] },
        barMaxWidth: 22,
      },
    ],
  };
}
const protocolOption = computed(() =>
  rankOption(data.value?.events.protocols.buckets ?? [], props.screen ? screenChartPalette[1]! : palette.teal),
);
const ruleOption = computed(() =>
  rankOption(data.value?.events.rules.buckets ?? [], props.screen ? screenChartPalette[2]! : palette.violet),
);
function severityColor(level: string) {
  if (level === 'high') return props.screen ? palette.screenDanger : palette.dangerDot;
  if (level === 'medium') return props.screen ? palette.screenAmber : palette.warningDot;
  if (level === 'low') return lineColor.value;
  return palette.chartNeutral;
}
// 日粒度由服务端按 UTC 自然日分桶，刻度仍按浏览器时区标出每个桶的起点。
const trendInterval = computed(() => (data.value?.events.interval === 'day' ? '按天（UTC 日界）' : '按小时'));
const trendLabel = computed(() =>
  data.value
    ? `已索引告警趋势，${formatTime(data.value.window.start)} 至 ${formatTime(data.value.window.end)}，${trendInterval.value}汇总，${data.value.alert_progress?.state === 'complete' ? '共' : '已观测'} ${data.value.events.total} 条告警。图形用于近似展示。`
    : '暂无告警趋势数据',
);
function distributionLabel(title: string, value: Distribution) {
  return `${title}，${value.buckets.map(b => `${b.key}：${b.count} 条`).join('；')}；其他：${value.other} 条；分布误差上界：${value.error_upper_bound} 条。`;
}
const detail = ref<Distribution | null>(null),
  detailTitle = ref('');
const isFullscreen = ref(false);
function updateFullscreen() {
  isFullscreen.value = !!document.fullscreenElement;
}
onMounted(() => {
  updateFullscreen();
  document.addEventListener('fullscreenchange', updateFullscreen);
});
onScopeDispose(() => document.removeEventListener('fullscreenchange', updateFullscreen));
function show(title: string, value: Distribution) {
  detailTitle.value = title;
  detail.value = value;
}
async function fullscreen() {
  try {
    if (document.fullscreenElement) await document.exitFullscreen();
    else if (screenElement.value?.requestFullscreen) await screenElement.value.requestFullscreen();
    else message.info('当前浏览器不支持全屏展示');
  } catch {
    message.error('无法切换全屏，请检查浏览器权限');
  } finally {
    updateFullscreen();
  }
}
function alerts() {
  if (data.value)
    void router.push({ path: '/alerts', query: { start: data.value.window.start, end: data.value.window.end } });
}
</script>
<template>
  <section ref="screenElement" :class="['overview-workspace', { 'overview-screen': props.screen }]">
    <a-config-provider
      :theme="props.screen ? screenTheme : undefined"
      :get-popup-container="props.screen ? screenContainer : undefined"
    >
      <PageHeader
        :title="props.screen ? '态势大屏' : '态势总览'"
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
          /><a-checkbox v-model:checked="automatic">自动刷新</a-checkbox
          ><RefreshControl :loading="pending" @refresh="state.refresh" /><a-button
            v-if="props.screen"
            :aria-pressed="isFullscreen"
            @click="fullscreen"
            >{{ isFullscreen ? '退出全屏' : '全屏展示' }}</a-button
          ><a-button v-else @click="router.push('/overview/screen')">态势大屏</a-button>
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
          <OverviewPriorities :window="data.window" />
          <div class="panel overview-metrics">
            <a-button
              v-for="metric in metrics"
              :key="metric.label"
              class="overview-metric"
              @click="metric.path === '/alerts' ? alerts() : router.push(metric.path)"
              ><span>{{ metric.label }}</span
              ><strong :title="metric.value">{{
                metric.path === '/alerts'
                  ? `${data.alert_progress?.state === 'complete' ? '共' : '已观测'} ${countText(metric.value)} 条`
                  : countText(metric.value)
              }}</strong
              ><RightOutlined aria-hidden="true"
            /></a-button>
          </div>
          <AlertSourceProgress :progress="data.alert_progress" />
          <p class="muted overview-observation">
            统计范围：{{ formatTime(data.window.start) }} — {{ formatTime(data.window.end) }} · 观测时间：{{
              formatTime(data.observed_at)
            }}
            · 探针状态为当前状态
          </p>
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
                <h2>告警趋势</h2>
                <span>{{ trendInterval }}</span>
              </div>
              <ChartView
                v-if="data.events.total !== '0' && data.events.trend.length"
                :option="trend"
                :label="trendLabel"
              />
              <p v-else class="muted overview-empty">暂无告警趋势数据</p>
            </section>
            <section class="panel">
              <div class="panel-header">
                <h2>告警级别</h2>
                <a-button type="link" size="small" @click="show('告警级别', data.events.severity)">查看分布</a-button>
              </div>
              <div class="overview-severities">
                <div v-for="b in data.events.severity.buckets" :key="b.key">
                  <div class="distribution-label">
                    <span>{{ severityName[b.key] ?? b.key }}</span><strong :title="b.count">{{
                      countText(b.count)
                    }}</strong>
                  </div>
                  <a-progress
                    :percent="percentage(b.count, data.events.total)"
                    :show-info="false"
                    :stroke-color="severityColor(b.key)"
                  />
                </div>
                <p v-if="!data.events.severity.buckets.length" class="muted">暂无告警级别数据</p>
              </div>
            </section>
            <section class="panel">
              <div class="panel-header">
                <h2>协议分布</h2>
                <a-button type="link" size="small" @click="show('协议分布', data.events.protocols)">查看分布</a-button>
              </div>
              <ChartView
                v-if="data.events.total !== '0' && data.events.protocols.buckets.length"
                :option="protocolOption"
                :label="distributionLabel('协议 Top 10 分布', data.events.protocols)"
              />
              <p v-else class="muted overview-empty">暂无协议数据</p>
            </section>
            <section class="panel">
              <div class="panel-header">
                <h2>规则命中分布</h2>
                <a-button type="link" size="small" @click="show('规则命中分布', data.events.rules)">查看分布</a-button>
              </div>
              <ChartView
                v-if="data.events.total !== '0' && data.events.rules.buckets.length"
                :option="ruleOption"
                :label="distributionLabel('规则 Top 10 分布', data.events.rules)"
              />
              <p v-else class="muted overview-empty">暂无规则命中数据</p>
            </section>
            <section class="panel">
              <div class="panel-header">
                <h2>监测范围</h2>
                <a-button type="link" size="small" @click="show('探针告警分布', data.events.sensors)"
                  >探针告警分布</a-button
                >
              </div>
              <dl class="overview-scope">
                <div>
                  <dt>已登记资产组</dt>
                  <dd>{{ countText(data.inventory.groups) }}</dd>
                </div>
                <div>
                  <dt>已登记网段</dt>
                  <dd>{{ countText(data.inventory.networks) }}</dd>
                </div>
                <div>
                  <dt>已登记探针</dt>
                  <dd>{{ countText(data.inventory.sensors) }}</dd>
                </div>
                <div>
                  <dt>停用探针</dt>
                  <dd>{{ countText(data.inventory.disabled) }}</dd>
                </div>
              </dl>
            </section>
          </div>
          <GroupAssetSummary
            v-if="data.group_assets && !error"
            v-show="!pending || refreshing"
            :summary="data.group_assets"
          />
          <GroupRiskSummary v-if="!error && (!pending || refreshing)" :as-of="data.window.end" />
          <GroupAssetImpact v-if="!error && (!pending || refreshing)" :window="data.window" />
          <GroupOperations v-if="!error && (!pending || refreshing)" :window="data.window" />
          <MonitoringCoverage :window="data.window" />
          <a-collapse class="section-gap"
            ><a-collapse-panel key="limits" header="统计口径与观测限制"
              ><ul>
                <li v-for="limit in data.limitations" :key="limit">{{ limit }}</li>
              </ul>
              <p>图形使用近似数值展示趋势；分布详情保留完整整数计数。</p></a-collapse-panel
            ></a-collapse
          >
        </template>
      </StatePanel>
      <a-modal :open="!!detail" :title="detailTitle" :footer="null" :width="620" @cancel="detail = null"
        ><template v-if="detail"
          ><p class="muted">
            其他：{{ countText(detail.other) }} · 分布误差上界：{{ countText(detail.error_upper_bound) }}
          </p>
          <ListTable
            :data-source="detail.buckets.map(item => ({ ...item, name: severityName[item.key] ?? item.key }))"
            :columns="[
              { title: '分布项', dataIndex: 'name' },
              { title: '告警数', dataIndex: 'count' },
            ]"
            row-key="key"
            :scroll="{ x: 420 }" /></template
      ></a-modal>
    </a-config-provider>
  </section>
</template>
<style scoped>
.overview-workspace {
  min-width: 0;
}
.overview-metrics {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  background: var(--line);
  gap: 1px;
}
.overview-metric.ant-btn {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  gap: 4px;
  align-content: center;
  text-align: left;
  height: auto;
  min-width: 0;
  white-space: normal;
  border: 0;
  border-radius: 0;
  box-shadow: none;
  color: var(--muted);
  background: var(--surface);
  padding: var(--related-gap) var(--panel-inset);
}
.overview-metric.ant-btn:hover {
  background: var(--selection-surface);
}
.overview-metric.ant-btn:focus-visible {
  outline-offset: -3px;
}
.overview-metric strong {
  grid-column: 1;
  color: var(--text);
  font-size: 20px;
  line-height: 1.35;
  overflow-wrap: anywhere;
  font-variant-numeric: tabular-nums;
}
.overview-metric :deep(.anticon) {
  grid-column: 2;
  grid-row: 1 / 3;
  align-self: center;
  font-size: 12px;
}
.overview-observation {
  font-size: 12px;
  margin: 8px 0;
  overflow-wrap: anywhere;
}
.overview-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
  margin-bottom: var(--section-gap);
}
.overview-wide {
  grid-column: span 2;
}
.overview-grid .panel {
  min-width: 0;
  margin: 0;
}
.overview-severities {
  padding: 12px;
  display: grid;
  gap: 12px;
}
.distribution-label {
  display: flex;
  justify-content: space-between;
  gap: 8px;
}
.overview-scope {
  margin: 0 var(--panel-inset) var(--panel-inset);
  display: grid;
  gap: 14px;
}
.overview-scope > div {
  display: flex;
  justify-content: space-between;
  gap: 12px;
}
.overview-scope dd {
  margin: 0;
  font-weight: 600;
}
.overview-empty {
  min-height: 116px;
  display: grid;
  place-items: center;
}
.overview-screen {
  --text: var(--screen-text);
  --muted: var(--screen-muted);
  --field-label: var(--screen-muted);
  --surface: var(--screen-panel);
  --line: var(--screen-line);
  --primary: var(--screen-blue);
  --link: var(--screen-link);
  --row-hover: var(--screen-line);
  --selection-surface: var(--screen-line);
  --selection-text: var(--screen-text);
  --metric-value: var(--screen-number);
  --metric-size: 24px;
  --metric-danger: var(--screen-danger);
  --metric-warning: var(--screen-amber);
  position: relative;
  background: var(--screen-workspace);
  color: var(--screen-text);
  padding: var(--panel-inset);
  border-radius: 8px;
}
.overview-screen :deep(.page-header) {
  margin-bottom: var(--section-gap);
}
.overview-screen :deep(.page-heading h1) {
  font-size: 24px;
}
.overview-screen :deep(.priority-toggle),
.overview-screen .overview-metric.ant-btn {
  background: var(--screen-metric);
  padding-block: var(--panel-inset);
}
.overview-screen :deep(.priority-toggle:hover),
.overview-screen :deep(.priority-toggle[aria-expanded='true']),
.overview-screen .overview-metric.ant-btn:hover {
  background: var(--screen-line);
}
.overview-screen .overview-metric strong,
.overview-screen .overview-scope dd,
.overview-screen .distribution-label strong {
  color: var(--screen-number);
  font-size: 24px;
}
.overview-screen:fullscreen {
  padding: 30px;
  border-radius: 0;
  overflow: auto;
}
.overview-screen .chart-view {
  height: 280px;
}
@media (min-width: 1650px) {
  .overview-screen .chart-view {
    height: 340px;
  }
}
@media (max-width: 1180px) {
  .overview-metrics {
    grid-template-columns: minmax(0, 1.4fr) repeat(3, minmax(0, 1fr));
  }
  .overview-metric.ant-btn {
    padding-inline: var(--related-gap);
  }
  .overview-metric strong {
    font-size: 16px;
  }
  .overview-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .overview-wide {
    grid-column: span 2;
  }
}
@media (prefers-reduced-motion: reduce) {
  .overview-metric {
    transition: none;
  }
}
</style>
