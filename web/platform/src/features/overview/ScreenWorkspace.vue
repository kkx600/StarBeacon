<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref, shallowRef } from 'vue';
import { useRouter } from 'vue-router';
import type { EChartsCoreOption } from 'echarts/core';
import { FullscreenExitOutlined, FullscreenOutlined, RollbackOutlined } from '@ant-design/icons-vue';
import ChartView from '@starbeacon/shared/components/ChartView.vue';
import { useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import { interfaceTotal, mirrorInterfaces } from '@starbeacon/shared/hostMetrics.ts';
import { protocolGroupName } from '@starbeacon/shared/protocolNames.ts';
import { palette } from '@starbeacon/shared/theme.ts';
import type { Sensor } from '@starbeacon/shared/types.ts';
import { formatBitRate, formatNumber } from '@starbeacon/shared/utils/format.ts';
import { countryName, locationName, type AddressInfo } from '../../addressInfo';
import { groupAlerts, useScreen } from './useScreen';
import { severityName } from './overview';
import AttackMap from './AttackMap.vue';
import { flightOf, homePosition, savedHome } from './attacks';

const message = useFeedback();
const router = useRouter();
const { sensors, alerts, overview, origins, attacks, sessions, traffic, online, currentRate } = useScreen();
const homeName = savedHome(),
  home = homePosition(homeName);
const flights = computed(() => attacks.data.value?.events.flatMap(item => flightOf(item, home) ?? []) ?? []);
const root = ref<HTMLElement>();
const now = shallowRef(new Date());
const scale = ref(1);
const isFullscreen = ref(false);
let clock: ReturnType<typeof setInterval> | undefined;
function measure() {
  isFullscreen.value = !!document.fullscreenElement;
  scale.value = Math.min(2, Math.max(0.7, window.innerWidth / 1920));
}
onMounted(() => {
  measure();
  clock = setInterval(() => (now.value = new Date()), 1000);
  window.addEventListener('resize', measure);
  document.addEventListener('fullscreenchange', measure);
});
onScopeDispose(() => {
  clearInterval(clock);
  window.removeEventListener('resize', measure);
  document.removeEventListener('fullscreenchange', measure);
});
async function fullscreen() {
  try {
    if (document.fullscreenElement) await document.exitFullscreen();
    else if (root.value?.requestFullscreen) await root.value.requestFullscreen();
    else message.info('当前浏览器不支持全屏展示');
  } catch {
    message.error('无法切换全屏，请检查浏览器权限');
  } finally {
    measure();
  }
}
async function leave() {
  if (document.fullscreenElement) await document.exitFullscreen().catch(() => undefined);
  await router.push('/overview/dashboard');
}

const clockText = computed(() => now.value.toLocaleString('zh-CN', { hour12: false }));
const severities = computed(() => {
  const rows = overview.data.value?.events.severity.buckets ?? [];
  return ['high', 'medium', 'low', 'unknown'].flatMap(key => {
    const count = Number(rows.find(row => row.key === key)?.count ?? 0);
    return count || key !== 'unknown' ? [{ key, label: severityName[key] ?? key, count }] : [];
  });
});
const severityTotal = computed(() => severities.value.reduce((sum, row) => sum + row.count, 0));
const highAlerts = computed(() => severities.value.find(row => row.key === 'high')?.count ?? 0);
const metric = (value: number | string | null | undefined) =>
  value === null || value === undefined ? '—' : typeof value === 'number' ? formatNumber(value) : value;
const metrics = computed(() => [
  { label: '镜像流量', value: currentRate.value === null ? '—' : formatBitRate(currentRate.value), tone: 'accent' },
  { label: '24 小时告警', value: overview.data.value ? formatNumber(BigInt(overview.data.value.events.total)) : '—' },
  {
    label: '其中高危',
    value: overview.data.value ? metric(highAlerts.value) : '—',
    tone: highAlerts.value ? 'danger' : undefined,
  },
  { label: '1 小时会话', value: metric(sessions.data.value?.total) },
  {
    label: '在线探针',
    value: sensors.data.value ? `${online.value.length} / ${sensors.data.value.length}` : '—',
    note: online.value.some(blocked) ? '有探针采集受阻' : undefined,
    tone:
      sensors.data.value && (online.value.length < sensors.data.value.length || online.value.some(blocked))
        ? 'danger'
        : undefined,
  },
]);

const axis = computed(() => {
  const size = Math.round(12 * scale.value);
  return {
    axisLabel: { color: palette.screenMuted, fontSize: size, hideOverlap: true },
    axisLine: { lineStyle: { color: palette.screenLine } },
    splitLine: { lineStyle: { color: palette.screenLine, opacity: 0.6 } },
  };
});
const timeAxis = computed(() => ({
  ...axis.value,
  type: 'time',
  axisLabel: { ...axis.value.axisLabel, formatter: '{HH}:{mm}' },
  splitLine: { show: false },
}));
const grid = computed(() => {
  const gap = Math.round(10 * scale.value);
  return { left: gap, right: gap * 2, top: gap * 1.6, bottom: gap * 0.6, containLabel: true };
});
const trafficOption = computed<EChartsCoreOption>(() => {
  const points: [number, number | null][] = [];
  let prior = 0;
  for (const { at, rate } of traffic.data.value ?? []) {
    if (prior && at - prior > 150_000) points.push([prior + 60_000, null]);
    points.push([at, rate]);
    prior = at;
  }
  const end = traffic.at.value || Date.now();
  return {
    grid: grid.value,
    tooltip: {
      trigger: 'axis',
      valueFormatter: (value: unknown) => (typeof value === 'number' ? formatBitRate(value) : '无数据'),
    },
    xAxis: { ...timeAxis.value, min: end - 3600_000, max: end },
    yAxis: {
      ...axis.value,
      type: 'value',
      min: 0,
      splitNumber: 4,
      axisLabel: { ...axis.value.axisLabel, formatter: formatBitRate },
    },
    series: [
      {
        name: '镜像流量',
        type: 'line',
        data: points,
        showSymbol: points.length < 2,
        lineStyle: { color: palette.screenChartBlue, width: 2 },
        itemStyle: { color: palette.screenChartBlue },
        areaStyle: { color: palette.screenChartBlue, opacity: 0.14 },
      },
    ],
  };
});
const trendOption = computed<EChartsCoreOption>(() => ({
  grid: grid.value,
  tooltip: { trigger: 'axis' },
  xAxis: timeAxis.value,
  yAxis: { ...axis.value, type: 'value', min: 0, minInterval: 1, splitNumber: 3 },
  series: [
    {
      name: '告警',
      type: 'bar',
      data: overview.data.value?.events.trend.map(row => [Date.parse(row.key) + 1800_000, Number(row.count)]) ?? [],
      itemStyle: { color: palette.screenChartTeal, borderRadius: [3, 3, 0, 0] },
      barMaxWidth: 18 * scale.value,
    },
  ],
}));

interface Rank {
  key: string;
  title: string;
  note?: string;
  count: number;
}
const share = (rows: readonly Rank[], count: number) => `${(100 * count) / Math.max(1, rows[0]?.count ?? 0)}%`;
// 大屏空间有限，境外地址只写国家。
function place(info: AddressInfo) {
  if (info.owner || !info.public) return info.owner?.name ?? '内网';
  const { code, country } = info.location ?? {};
  return code === 'CN' ? locationName(info.location) : countryName(code, country);
}
const sources = computed<Rank[]>(
  () =>
    origins.data.value?.sources
      .slice(0, 6)
      .map(row => ({ key: row.address, title: row.address, note: place(row), count: row.count })) ?? [],
);
const targets = computed<Rank[]>(
  () =>
    origins.data.value?.targets
      .slice(0, 6)
      .map(row => ({ key: row.address, title: row.address, note: place(row), count: row.count })) ?? [],
);
const regions = computed<Rank[]>(
  () =>
    origins.data.value?.regions.slice(0, 5).map(row => {
      const title = row.province || countryName(row.code, row.country) || '未知地区';
      return { key: `${row.code}/${title}`, title, count: row.count };
    }) ?? [],
);
const protocols = computed<Rank[]>(() => {
  const rows = [...(sessions.data.value?.protocols ?? [])].sort((a, b) => b.count - a.count).slice(0, 5);
  return rows.map(row => ({
    key: row.protocol || 'none',
    title: protocolGroupName(row.protocol) || '无应用协议',
    count: row.count,
  }));
});
const live = computed(() => groupAlerts(alerts.data.value?.items ?? [], 12));
const time = (value: string) => new Date(value).toLocaleTimeString('zh-CN', { hour12: false });
function probeRate(probe: Sensor) {
  const rate = interfaceTotal(probe.health.metrics, mirrorInterfaces(probe.health.capture));
  return probe.status === 'online' && rate ? formatBitRate(rate.rx_bps) : '—';
}
const blocked = (probe: Sensor) => probe.health_summary?.state === 'capture_blocked';
function probeState(probe: Sensor) {
  if (probe.status !== 'online') return probe.status === 'offline' ? '离线' : '停用';
  return blocked(probe) ? '采集受阻' : '正常';
}
const percent = (value?: number | null) => (typeof value === 'number' ? `${Math.round(value)}%` : '—');
const probes = computed(() =>
  [...(sensors.data.value ?? [])]
    .sort(
      (a, b) =>
        Number(a.status === 'online') - Number(b.status === 'online') ||
        Number(blocked(b)) - Number(blocked(a)) ||
        a.name.localeCompare(b.name),
    )
    .slice(0, 6),
);
// 任一数据源失败时在页眉说明，面板继续显示上次结果。
const failures = computed(() =>
  Object.entries({
    探针: sensors,
    实时告警: alerts,
    态势统计: overview,
    来源统计: origins,
    攻击态势: attacks,
    会话: sessions,
    镜像流量: traffic,
  })
    .filter(([, item]) => item.error.value)
    .map(([name]) => name),
);
</script>

<template>
  <main ref="root" class="screen" :style="{ fontSize: 14 * scale + 'px' }">
    <header class="screen-header">
      <time>{{ clockText }}</time>
      <h1>态势大屏</h1>
      <div class="screen-tools">
        <span v-if="failures.length" class="screen-failure" role="status">{{ failures.join('、') }}暂时无法更新</span>
        <button type="button" :aria-pressed="isFullscreen" @click="fullscreen">
          <component :is="isFullscreen ? FullscreenExitOutlined : FullscreenOutlined" />{{
            isFullscreen ? '退出全屏' : '全屏展示'
          }}
        </button>
        <button type="button" @click="leave"><RollbackOutlined />返回</button>
      </div>
    </header>

    <section class="screen-metrics" aria-label="关键指标">
      <div v-for="item in metrics" :key="item.label">
        <span>{{ item.label }}</span><strong :data-tone="item.tone"
          >{{ item.value }}<small v-if="item.note">{{ item.note }}</small></strong
        >
      </div>
    </section>

    <div class="screen-body">
      <div class="screen-column">
        <section class="screen-panel">
          <h2>告警级别 <small>近 24 小时</small></h2>
          <div
            class="screen-severity"
            role="img"
            :aria-label="severities.map(row => `${row.label} ${row.count} 条`).join('，')"
          >
            <i
              v-for="row in severities"
              v-show="row.count"
              :key="row.key"
              :data-level="row.key"
              :style="{ flexGrow: Math.max(row.count, severityTotal * 0.02) }"
            />
          </div>
          <dl class="screen-levels">
            <div v-for="row in severities" :key="row.key" :data-level="row.key">
              <dt>{{ row.label }}</dt>
              <dd>{{ formatNumber(row.count) }}</dd>
            </div>
          </dl>
        </section>
        <section
          v-for="panel in [
            { title: '告警来源', rows: sources },
            { title: '告警目标', rows: targets },
          ]"
          :key="panel.title"
          class="screen-panel screen-grow"
        >
          <h2>{{ panel.title }} <small>近 24 小时</small></h2>
          <ol class="screen-rank">
            <li v-for="row in panel.rows" :key="row.key" :style="{ '--share': share(panel.rows, row.count) }">
              <span class="screen-address"
                ><b>{{ row.title }}</b
                ><small>{{ row.note }}</small></span
              ><strong>{{ formatNumber(row.count) }}</strong>
            </li>
          </ol>
          <p v-if="!panel.rows.length" class="screen-empty">暂无告警</p>
        </section>
      </div>

      <div class="screen-column">
        <section class="screen-panel screen-attack">
          <h2>攻击态势 <small>近 24 小时外部地址参与的告警</small></h2>
          <AttackMap
            :origins="attacks.data.value?.origins ?? []"
            :flights="flights"
            :home="home"
            :home-name="homeName"
          />
        </section>
        <div class="screen-pair screen-grow">
          <section class="screen-panel">
            <h2>镜像流量 <small>近 1 小时，在线探针合计</small></h2>
            <ChartView v-if="traffic.data.value?.length" :option="trafficOption" label="近 1 小时镜像流量曲线" />
            <p v-else class="screen-empty">
              {{ traffic.error.value || (traffic.data.value ? '尚未收到镜像流量样本' : '正在读取') }}
            </p>
          </section>
          <section class="screen-panel">
            <h2>告警趋势 <small>近 24 小时，按小时</small></h2>
            <ChartView v-if="overview.data.value" :option="trendOption" label="近 24 小时告警趋势" />
            <p v-else class="screen-empty">{{ overview.error.value || '正在读取' }}</p>
          </section>
        </div>
        <div class="screen-pair">
          <section
            v-for="panel in [
              { title: '涉及地区', note: '外部地址', rows: regions, empty: '没有外部地址参与的告警' },
              { title: '应用协议', note: '近 1 小时会话', rows: protocols, empty: '暂无会话' },
            ]"
            :key="panel.title"
            class="screen-panel"
          >
            <h2>
              {{ panel.title }} <small>{{ panel.note }}</small>
            </h2>
            <ol class="screen-rank">
              <li v-for="row in panel.rows" :key="row.key" :style="{ '--share': share(panel.rows, row.count) }">
                <b>{{ row.title }}</b><strong>{{ formatNumber(row.count) }}</strong>
              </li>
            </ol>
            <p v-if="!panel.rows.length" class="screen-empty">{{ panel.empty }}</p>
          </section>
        </div>
      </div>

      <div class="screen-column">
        <section class="screen-panel screen-grow screen-live">
          <h2>实时告警 <small>每 10 秒更新，相同来源、目标和规则已合并</small></h2>
          <TransitionGroup v-show="live.length" tag="ul" name="alert">
            <li v-for="row in live" :key="row.key" :data-level="row.alert.severity">
              <div>
                <b :title="row.alert.rule.name">{{ row.alert.rule.name || '未命名检测规则' }}</b><time>{{
                  time(row.alert['@timestamp'])
                }}</time>
              </div>
              <div>
                <span>{{ row.alert.source.ip }} → {{ row.alert.destination.ip }}</span
                ><small v-if="row.count > 1">{{ row.count === 100 ? '100+' : row.count }} 次</small>
              </div>
            </li>
          </TransitionGroup>
          <p v-if="!live.length" class="screen-empty">
            {{ alerts.error.value || (alerts.data.value ? '近 24 小时没有告警' : '正在读取') }}
          </p>
        </section>
        <section class="screen-panel">
          <h2>探针状态 <small>异常的排在前面</small></h2>
          <table class="screen-probes">
            <thead>
              <tr>
                <th>探针</th>
                <th>状态</th>
                <th>镜像流量</th>
                <th>丢包</th>
                <th>CPU</th>
                <th>内存</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="probe in probes" :key="probe.id" :data-status="blocked(probe) ? 'blocked' : probe.status">
                <td :title="probe.name">{{ probe.name }}</td>
                <td>{{ probeState(probe) }}</td>
                <td>{{ probeRate(probe) }}</td>
                <td>
                  {{
                    probe.status === 'online' && probe.health_summary?.drop_percent != null
                      ? probe.health_summary.drop_percent.toFixed(2) + '%'
                      : '—'
                  }}
                </td>
                <td>{{ probe.status === 'online' ? percent(probe.health.cpu_percent) : '—' }}</td>
                <td>{{ probe.status === 'online' ? percent(probe.health.memory_percent) : '—' }}</td>
              </tr>
            </tbody>
          </table>
          <p v-if="!probes.length" class="screen-empty">
            {{ sensors.error.value || (sensors.data.value ? '尚未登记探针' : '正在读取') }}
          </p>
        </section>
      </div>
    </div>
  </main>
</template>

<style scoped>
.screen {
  display: flex;
  min-width: 1200px;
  min-height: 100vh;
  flex-direction: column;
  gap: 0.9em;
  padding: 1em 1.4em 1.2em;
  background: var(--screen-workspace);
  color: var(--screen-text);
  font-variant-numeric: tabular-nums;
}
.screen-header {
  display: grid;
  grid-template-columns: 1fr auto 1fr;
  align-items: center;
}
.screen-header time {
  color: var(--screen-muted);
  font-size: 1.15em;
}
.screen-header h1 {
  margin: 0;
  font-size: 2em;
  font-weight: 600;
  letter-spacing: 0.18em;
}
.screen-tools {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 0.6em;
}
.screen-tools button {
  display: inline-flex;
  align-items: center;
  gap: 0.4em;
  padding: 0.4em 0.9em;
  border: 1px solid var(--screen-line);
  border-radius: 6px;
  background: var(--screen-panel);
  color: var(--screen-link);
  cursor: pointer;
}
.screen-tools button:hover,
.screen-tools button:focus-visible {
  border-color: var(--screen-link);
}
.screen-failure {
  color: var(--screen-amber);
}
.screen-metrics {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 0.9em;
}
.screen-metrics > div,
.screen-panel {
  border: 1px solid var(--screen-line);
  border-radius: 10px;
  background: var(--screen-panel);
}
.screen-metrics > div {
  display: grid;
  gap: 0.15em;
  padding: 0.7em 1.1em;
}
.screen-metrics small {
  margin-left: 0.7em;
  font-size: 0.45em;
  font-weight: 400;
}
.screen-metrics span {
  color: var(--screen-muted);
}
.screen-metrics strong {
  color: var(--screen-text);
  font-size: 2.1em;
  font-weight: 600;
  line-height: 1.2;
}
.screen-metrics strong[data-tone='accent'] {
  color: var(--screen-number);
}
.screen-metrics strong[data-tone='danger'] {
  color: var(--screen-danger);
}
.screen-body {
  display: grid;
  min-height: 0;
  flex: 1;
  grid-template-columns: minmax(0, 25fr) minmax(0, 46fr) minmax(0, 29fr);
  gap: 0.9em;
}
.screen-column {
  display: flex;
  min-width: 0;
  min-height: 0;
  flex-direction: column;
  gap: 0.9em;
}
.screen-panel {
  display: flex;
  min-width: 0;
  min-height: 0;
  flex-direction: column;
  padding: 0.8em 1.1em;
}
.screen-grow {
  flex: 1 1 0;
}
/* 地图保持比例，背景略亮以突出中心位置。 */
.screen-attack {
  background:
    radial-gradient(60% 80% at 50% 50%, color-mix(in srgb, var(--screen-chart-blue) 22%, transparent), transparent 75%),
    var(--screen-panel);
}
.screen-panel h2 {
  margin: 0 0 0.6em;
  font-size: 1.1em;
  font-weight: 600;
}
.screen-panel h2 small {
  margin-left: 0.5em;
  color: var(--screen-muted);
  font-size: 0.8em;
  font-weight: 400;
}
.screen-panel :deep(.chart-view) {
  min-height: 8.4em;
  flex: 1;
  height: auto;
}
.screen-pair {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0.9em;
}
.screen-empty {
  margin: auto;
  padding: 1em;
  color: var(--screen-muted);
}
.screen-severity {
  display: flex;
  height: 1em;
  gap: 2px;
}
.screen-severity i {
  flex-basis: 0;
  border-radius: 2px;
  background: var(--screen-line);
}
.screen-severity i[data-level='high'],
.screen-levels [data-level='high'] dt::before {
  background: var(--screen-danger);
}
.screen-severity i[data-level='medium'],
.screen-levels [data-level='medium'] dt::before {
  background: var(--screen-chart-amber);
}
.screen-severity i[data-level='low'],
.screen-levels [data-level='low'] dt::before {
  background: var(--screen-chart-blue);
}
.screen-levels {
  display: flex;
  justify-content: space-between;
  margin: 0.7em 0 0;
}
.screen-levels dt {
  display: flex;
  align-items: center;
  gap: 0.4em;
  color: var(--screen-muted);
}
.screen-levels dt::before {
  width: 0.6em;
  height: 0.6em;
  border-radius: 50%;
  background: var(--screen-line);
  content: '';
}
.screen-levels dd {
  margin: 0;
  font-size: 1.5em;
  font-weight: 600;
}
.screen-rank {
  display: flex;
  min-height: 0;
  flex: 1;
  flex-direction: column;
  justify-content: space-evenly;
  gap: 0.35em;
  margin: 0;
  padding: 0;
  list-style: none;
}
.screen-rank li {
  position: relative;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.8em;
  padding-bottom: 0.65em;
}
.screen-rank li::before,
.screen-rank li::after {
  position: absolute;
  bottom: 0;
  left: 0;
  width: 100%;
  height: 0.35em;
  border-radius: 0.2em;
  background: var(--screen-line);
  content: '';
}
.screen-rank li::after {
  width: max(3px, var(--share));
  background: var(--screen-chart-blue);
}
.screen-rank b {
  overflow: hidden;
  font-weight: 500;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.screen-address {
  display: flex;
  min-width: 0;
  align-items: baseline;
  gap: 0.7em;
}
.screen-address b {
  flex: none;
}
.screen-address small {
  overflow: hidden;
  color: var(--screen-muted);
  text-overflow: ellipsis;
  white-space: nowrap;
}
.screen-live ul {
  display: flex;
  min-height: 0;
  flex: 1;
  flex-direction: column;
  gap: 0.5em;
  margin: 0;
  padding: 0;
  overflow: hidden;
  list-style: none;
}
.screen-live li {
  padding: 0.35em 0.7em;
  border-left: 3px solid var(--screen-chart-blue);
  background: var(--screen-metric);
}
.screen-live li[data-level='high'],
.screen-live li[data-level='critical'] {
  border-left-color: var(--screen-danger);
}
.screen-live li[data-level='medium'] {
  border-left-color: var(--screen-chart-amber);
}
.screen-live li > div {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 0.8em;
}
.screen-live b {
  overflow: hidden;
  font-weight: 500;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.screen-live time,
.screen-live span,
.screen-live small {
  flex: none;
  color: var(--screen-muted);
  font-size: 0.86em;
}
.screen-live small {
  color: var(--screen-amber);
}
.alert-enter-active {
  transition: background-color 1.5s ease;
}
.alert-enter-from {
  background-color: var(--screen-line);
}
.alert-leave-active {
  display: none;
}
@media (prefers-reduced-motion: reduce) {
  .alert-enter-active {
    transition: none;
  }
}
.screen-probes {
  width: 100%;
  border-collapse: collapse;
  table-layout: fixed;
}
.screen-probes th {
  color: var(--screen-muted);
  font-size: 0.86em;
  font-weight: 400;
}
.screen-probes th,
.screen-probes td {
  overflow: hidden;
  padding: 0.35em 0.2em;
  border-bottom: 1px solid var(--screen-line);
  text-align: right;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.screen-probes th:first-child {
  width: 27%;
}
.screen-probes th:nth-child(2) {
  width: 16%;
}
.screen-probes th:nth-child(3) {
  width: 24%;
}
.screen-probes th:first-child,
.screen-probes td:first-child {
  text-align: left;
}
.screen-probes td:nth-child(2) {
  color: var(--screen-teal);
}
.screen-probes tr:not([data-status='online']) td:nth-child(2) {
  color: var(--screen-danger);
}
.screen-probes tr[data-status='disabled'] td:nth-child(2) {
  color: var(--screen-muted);
}
</style>
