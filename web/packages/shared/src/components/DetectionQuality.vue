<script setup lang="ts">
import { computed, onMounted, onScopeDispose, shallowRef } from 'vue';
import { Descriptions as ADescriptions, Table as ATable } from 'ant-design-vue';
import type { CaptureConfig } from '../types';
import { formatTime } from '../types';
import { formatBytes } from '../utils/format';
import ListTable from './ListTable.vue';
import {
  qualityCounters,
  qualityDisplayState,
  qualityFacetNames,
  qualityFacetStates,
  qualityHelp,
  qualityStates,
  readQuality,
} from '../detectionQuality';
const ADescriptionsItem = ADescriptions.Item;
const props = withDefaults(
  defineProps<{
    capture?: Pick<CaptureConfig, 'status' | 'config_sha256' | 'quality'>;
    online?: boolean;
    historical?: boolean;
  }>(),
  { online: true, historical: false },
);
const now = shallowRef(Date.now());
let timer: ReturnType<typeof setInterval> | undefined;
onMounted(() => {
  if (!props.historical)
    timer = setInterval(() => {
      now.value = Date.now();
    }, 1000);
});
onScopeDispose(() => {
  clearInterval(timer);
});
const report = computed(() => readQuality(props.capture?.quality, props.capture?.config_sha256));
const state = computed(() =>
  report.value
    ? props.historical
      ? report.value.state
      : qualityDisplayState(report.value, props.capture?.status === 'running', props.online, now.value)
    : 'unavailable',
);
const interval = computed(() => state.value === 'observed');
const path = computed(() => (interval.value ? report.value?.path : undefined));
const rows = computed(() => report.value?.counters ?? []);
const facets = computed(() =>
  Object.entries(qualityFacetNames).map(([key, label]) => ({
    key,
    label,
    state: interval.value ? report.value![key as keyof typeof qualityFacetNames].state : 'unknown',
  })),
);
const columns = [
  { title: '原生指标', key: 'metric', width: 270 },
  { title: '本次进程累计 / 当前值', key: 'total', width: 205 },
  { title: '区间增量', key: 'delta', width: 180 },
];
const interfaceColumns = [
  { title: '采集网卡', dataIndex: 'name', width: 108, className: 'technical' },
  { title: '驱动接收', key: 'volume', width: 166 },
  { title: '驱动差错', key: 'driver', width: 166 },
  { title: '原包记录', key: 'recorder', width: 166 },
];
const number = (value?: string) =>
  value === undefined ? '未提供' : new Intl.NumberFormat('zh-CN').format(BigInt(value));
function rate(value?: string) {
  if (value === undefined || !path.value) return '未提供';
  const milliseconds = Date.parse(path.value.ended_at) - Date.parse(path.value.started_at);
  return ((Number(value) * 8) / (milliseconds * 1000)).toFixed(2) + ' Mbit/s';
}
</script>
<template>
  <a-alert
    :type="state === 'observed' ? 'info' : 'warning'"
    show-icon
    :message="qualityStates[state]"
    :description="qualityHelp[state]"
    class="section-gap"
  />
  <div class="quality-facets section-gap">
    <div v-for="facet in facets" :key="facet.key" class="quality-facet">
      <span>{{ facet.label }}</span><strong
        :class="{ 'quality-limited': facet.state === 'limited', 'quality-policy': facet.state === 'policy_applied' }"
        >{{ qualityFacetStates[facet.state as keyof typeof qualityFacetStates] }}</strong
      >
    </div>
  </div>
  <template v-if="report">
    <a-descriptions size="small" bordered :column="1" class="section-gap">
      <a-descriptions-item label="原生采样时间">{{ formatTime(report.sampled_at) }}</a-descriptions-item>
      <a-descriptions-item label="采集器读取时间">{{ formatTime(report.received_at) }}</a-descriptions-item>
      <a-descriptions-item label="区间起点">{{
        interval ? formatTime(report.interval_started_at) : '未建立可比较区间'
      }}</a-descriptions-item>
      <a-descriptions-item label="引擎运行标识"
        ><span class="quality-identity">{{ report.engine_run_id || '尚未启动' }}</span></a-descriptions-item
      >
      <a-descriptions-item v-if="report.reset_counters.length" label="复位指标">{{
        report.reset_counters.map(key => qualityCounters[key][0]).join('、')
      }}</a-descriptions-item>
    </a-descriptions>
    <div class="table-wrap">
      <a-table
        :columns="columns"
        :data-source="rows"
        row-key="key"
        size="small"
        :pagination="false"
        :scroll="{ x: 655, y: 340 }"
        ><template #bodyCell="{ column, record }">
          <template v-if="column.key === 'metric'"
            ><span>{{ qualityCounters[record.key as keyof typeof qualityCounters][0] }}</span
            ><small class="quality-native">{{ record.key }}</small
            ><small v-if="record.observed_resets !== undefined && record.observed_resets !== '0'" class="quality-native"
              >本次进程观测复位 {{ number(record.observed_resets) }} 次</small
            ></template
          >
          <template v-else-if="column.key === 'total'">{{
            record.key === 'decoder.bytes' && record.total !== undefined
              ? formatBytes(record.total)
              : number(record.total)
          }}</template>
          <template v-else-if="column.key === 'delta'"
            ><span
              :class="{
                'quality-limited':
                  interval &&
                  record.delta !== undefined &&
                  record.delta !== '0' &&
                  ['capture', 'inspection', 'alerting'].includes(record.layer) &&
                  record.key !== 'capture.kernel_packets',
              }"
              >{{
                record.kind === 'gauge'
                  ? '瞬时值，不计算增量'
                  : !interval
                    ? '不可比较'
                    : record.key === 'decoder.bytes' && record.delta !== undefined
                      ? formatBytes(record.delta)
                      : number(record.delta)
              }}</span
            ></template
          >
        </template></a-table
      >
    </div>
  </template>
  <template v-if="path">
    <h3 class="section-gap">采集与交付区间</h3>
    <p class="page-description">
      {{ formatTime(path.started_at) }} 至 {{ formatTime(path.ended_at) }}。上游镜像覆盖待独立核验。
    </p>
    <ListTable :columns="interfaceColumns" :data-source="path.interfaces" row-key="name" :pagination="false">
      <template #bodyCell="{ column, record }">
        <template v-if="column.key === 'volume'">
          <div>{{ number(record.rx_packets) }} 包</div>
          <div>{{ rate(record.rx_bytes) }}</div>
          <small>MTU {{ record.mtu }}</small>
        </template>
        <template v-else-if="column.key === 'driver'">
          <div>丢弃 {{ number(record.rx_dropped) }}</div>
          <div>未接收 {{ number(record.rx_missed_errors) }}</div>
          <div>错误 {{ number(record.rx_errors) }}</div>
        </template>
        <template v-else-if="column.key === 'recorder'">
          <template v-if="record.recorder">
            <div>已落盘 {{ number(record.recorder.durable_packets) }}</div>
            <div>截断 {{ number(record.recorder.durable_truncated) }}</div>
            <div>套接字丢包 {{ number(record.recorder.socket_drops) }}</div>
            <small>{{ formatTime(record.recorder.started_at) }} 至 {{ formatTime(record.recorder.ended_at) }}</small>
          </template>
          <span v-else>未取得同配置区间</span>
        </template>
      </template>
    </ListTable>
    <a-descriptions v-if="path.delivery" size="small" bordered :column="1" class="section-gap">
      <a-descriptions-item label="告警事件"
        >本地落盘 {{ number(path.delivery.alerts_written) }} · 平台接收回执
        {{ number(path.delivery.alerts_accepted) }}</a-descriptions-item
      >
      <a-descriptions-item label="上下文事件"
        >本地落盘 {{ number(path.delivery.context_written) }} · 平台接收回执
        {{ number(path.delivery.context_accepted) }}</a-descriptions-item
      >
    </a-descriptions>
  </template>
  <p class="page-description section-gap">
    计数按检测引擎、网卡、原包记录器和事件回执各自的观测范围解释。平台接收回执可能包含前序区间积压的事件。策略影响采用引擎上报的累计值。
  </p>
</template>
<style scoped>
.quality-facets {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 8px;
}
.quality-facet {
  border: 1px solid var(--line);
  border-radius: 8px;
  padding: 10px;
  min-width: 0;
}
.quality-facet span {
  display: block;
  color: var(--muted);
  font-size: 12px;
}
.quality-facet strong {
  display: block;
  margin-top: 4px;
  font-size: 14px;
  font-weight: 500;
  overflow-wrap: anywhere;
}
.quality-limited {
  color: var(--warning);
}
.quality-policy {
  color: var(--link);
}
.quality-native {
  display: block;
  font-size: 12px;
  color: var(--muted);
  overflow-wrap: anywhere;
}
.quality-identity {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  overflow-wrap: anywhere;
}
</style>
