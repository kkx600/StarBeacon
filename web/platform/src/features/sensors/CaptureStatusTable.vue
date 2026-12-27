<script setup lang="ts">
import { computed } from 'vue';
import { captureStates, formatTime, type Sensor } from '@starbeacon/shared/types.ts';
import { interfaceTotal, mirrorInterfaces } from '@starbeacon/shared/hostMetrics.ts';
import {
  qualityCounters,
  qualityDisplayState,
  qualityStates,
  readQuality,
  type QualityCounterKey,
} from '@starbeacon/shared/detectionQuality.ts';
import { formatBitRate, formatBytes, formatNumber } from '@starbeacon/shared/utils/format.ts';
import { statusTerms, type StatusTone } from '@starbeacon/shared/terms.ts';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';

const props = defineProps<{ items: readonly Sensor[] }>();
const emit = defineEmits<{ view: [sensor: Sensor] }>();
type Mark = { label: string; tone: StatusTone; note?: string };
const captureTones: Record<keyof typeof captureStates, StatusTone> = {
  not_applied: 'neutral',
  pending: 'info',
  starting: 'info',
  running: 'success',
  stopped: 'neutral',
  degraded: 'warning',
  failed: 'danger',
};
function captureMark({ status, health }: Sensor): Mark {
  if (status !== 'online')
    return status === 'offline' ? { label: '离线', tone: statusTerms.离线 } : { label: '停用', tone: statusTerms.停用 };
  const capture = health.capture;
  if (!capture?.status) return { label: '无数据', tone: statusTerms.无数据 };
  if (capture.managed === false) return { label: '外部引擎', tone: 'info' };
  return { label: captureStates[capture.status], tone: captureTones[capture.status] };
}
// 丢包和告警溢出会直接漏检，单独标出；其余限制多由镜像流量本身造成。
function qualityMark(sensor: Sensor): Mark {
  const { capture } = sensor.health;
  const report = readQuality(capture?.quality, capture?.config_sha256);
  if (sensor.status !== 'online' || !report) return { label: '无数据', tone: statusTerms.无数据 };
  const state = qualityDisplayState(report, capture?.status === 'running', true, Date.now());
  if (state !== 'observed') return { label: qualityStates[state], tone: 'neutral' };
  const note = [
    ...report.capture.reasons,
    ...report.alerting.reasons,
    ...report.inspection.reasons,
    ...report.policy.reasons,
  ]
    .map(key => qualityCounters[key as QualityCounterKey]?.[0] ?? key)
    .join('、');
  if (report.capture.state === 'limited') return { label: '有丢包', tone: 'danger', note };
  if (report.alerting.state === 'limited') return { label: '告警溢出', tone: 'danger', note };
  if (report.inspection.state === 'limited') return { label: '检查受限', tone: 'warning', note };
  if (report.policy.state === 'policy_applied') return { label: '策略影响', tone: 'info', note };
  return { label: '正常', tone: statusTerms.正常 };
}
// 原包独立于检测引擎采集，暂存写满后会单独停止。
function packetMark(sensor: Sensor): Mark {
  const packets = sensor.health.packet_archive;
  if (sensor.status !== 'online') return { label: '无数据', tone: statusTerms.无数据 };
  if (!packets?.enabled) return { label: '未启用', tone: 'neutral' };
  const note = `暂存 ${formatBytes(packets.reserved_bytes)} / ${formatBytes(packets.quota_bytes)}`;
  if (packets.code === 'packet_spool_full') return { label: '暂存已满', tone: 'danger', note };
  if (packets.code) return { label: '采集失败', tone: 'danger', note };
  return packets.state === 'capturing'
    ? { label: '采集中', tone: 'success', note }
    : { label: '等待采集', tone: 'info', note };
}
const rows = computed(() =>
  props.items.map(sensor => {
    const interfaces = mirrorInterfaces(sensor.health.capture);
    const online = sensor.status === 'online';
    return {
      id: sensor.id,
      sensor,
      interfaces: interfaces.join('、'),
      rate: online ? interfaceTotal(sensor.health.metrics, interfaces) : null,
      drop: online ? sensor.health_summary?.drop_percent : null,
      pending: online ? sensor.health.wal_pending : undefined,
      capture: captureMark(sensor),
      quality: qualityMark(sensor),
      packets: packetMark(sensor),
    };
  }),
);
const packets = (value: number) => formatNumber(Math.round(value));
const columns = [
  { title: '探针', key: 'name', width: 140, ellipsis: true },
  { title: '采集状态', key: 'capture', width: 88 },
  { title: '采集网卡', key: 'interfaces', width: 96, ellipsis: true },
  { title: '镜像流量', key: 'rate', width: 108, align: 'right' as const },
  { title: '包/秒', key: 'packets', width: 78, align: 'right' as const },
  { title: '网卡丢弃/秒', key: 'dropped', width: 96, align: 'right' as const },
  { title: '引擎丢包率', key: 'drop', width: 92, align: 'right' as const },
  { title: '原包采集', key: 'archive', width: 96 },
  { title: '本区间质量', key: 'quality', width: 250, ellipsis: true },
  { title: '待上报', key: 'pending', width: 74, align: 'right' as const, optional: 1 },
  { title: '观测时间', key: 'seen', width: 150, optional: 2 },
];
</script>
<template>
  <ListTable :columns="columns" :data-source="rows" :scroll="{ x: 1268 }">
    <template #bodyCell="{ column, record }">
      <button
        v-if="column.key === 'name'"
        type="button"
        class="record-link"
        :title="record.sensor.name"
        @click="emit('view', record.sensor)"
      >
        {{ record.sensor.name }}
      </button>
      <StatusTag v-else-if="column.key === 'capture'" :tone="record.capture.tone" :value="record.capture.label" />
      <StatusTag
        v-else-if="column.key === 'archive'"
        :tone="record.packets.tone"
        :value="record.packets.label"
        :title="record.packets.note"
      />
      <span v-else-if="column.key === 'interfaces'" class="technical" :title="record.interfaces">{{
        record.interfaces || '—'
      }}</span>
      <strong v-else-if="column.key === 'rate'" class="capture-rate">{{
        record.rate ? formatBitRate(record.rate.rx_bps) : '—'
      }}</strong>
      <template v-else-if="column.key === 'packets'">{{ record.rate ? packets(record.rate.rx_pps) : '—' }}</template>
      <span v-else-if="column.key === 'dropped'" :class="{ 'capture-loss': record.rate?.rx_drop_pps }">{{
        record.rate ? packets(record.rate.rx_drop_pps) : '—'
      }}</span>
      <span v-else-if="column.key === 'drop'" :class="{ 'capture-loss': record.drop }">{{
        typeof record.drop === 'number' ? record.drop.toFixed(2) + '%' : '—'
      }}</span>
      <span v-else-if="column.key === 'quality'" class="capture-quality" :title="record.quality.note"
        ><StatusTag :tone="record.quality.tone" :value="record.quality.label" /><span v-if="record.quality.note">{{
          record.quality.note
        }}</span></span
      >
      <template v-else-if="column.key === 'pending'">{{
        typeof record.pending === 'number' ? formatNumber(record.pending) : '—'
      }}</template>
      <template v-else-if="column.key === 'seen'">{{ formatTime(record.sensor.last_seen) }}</template>
    </template>
  </ListTable>
</template>
<style scoped>
.capture-rate {
  font-weight: 600;
}
.capture-loss {
  color: var(--danger);
  font-weight: 600;
}
.capture-quality > span:last-child:not(:first-child) {
  margin-inline-start: var(--related-gap);
  color: var(--muted);
}
</style>
