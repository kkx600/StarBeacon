<script setup lang="ts">
import { computed } from 'vue';
import type { HostHealth, MetricSpec } from '@starbeacon/shared/types.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { packetStates, retentionDegradations } from '@starbeacon/shared/packetArchives.ts';
import { formatBytes } from '@starbeacon/shared/utils/format.ts';
import EngineHealthSummary from '@starbeacon/shared/components/EngineHealthSummary.vue';
import MetricBar from '@starbeacon/shared/components/MetricBar.vue';

const props = defineProps<{ health: HostHealth }>();
const metrics = computed<MetricSpec[]>(() => {
  const { errors, wal_pending: pending, packet_archive: packets, version, hostname } = props.health;
  return [
    {
      label: '待传队列',
      value: errors?.includes('wal_unavailable') ? null : pending,
      note: '尚未取得持久接收确认',
      missingReason: '本机待传队列统计无数据',
    },
    {
      label: '原包暂存',
      value: packets ? formatBytes(packets.reserved_bytes) : null,
      note: packets ? `上限 ${formatBytes(packets.quota_bytes)} · ${packetStates[packets.state] ?? '状态待核查'}` : '',
      missingReason: '未启用原包捕获',
    },
    {
      label: '采集器版本',
      value: version,
      note: hostname,
    },
  ];
});
</script>
<template>
  <MetricBar :items="metrics" />
  <p class="page-description section-gap">
    观测时间 {{ formatTime(health.observed_at) }}
    <template v-if="health.packet_archive">
      · 原包最近平台确认 {{ formatTime(health.packet_archive.last_confirmed_at) }}</template
    >
    <template v-if="health.packet_archive?.last_seal?.degradation">
      · {{ retentionDegradations[health.packet_archive.last_seal.degradation] }}</template
    >
  </p>
  <EngineHealthSummary :report="health.engine_health" />
</template>
