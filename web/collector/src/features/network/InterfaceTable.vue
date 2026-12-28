<script setup lang="ts">
import { computed } from 'vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { interfaceTotal, type HostSample } from '@starbeacon/shared/hostMetrics.ts';
import { tablePagination } from '@starbeacon/shared/pagination.ts';
import { statusTerms } from '@starbeacon/shared/terms.ts';
import type { NetworkInterface } from '@starbeacon/shared/types.ts';
import { formatBitRate, formatNumber } from '@starbeacon/shared/utils/format.ts';
const props = withDefaults(
  defineProps<{ items: NetworkInterface[]; samples?: readonly HostSample[]; mirrors?: readonly string[] }>(),
  { samples: () => [], mirrors: () => [] },
);
const emit = defineEmits<{ configure: [name: string] }>();
const pagination = tablePagination();
// 镜像口排在最前，其余按流量从高到低。
const rows = computed(() =>
  props.items
    .map(item => ({
      ...item,
      mirror: props.mirrors.includes(item.name),
      rate: interfaceTotal(props.samples.at(-1), [item.name]),
      peak: Math.max(0, ...props.samples.map(sample => interfaceTotal(sample, [item.name])?.rx_peak_bps ?? 0)),
    }))
    .sort((a, b) => Number(b.mirror) - Number(a.mirror) || (b.rate?.rx_bps ?? -1) - (a.rate?.rx_bps ?? -1)),
);
const packets = (value: number) => formatNumber(Math.round(value));
function state(row: NetworkInterface) {
  if (!row.up) return '停用';
  return row.carrier === false ? '未接线' : '启用';
}
function purpose(row: NetworkInterface & { mirror: boolean }) {
  if (row.loopback) return '回环';
  if (row.mirror) return '镜像采集';
  return row.addresses.length ? '管理' : '未使用';
}
// 镜像主机多为 1200 宽度，MAC 与峰值并入相邻单元格，全部列无需横向滚动，IP 完整显示。
const columns = [
  { title: '网卡', key: 'name', width: 136 },
  { title: 'MTU', dataIndex: 'mtu', width: 58, align: 'right' as const },
  { title: '用途', key: 'purpose', width: 78 },
  { title: '状态', key: 'status', width: 80 },
  { title: '接收流量', key: 'rx', width: 122, align: 'right' as const },
  { title: '包/秒', key: 'packets', width: 68, align: 'right' as const },
  { title: '丢弃/秒', key: 'dropped', width: 72, align: 'right' as const },
  { title: '发送流量', key: 'tx', width: 98, align: 'right' as const },
  { title: 'IP 地址', key: 'addresses', width: 162, ellipsis: true },
  { title: '操作', key: 'action', width: 68, fixed: 'right' as const },
];
</script>
<template>
  <ListTable :columns="columns" :data-source="rows" row-key="name" :pagination="pagination" :scroll="{ x: 942 }">
    <template #bodyCell="{ column, record }">
      <div v-if="column.key === 'name'" class="interface-name">
        <span class="technical">{{ record.name }}</span>
        <small class="technical">{{ record.mac || '未提供 MAC' }}</small>
      </div>
      <StatusTag
        v-else-if="column.key === 'status'"
        :value="state(record)"
        :tone="state(record) === '启用' ? statusTerms.启用 : statusTerms.停用"
      />
      <div v-else-if="column.key === 'rx'" class="interface-rx">
        <strong class="interface-rate">{{ record.rate ? formatBitRate(record.rate.rx_bps) : '—' }}</strong>
        <small v-if="record.rate">峰值 {{ formatBitRate(record.peak) }}</small>
      </div>
      <template v-else-if="column.key === 'packets'">{{ record.rate ? packets(record.rate.rx_pps) : '—' }}</template>
      <span v-else-if="column.key === 'dropped'" :class="{ 'interface-dropped': record.rate?.rx_drop_pps }">{{
        record.rate ? packets(record.rate.rx_drop_pps) : '—'
      }}</span>
      <template v-else-if="column.key === 'tx'">{{ record.rate ? formatBitRate(record.rate.tx_bps) : '—' }}</template>
      <span v-else-if="column.key === 'addresses'" class="technical" :title="record.addresses.join('、')">{{
        record.addresses.join('、') || '未配置'
      }}</span>
      <a-button
        v-else-if="column.key === 'action' && !record.loopback"
        type="link"
        size="small"
        @click="emit('configure', record.name)"
        >配置</a-button
      >
      <template v-else-if="column.key === 'purpose'">{{ purpose(record) }}</template>
    </template>
  </ListTable>
</template>
<style scoped>
.interface-name,
.interface-rx {
  display: flex;
  flex-direction: column;
  line-height: 1.4;
}
.interface-name small,
.interface-rx small {
  color: var(--muted);
  font-size: 12px;
}
.interface-rate {
  font-weight: 600;
}
.interface-dropped {
  color: var(--warning);
}
</style>
