<script setup lang="ts">
import { computed } from 'vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import { tablePagination } from '@starbeacon/shared/pagination.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';
import type { GroupAssets } from './overview';

const props = defineProps<{ summary: GroupAssets }>();
const columns = [
  { title: '子公司编号', dataIndex: 'tenant_id', ellipsis: true, className: 'technical' },
  { title: '子公司名称', dataIndex: 'name', ellipsis: true },
  { title: '登记资产数', dataIndex: 'assets', width: 130 },
];
const rows = computed(() => props.summary.items.map(row => ({ ...row, assets: formatNumber(BigInt(row.assets)) })));
</script>

<template>
  <details class="panel group-assets">
    <summary>
      集团授权登记资产 · {{ rows.length ? formatNumber(BigInt(summary.total)) + ' 台' : '暂无有效授权' }}
    </summary>
    <template v-if="rows.length">
      <p class="muted">统计时间 {{ formatTime(summary.observed_at) }}</p>
      <ListTable :columns="columns" :data-source="rows" row-key="tenant_id" :pagination="tablePagination()" />
    </template>
    <p v-else class="muted">当前没有子公司授权共享登记资产数。</p>
  </details>
</template>

<style scoped>
.group-assets {
  padding: var(--panel-inset);
  margin-block: var(--section-gap);
}
summary {
  cursor: pointer;
  font-weight: 600;
}
</style>
