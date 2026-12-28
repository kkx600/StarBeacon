<script setup lang="ts">
import { computed } from 'vue';
import { tablePagination } from '@starbeacon/shared/pagination.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import type { AlertProgress } from './overview';

const props = defineProps<{ progress?: AlertProgress }>();
const summary = computed(() => {
  const progress = props.progress;
  if (progress?.state === 'complete') return '';
  if (progress?.state === 'pending') return `告警来源已确认送齐 ${progress.confirmed} / ${progress.expected} 个。`;
  if (progress?.state === 'unlisted') return '索引内另有清单未能核对的告警。';
  if (progress?.state === 'unmonitored') return '本期有未登记告警来源的时段。';
  return '本期缺少可核实的告警来源范围，告警数量按已观测统计。';
});
const columns = [
  { title: '来源编号', dataIndex: 'id', width: 146, ellipsis: true },
  { title: '来源名称', dataIndex: 'name', width: 144, ellipsis: true },
  { title: '最后收到告警', key: 'last_delivery', width: 175 },
  { title: '来源已声明至', key: 'declared_through', width: 175 },
  { title: '已核实送齐至', key: 'confirmed_through', width: 175 },
];
</script>
<template>
  <p v-if="summary" class="source-summary">{{ summary }}</p>
  <section v-if="progress?.pending?.length" class="panel table-panel section-gap">
    <div class="table-toolbar"><h2>未送齐的告警来源</h2></div>
    <ListTable
      :columns="columns"
      :data-source="[...progress.pending]"
      row-key="id"
      :pagination="tablePagination()"
      :scroll="{ x: 815 }"
    >
      <template #bodyCell="{ column, record }">
        <template v-if="column.key === 'last_delivery'">{{
          record.last_delivery ? formatTime(record.last_delivery) : '暂无回执'
        }}</template>
        <template v-else-if="column.key === 'declared_through'">{{
          record.declared_through ? formatTime(record.declared_through) : '暂无声明'
        }}</template>
        <template v-else-if="column.key === 'confirmed_through'">{{
          record.confirmed_through ? formatTime(record.confirmed_through) : '尚未确认'
        }}</template>
      </template>
    </ListTable>
  </section>
</template>
<style scoped>
.source-summary {
  margin: 0 0 var(--section-gap);
  color: var(--muted);
  font-size: 13px;
}
</style>
