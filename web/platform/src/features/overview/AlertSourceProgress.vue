<script setup lang="ts">
import { tablePagination } from '@starbeacon/shared/pagination.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import type { AlertProgress } from './overview';

defineProps<{ progress?: AlertProgress }>();
const columns = [
  { title: '来源编号', dataIndex: 'id', width: 146, ellipsis: true },
  { title: '来源名称', dataIndex: 'name', width: 144, ellipsis: true },
  { title: '最后收到告警', key: 'last_delivery', width: 175 },
  { title: '来源已声明至', key: 'declared_through', width: 175 },
  { title: '已核实送齐至', key: 'confirmed_through', width: 175 },
];
</script>
<template>
  <section v-if="progress?.state !== 'complete'" class="panel section-gap">
    <div class="panel-header source-header">
      <h2>告警来源进度</h2>
      <p class="source-summary" v-if="progress?.state === 'pending'">
        已确认送齐 {{ progress.confirmed }} / {{ progress.expected }} 个来源。
      </p>
      <p class="source-summary" v-else-if="progress?.state === 'unlisted'">索引内另有清单未能核对的告警。</p>
      <p class="source-summary" v-else-if="progress?.state === 'unmonitored'">本期有未登记告警来源的时段。</p>
      <p class="source-summary" v-else>本期缺少可核实的告警来源范围。</p>
    </div>
    <ListTable
      v-if="progress?.pending?.length"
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
.source-header {
  justify-content: flex-start;
  flex-wrap: wrap;
}
.source-summary {
  margin: 0;
  color: var(--muted);
}
</style>
