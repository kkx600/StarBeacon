<script setup lang="ts">
import { onScopeDispose, reactive, shallowRef } from 'vue';
import { Modal as AModal } from 'ant-design-vue';
import ListFilters from '@starbeacon/shared/components/ListFilters.vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { tablePagination } from '@starbeacon/shared/pagination.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { session } from '../../session';
import type { InventoryRecord } from './inventory';

const props = defineProps<{ asset: InventoryRecord }>();
const emit = defineEmits<{ close: [] }>();
interface Conflict {
  address: string;
  network_domain: string;
  peer_id: string;
  peer_name: string;
  asset_revision: number;
  peer_revision: number;
  since: string;
  until: string;
}
const timeInput = (date: Date) =>
  new Date(date.getTime() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
const filters = reactive({ start: timeInput(new Date(Date.now() - 86_400_000)), end: '' });
const result = shallowRef<{ items: Conflict[]; truncated: boolean }>({ items: [], truncated: false });
const busy = shallowRef(false),
  error = shallowRef('');
const columns = [
  { title: '资产编号', dataIndex: 'peer_id', width: 130, className: 'technical', ellipsis: true },
  { title: '冲突资产', dataIndex: 'peer_name', width: 112, ellipsis: true },
  { title: '地址', dataIndex: 'address', width: 127, className: 'technical', ellipsis: true },
  { title: '观测域', dataIndex: 'network_domain', width: 90, ellipsis: true },
  { title: '起始时间', key: 'since', width: 155 },
  { title: '结束时间', key: 'until', width: 155 },
];
let request: AbortController | undefined;
onScopeDispose(() => request?.abort());
async function load() {
  request?.abort();
  const controller = new AbortController();
  request = controller;
  busy.value = true;
  error.value = '';
  try {
    const query = new URLSearchParams();
    if (filters.start) query.set('start', new Date(filters.start).toISOString());
    if (filters.end) query.set('end', new Date(filters.end).toISOString());
    const page = await session.api.request<typeof result.value>(
      `/inventory/assets/${props.asset.id}/conflicts?${query}`,
      { signal: controller.signal },
    );
    if (!controller.signal.aborted) result.value = page;
  } catch (cause) {
    if (!controller.signal.aborted) error.value = cause instanceof Error ? cause.message : '冲突时间线读取失败';
  } finally {
    if (request === controller) busy.value = false;
  }
}
void load();
</script>

<template>
  <a-modal :title="`地址冲突 · ${asset.data.name}`" open :footer="null" :width="890" @cancel="emit('close')">
    <a-form layout="horizontal" :model="filters" @finish="load">
      <ListFilters label="冲突时间线筛选" :columns="2">
        <a-form-item label="起始时间" html-for="conflict-start"
          ><a-input id="conflict-start" v-model:value="filters.start" type="datetime-local"
        /></a-form-item>
        <a-form-item label="结束时间" html-for="conflict-end"
          ><a-input id="conflict-end" v-model:value="filters.end" type="datetime-local"
        /></a-form-item>
        <template #actions><a-button type="primary" html-type="submit" :loading="busy">查询</a-button></template>
      </ListFilters>
    </a-form>
    <p class="page-description">同一观测域内，按仍保留的资产修订计算共同占用地址的时间，单次最多查询 31 天。</p>
    <a-alert
      v-if="result.truncated && !error"
      type="warning"
      show-icon
      message="仅显示前 100 条，请缩小时间范围。"
      class="section-gap"
    />
    <StatePanel
      :loading="busy"
      :error="error"
      :empty="result.items.length === 0"
      description="已保留的修订中未发现地址冲突。"
      @retry="load"
    >
      <ListTable
        :columns="columns"
        :data-source="result.items"
        :row-key="(item: Conflict) => `${item.peer_id}/${item.address}/${item.asset_revision}/${item.peer_revision}`"
        :pagination="tablePagination()"
        :scroll="{ x: 780 }"
      >
        <template #bodyCell="{ column, record }">
          <span v-if="column.key === 'since'">{{ formatTime(record.since) }}</span>
          <span v-else-if="column.key === 'until'">{{ formatTime(record.until) }}</span>
        </template>
      </ListTable>
    </StatePanel>
  </a-modal>
</template>
