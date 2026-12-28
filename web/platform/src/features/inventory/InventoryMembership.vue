<script setup lang="ts">
import { computed, reactive, shallowRef, watch } from 'vue';
import ListFilters from '@starbeacon/shared/components/ListFilters.vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { useCursorPageSize } from '@starbeacon/shared/composables/useCursorPageSize.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { session } from '../../session';
import GroupSelector from './GroupSelector.vue';
import InventoryDetail from './InventoryDetail.vue';
import type { InventoryPage, InventoryRecord } from './inventory';

const initial = { group_id: '', organization_id: '', business_id: '', at: '' };
const filters = reactive({ ...initial }),
  applied = shallowRef({ ...initial }),
  selected = shallowRef<InventoryRecord | null>(null);
const cursors = shallowRef(['']),
  tick = shallowRef(0),
  error = shallowRef(''),
  pending = shallowRef(false);
const result = shallowRef<InventoryPage>({ items: [], next_cursor: '' });
const { pageSize, changePageSize } = useCursorPageSize(cursors, pending, refresh);
const request = computed(() => ({
  ...applied.value,
  limit: pageSize.value,
  cursor: cursors.value.at(-1) ?? '',
  tick: tick.value,
}));
const columns = [
  { title: '资产编号', dataIndex: 'id', className: 'technical', width: 144, ellipsis: true },
  { title: '资产名称', key: 'name', width: 125, ellipsis: true },
  { title: '组织编号', key: 'organization', width: 112, ellipsis: true },
  { title: '业务系统编号', key: 'business', width: 113, ellipsis: true },
  { title: '修订', dataIndex: 'revision', width: 58 },
  { title: '生效时间', key: 'effective', width: 145 },
];
function refresh() {
  tick.value++;
}
function apply() {
  applied.value = { ...filters };
  cursors.value = [''];
  selected.value = null;
}
function page(forward: boolean) {
  if (pending.value) return;
  if (forward && !error.value && result.value.next_cursor) cursors.value = [...cursors.value, result.value.next_cursor];
  if (!forward && cursors.value.length > 1) cursors.value = cursors.value.slice(0, -1);
}
watch(
  request,
  async (value, _old, onCleanup) => {
    const controller = new AbortController();
    onCleanup(() => controller.abort());
    pending.value = true;
    error.value = '';
    try {
      const query = new URLSearchParams({ cursor: value.cursor, limit: String(value.limit) });
      for (const key of ['group_id', 'organization_id', 'business_id'] as const)
        if (value[key]) query.set(key, value[key]);
      if (value.at) query.set('at', new Date(value.at).toISOString());
      const page = await session.api.request<InventoryPage>(`/inventory/membership?${query}`, {
        signal: controller.signal,
      });
      if (!controller.signal.aborted) result.value = page;
    } catch (cause) {
      if (!controller.signal.aborted) error.value = cause instanceof Error ? cause.message : '资产归属查询失败';
    } finally {
      if (!controller.signal.aborted) pending.value = false;
    }
  },
  { immediate: true },
);
</script>

<template>
  <PageHeader title="资产归属" description="按资产组、组织和业务系统查询在用资产。指定时间时读取已保留的历史修订。" />
  <a-form layout="horizontal" :model="filters" @finish="apply">
    <ListFilters label="资产归属筛选" :columns="4">
      <a-form-item label="资产组" html-for="membership-group"
        ><GroupSelector
          input-id="membership-group"
          v-model="filters.group_id"
          include-dynamic
          include-inactive
          :disabled="pending"
      /></a-form-item>
      <a-form-item label="组织" html-for="membership-org"
        ><GroupSelector
          input-id="membership-org"
          v-model="filters.organization_id"
          kind="organizations"
          include-inactive
          :disabled="pending"
      /></a-form-item>
      <a-form-item label="业务系统" html-for="membership-business"
        ><GroupSelector
          input-id="membership-business"
          v-model="filters.business_id"
          kind="businesses"
          include-inactive
          :disabled="pending"
      /></a-form-item>
      <a-form-item label="归属时间" html-for="membership-at"
        ><a-input id="membership-at" type="datetime-local" v-model:value="filters.at"
      /></a-form-item>
      <template #actions>
        <a-button type="primary" html-type="submit" :loading="pending">查询</a-button>
        <a-button
          :disabled="pending"
          @click="
            Object.assign(filters, initial);
            apply();
          "
          >重置</a-button
        >
      </template>
    </ListFilters>
  </a-form>
  <section class="panel">
    <StatePanel
      :loading="pending"
      :error="error"
      :empty="result.items.length === 0"
      description="没有找到资产归属。给资产指定资产组、组织或业务系统后，可以在这里按时间核对。"
      @retry="refresh"
    >
      <ListTable :columns="columns" :data-source="result.items" :scroll="{ x: 710 }">
        <template #bodyCell="{ column, record }">
          <button v-if="column.key === 'name' && !applied.at" class="record-link" @click="selected = record">
            {{ record.data.name }}
          </button>
          <span v-else-if="column.key === 'name'">{{ record.data.name }}</span>
          <span v-else-if="column.key === 'organization'" class="technical">{{
            record.data.organization_id || '未指定'
          }}</span>
          <span v-else-if="column.key === 'business'" class="technical">{{ record.data.business_id || '未指定' }}</span>
          <span v-else-if="column.key === 'effective'">{{ formatTime(record.updated_at) }}</span>
        </template>
      </ListTable>
    </StatePanel>
    <ListPager
      mode="cursor"
      :page="cursors.length"
      :page-size="pageSize"
      :count="error ? undefined : result.items.length"
      :has-previous="cursors.length > 1"
      :has-next="!error && !!result.next_cursor"
      :disabled="pending"
      @previous="page(false)"
      @next="page(true)"
      @update:page-size="changePageSize"
    />
  </section>
  <InventoryDetail
    :record="selected"
    @close="selected = null"
    @changed="
      selected = $event;
      refresh();
    "
  />
</template>
