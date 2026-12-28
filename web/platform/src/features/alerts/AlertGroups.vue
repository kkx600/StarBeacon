<script setup lang="ts">
import { computed, shallowRef, watch } from 'vue';
import type { AlertSearchRequest } from '@starbeacon/shared/types.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { defaultPageSize } from '@starbeacon/shared/pagination.ts';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { session } from '../../session';

interface Group {
  window: string;
  sensor_id: string;
  rule_id: string;
  count: number;
}
interface Page {
  items: Group[];
  total_alerts: number;
  next_cursor: string;
}
const props = defineProps<{ query: AlertSearchRequest }>();
const result = shallowRef<Page>(),
  size = shallowRef(defaultPageSize),
  cursors = shallowRef(['']),
  pending = shallowRef(false),
  error = shallowRef(''),
  revision = shallowRef(0);
const request = computed(() => ({
  search: { ...props.query, page: 1, page_size: size.value },
  before: cursors.value.at(-1)!,
}));
const columns = [
  { title: '时间窗口起点', key: 'time', width: 180, className: 'technical' },
  { title: '探针编号', dataIndex: 'sensor_id', width: 160, ellipsis: true, className: 'technical' },
  { title: '规则编号', key: 'rule', width: 160, ellipsis: true, className: 'technical' },
  { title: '告警数', key: 'count', width: 96 },
];
watch(
  () => props.query,
  () => {
    cursors.value = [''];
  },
  { flush: 'sync' },
);
watch(
  [request, revision],
  async ([input], _, onCleanup) => {
    const controller = new AbortController();
    onCleanup(() => controller.abort());
    pending.value = true;
    error.value = '';
    try {
      const page = await session.api.request<Page>('/alerts/groups', {
        method: 'POST',
        body: input,
        signal: controller.signal,
      });
      if (!controller.signal.aborted) result.value = page;
    } catch (e) {
      if (!controller.signal.aborted) error.value = e instanceof Error ? e.message : '聚合查询失败';
    } finally {
      if (!controller.signal.aborted) pending.value = false;
    }
  },
  { immediate: true },
);
</script>

<template>
  <div class="table-toolbar">
    <div>
      <slot name="switch" />
      <span v-if="result && !pending && !error"
        >匹配告警 <b>{{ formatNumber(result.total_alerts) }}</b> 条</span
      >
      <span class="muted">按规则、探针与 5 分钟窗口汇总</span>
    </div>
  </div>
  <StatePanel
    :loading="pending"
    :error="error"
    :empty="!result?.items.length"
    description="当前条件下没有告警分组。"
    @retry="revision++"
  >
    <ListTable
      v-if="result"
      :columns="columns"
      :data-source="result.items"
      :row-key="row => [row.window, row.sensor_id, row.rule_id].join('/')"
    >
      <template #bodyCell="{ column, record }">
        <template v-if="column.key === 'time'">{{ formatTime(record.window) }}</template>
        <template v-else-if="column.key === 'rule'">{{ record.rule_id || '未提供' }}</template>
        <template v-else-if="column.key === 'count'">{{ formatNumber(record.count) }}</template>
      </template>
    </ListTable>
  </StatePanel>
  <ListPager
    mode="cursor"
    :page="cursors.length"
    :page-size="size"
    :count="pending || error ? undefined : result?.items.length"
    :has-previous="cursors.length > 1"
    :has-next="!error && !!result?.next_cursor"
    :disabled="pending"
    @previous="cursors = cursors.slice(0, -1)"
    @next="result?.next_cursor && (cursors = [...cursors, result.next_cursor])"
    @update:page-size="
      value => {
        size = value;
        cursors = [''];
      }
    "
  />
</template>
