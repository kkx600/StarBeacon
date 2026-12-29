<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { Button as AButton, Pagination as APagination, Select as ASelect } from 'ant-design-vue';
import { defaultPageSize, pageSizeOptions, totalText } from '../pagination';
import { refreshing } from '../refresh';

// 列表统一分页条。页码分页和游标分页（只能前后翻页）共用同一位置、同一组每页条数。
const props = withDefaults(
  defineProps<{
    mode?: 'page' | 'cursor';
    page: number;
    pageSize?: number;
    // 页码分页必填；游标分页在接口给出总数时填写。
    total?: number;
    // 游标分页：本页实际条数。
    count?: number;
    hasPrevious?: boolean;
    hasNext?: boolean;
    disabled?: boolean;
  }>(),
  {
    mode: 'page',
    pageSize: defaultPageSize,
    total: undefined,
    count: undefined,
    hasPrevious: false,
    hasNext: false,
    disabled: false,
  },
);
const emit = defineEmits<{
  change: [page: number, pageSize: number];
  'update:page': [page: number];
  'update:pageSize': [pageSize: number];
  previous: [];
  next: [];
}>();

// 刷新期间沿用上一次条数，避免分页文字闪动。
const count = ref(props.count);
watch(
  () => props.count,
  value => {
    if (value !== undefined || !refreshing.value) count.value = value;
  },
);
const sizeOptions = pageSizeOptions.map(value => ({ value, label: `${value} 条/页` }));
// 全部记录都在这一页时只说明条数，不摆出用不上的翻页按钮。
const single = computed(() => {
  const room = Math.min(props.pageSize, defaultPageSize);
  if (props.page !== 1) return false;
  if (props.mode === 'page') return (props.total ?? 0) <= room;
  // 恰好满一页时不能断定没有更多记录，读取失败时也会出现这种情况。
  return !props.hasPrevious && !props.hasNext && count.value !== undefined && count.value < room;
});
const amount = computed(() => (props.mode === 'page' ? props.total : (props.total ?? count.value)) ?? 0);
const summary = computed(() => {
  const parts = [`第 ${props.page} 页`];
  if (count.value !== undefined) parts.push(`本页 ${count.value} 条`);
  if (props.total !== undefined) parts.push(totalText(props.total));
  return parts.join(' · ');
});

function changePage(page: number, pageSize: number) {
  const sizeChanged = pageSize !== props.pageSize;
  const nextPage = sizeChanged ? 1 : page;
  if (sizeChanged) emit('update:pageSize', pageSize);
  emit('update:page', nextPage);
  emit('change', nextPage, pageSize);
}
function changeSize(value: unknown) {
  changePage(1, Number(value));
}
</script>

<template>
  <div v-if="!single || amount" class="list-pager" :class="{ 'list-pager-cursor': mode === 'cursor' }">
    <span v-if="single" class="list-pager-summary">{{ totalText(amount) }}</span>
    <APagination
      v-else-if="mode === 'page'"
      :current="page"
      :page-size="pageSize"
      :total="total ?? 0"
      :page-size-options="pageSizeOptions.map(String)"
      :show-total="totalText"
      :disabled="disabled"
      :show-quick-jumper="(total ?? 0) > pageSize * 10"
      show-size-changer
      size="small"
      @change="changePage"
    />
    <template v-else>
      <span class="list-pager-summary">{{ summary }}</span>
      <AButton size="small" :disabled="disabled || !hasPrevious" @click="emit('previous')">上一页</AButton>
      <AButton size="small" :disabled="disabled || !hasNext" @click="emit('next')">下一页</AButton>
      <ASelect
        class="list-pager-size"
        size="small"
        aria-label="每页条数"
        :value="pageSize"
        :options="sizeOptions"
        :disabled="disabled"
        @change="changeSize"
      />
    </template>
  </div>
</template>

<style scoped>
.list-pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  flex-wrap: wrap;
  gap: var(--related-gap);
  padding: var(--related-gap) var(--panel-inset);
  border-top: 1px solid var(--line);
}
.list-pager-summary {
  color: var(--muted);
  font-size: 12px;
  font-variant-numeric: tabular-nums;
}
.list-pager-size {
  min-width: 104px;
}
</style>
