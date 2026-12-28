<script
  setup
  lang="ts"
  generic="Row extends { key: string; label: string; count: number; color?: string; note?: string }"
>
import { computed } from 'vue';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';

// 按数量排序的条形列表：名称、数值和条形在同一行内对齐，条形长度以第一名为基准。
const props = defineProps<{ rows: readonly Row[]; empty?: string; scale?: number; selectable?: boolean }>();
const emit = defineEmits<{ select: [row: Row] }>();
defineSlots<{ label?: (props: { row: Row }) => unknown }>();
const top = computed(() => props.scale ?? Math.max(1, ...props.rows.map(row => row.count)));
</script>

<template>
  <ol v-if="rows.length" class="rank-list">
    <li v-for="row in rows" :key="row.key">
      <component
        :is="selectable ? 'button' : 'span'"
        class="rank-label"
        :type="selectable ? 'button' : undefined"
        :title="row.label"
        @click="selectable && emit('select', row)"
      >
        <slot name="label" :row="row">{{ row.label }}</slot>
      </component>
      <span class="rank-value"
        ><strong>{{ formatNumber(row.count) }}</strong
        ><small v-if="row.note">{{ row.note }}</small></span
      >
      <span class="rank-track" aria-hidden="true"
        ><span
          v-if="row.count"
          :style="{ width: `max(3px, ${(100 * row.count) / top}%)`, background: row.color }"
        ></span
      ></span>
    </li>
  </ol>
  <p v-else class="muted rank-empty">{{ empty ?? '暂无数据' }}</p>
</template>

<style scoped>
.rank-list {
  display: grid;
  gap: 11px;
  margin: 0;
  padding: 0 var(--panel-inset) var(--panel-inset);
  list-style: none;
}
.rank-list li {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  gap: 5px var(--field-gap);
  align-items: baseline;
  font-size: 13px;
  line-height: 20px;
}
.rank-label {
  min-width: 0;
  overflow: hidden;
  padding: 0;
  border: 0;
  background: none;
  color: var(--record-text);
  font: inherit;
  text-align: left;
  text-overflow: ellipsis;
  white-space: nowrap;
}
button.rank-label {
  cursor: pointer;
}
button.rank-label:hover,
button.rank-label:focus-visible {
  color: var(--link);
}
.rank-value {
  display: inline-flex;
  gap: 8px;
  align-items: baseline;
  font-variant-numeric: tabular-nums;
}
.rank-value small {
  min-width: 44px;
  color: var(--muted);
  font-size: 12px;
  text-align: right;
}
.rank-track {
  grid-column: 1 / -1;
  height: 6px;
  overflow: hidden;
  border-radius: 3px;
  background: var(--chart-grid);
}
.rank-track > span {
  display: block;
  height: 100%;
  border-radius: 3px;
  background: var(--primary);
}
.rank-empty {
  display: grid;
  place-items: center;
  min-height: 116px;
  margin: 0;
}
</style>
