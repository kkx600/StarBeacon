<script setup lang="ts">
import { DownOutlined } from '@ant-design/icons-vue';

// 独立使用时直接展示明细。汇总区只折叠内容，统计请求和已应用的筛选仍归原组件管理。
defineProps<{
  title: string;
  mode?: 'summary' | 'detail';
  value?: number;
  note: string;
  prefix?: string;
  loading: boolean;
  error: string;
  filtered?: boolean;
  warning?: boolean;
}>();
defineEmits<{ toggle: [] }>();
</script>

<template>
  <template v-if="mode">
    <button
      class="priority-toggle"
      type="button"
      :aria-expanded="mode === 'detail'"
      :aria-controls="'detail-' + title"
      @click="$emit('toggle')"
    >
      <span class="priority-label">{{ title }}<DownOutlined aria-hidden="true" /></span>
      <span class="priority-reading" aria-live="polite">
        <strong v-if="error" class="failed">读取失败</strong>
        <strong v-else-if="loading" class="pending">正在读取数据</strong>
        <template v-else>
          <span v-if="prefix">{{ prefix }}</span>
          <strong v-if="value !== undefined" :class="{ attention: value > 0, warning }">{{
            value.toLocaleString('zh-CN')
          }}</strong>
          <span>{{ note }}</span>
        </template>
      </span>
      <span v-if="filtered" class="filtered">已筛选</span>
    </button>
    <div :id="'detail-' + title" class="priority-detail" :hidden="mode !== 'detail'">
      <slot v-if="mode === 'detail'" />
    </div>
  </template>
  <slot v-else />
</template>

<style scoped>
.priority-toggle {
  flex: 1 1 0;
  min-width: 0;
  padding: 14px var(--panel-inset);
  background: var(--surface);
  color: var(--text);
  border: 0;
  text-align: left;
  font: inherit;
  cursor: pointer;
}
.priority-toggle:focus-visible {
  outline-offset: -3px;
}
.priority-toggle:hover,
.priority-toggle[aria-expanded='true'] {
  background: var(--selection-surface);
}
.priority-label,
.priority-reading {
  display: flex;
  align-items: center;
  gap: var(--related-gap);
}
.priority-label {
  justify-content: space-between;
  color: var(--field-label);
  font-size: 13px;
}
.priority-label .anticon {
  color: var(--muted);
  font-size: 12px;
}
.priority-toggle[aria-expanded='true'] .anticon {
  transform: rotate(180deg);
}
.priority-reading {
  margin-top: 2px;
  min-height: 36px;
  flex-wrap: wrap;
  align-items: baseline;
  color: var(--muted);
  font-size: 13px;
  overflow-wrap: anywhere;
}
.priority-reading strong {
  font-size: 26px;
  color: var(--text);
  line-height: 1.3;
  font-variant-numeric: tabular-nums;
}
.priority-reading .pending {
  color: var(--muted);
}
.priority-reading .attention,
.priority-reading .failed {
  color: var(--danger);
}
.priority-reading .attention.warning {
  color: var(--warning);
}
.priority-reading .failed,
.priority-reading .pending {
  font-size: 14px;
  line-height: 36px;
}
.filtered {
  color: var(--primary);
  font-size: 12px;
}
.priority-detail {
  order: 1;
  flex: 0 0 100%;
  grid-column: 1 / -1;
  min-width: 0;
  background: var(--surface);
}
.priority-detail :deep(.panel) {
  margin: 0;
  border: 0;
  border-radius: 0;
}
</style>
