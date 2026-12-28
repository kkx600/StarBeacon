<script setup lang="ts">
import { computed, type Component } from 'vue';
import {
  AlertOutlined,
  ClockCircleOutlined,
  DownOutlined,
  ExceptionOutlined,
  SafetyCertificateOutlined,
} from '@ant-design/icons-vue';

// 独立使用时直接展示明细。汇总区只折叠内容，统计请求和已应用的筛选仍归原组件管理。
const props = defineProps<{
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
const icons: Record<string, Component> = {
  待处理高风险事件: AlertOutlined,
  受影响关键资产: SafetyCertificateOutlined,
  逾期调查任务: ClockCircleOutlined,
  证据采集异常: ExceptionOutlined,
};
// 有待处理事项时用颜色提示，没有时保持平静。
const tone = computed(() => {
  if (props.error) return 'danger';
  if (props.loading || !props.value) return 'calm';
  return props.warning ? 'warning' : 'danger';
});
</script>

<template>
  <template v-if="mode">
    <button
      class="priority-toggle"
      type="button"
      :data-tone="tone"
      :aria-expanded="mode === 'detail'"
      :aria-controls="'detail-' + title"
      @click="$emit('toggle')"
    >
      <span class="priority-icon" aria-hidden="true"><component :is="icons[title] ?? AlertOutlined" /></span>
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
  display: grid;
  grid-template-columns: 44px minmax(0, 1fr);
  gap: 0 14px;
  align-items: center;
  min-width: 0;
  padding: 16px;
  font: inherit;
  color: var(--text);
  text-align: left;
  cursor: pointer;
  background: var(--surface);
  border: 1px solid var(--line);
  border-radius: 10px;
  box-shadow: 0 1px 3px color-mix(in srgb, var(--text) 7%, transparent);
}
.priority-toggle:hover,
.priority-toggle[aria-expanded='true'] {
  border-color: var(--primary);
}
.priority-icon {
  display: grid;
  grid-row: 1 / 3;
  place-items: center;
  width: 44px;
  height: 44px;
  font-size: 21px;
  color: var(--primary);
  background: var(--nav-selected);
  border-radius: 10px;
}
.priority-toggle[data-tone='danger'] .priority-icon {
  color: var(--danger);
  background: var(--danger-surface);
}
.priority-toggle[data-tone='warning'] .priority-icon {
  color: var(--warning);
  background: var(--warning-surface);
}
.priority-label,
.priority-reading {
  display: flex;
  gap: 6px;
  align-items: center;
}
.priority-label {
  justify-content: space-between;
  font-size: 13px;
  color: var(--field-label);
}
.priority-label .anticon {
  font-size: 11px;
  color: var(--muted);
}
.priority-toggle[aria-expanded='true'] .priority-label .anticon {
  transform: rotate(180deg);
}
.priority-reading {
  align-items: baseline;
  min-height: 32px;
  overflow: hidden;
  font-size: 12px;
  color: var(--muted);
  white-space: nowrap;
}
.priority-reading strong {
  font-size: 24px;
  font-variant-numeric: tabular-nums;
  line-height: 32px;
  color: var(--text);
}
.priority-reading > :last-child {
  overflow: hidden;
  text-overflow: ellipsis;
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
}
.priority-reading .pending {
  color: var(--muted);
}
.filtered {
  grid-column: 2;
  font-size: 12px;
  color: var(--primary);
}
.priority-detail {
  grid-column: 1 / -1;
  order: 1;
  min-width: 0;
}
.priority-detail :deep(.panel) {
  margin: 0;
}
</style>
