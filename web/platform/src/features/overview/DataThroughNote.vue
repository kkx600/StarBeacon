<script setup lang="ts">
import { computed } from 'vue';
import { CheckCircleOutlined, ClockCircleOutlined } from '@ant-design/icons-vue';
import { Popover } from 'ant-design-vue';
import { formatTime } from '@starbeacon/shared/types.ts';
import type { DataThrough } from './overview';

// 总览的各项指标共用这一个结论，用户据此判断数字是否还会变化。
const props = defineProps<{ value: DataThrough }>();
const states = { offline: '离线', backlog: '数据积压' } as const;
const summary = computed(() => {
  const { value } = props;
  if (!value.at) return '还没有启用的探针，统计中没有数据。';
  if (value.count) return `有 ${value.count} 台探针的数据没有送齐，数字可能还会增加`;
  if (value.indexing) return `平台正在处理收到的数据，完整至 ${formatTime(value.at)}`;
  return `数据完整至 ${formatTime(value.at)}`;
});
</script>

<template>
  <p class="data-through" :data-complete="value.complete || undefined" role="status">
    <component :is="value.complete ? CheckCircleOutlined : ClockCircleOutlined" aria-hidden="true" />
    <span>{{ summary }}</span>
    <Popover v-if="value.behind?.length" title="没有送齐的探针" placement="bottomLeft" trigger="click">
      <a-button type="link" size="small">查看探针</a-button>
      <template #content>
        <ul class="lagging">
          <li v-for="sensor in value.behind" :key="sensor.id">
            <strong>{{ sensor.name }}</strong><span
              >{{ states[sensor.state] }}，数据到 {{ formatTime(sensor.at) }}</span
            >
          </li>
          <li v-if="value.count > value.behind.length">另有 {{ value.count - value.behind.length }} 台</li>
        </ul>
      </template>
    </Popover>
  </p>
</template>

<style scoped>
.data-through {
  display: flex;
  align-items: center;
  gap: var(--related-gap);
  min-height: 24px;
  margin: 0 0 var(--section-gap);
  color: var(--warning);
  font-size: 13px;
}
.data-through[data-complete] {
  color: var(--muted);
}
.lagging {
  display: grid;
  gap: var(--related-gap);
  margin: 0;
  padding: 0;
  list-style: none;
}
.lagging li {
  display: flex;
  justify-content: space-between;
  gap: var(--panel-inset);
}
.lagging span {
  color: var(--muted);
}
</style>
