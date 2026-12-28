<script setup lang="ts">
import { computed, shallowRef, watch } from 'vue';
import { readSensorDirectory } from '@starbeacon/shared/sensors.ts';
import type { Sensor } from '@starbeacon/shared/types.ts';
import { session } from '../../session';

// 探针在线但采集停止时，各项统计只会显得“没有告警”，因此在总览顶部单独提示。
const props = defineProps<{ observed: string }>();
const sensors = shallowRef<Sensor[]>([]);
watch(
  () => props.observed,
  async (_value, _old, onCleanup) => {
    const current = new AbortController();
    onCleanup(() => current.abort());
    try {
      const rows = await readSensorDirectory(session.api, current.signal);
      if (!current.signal.aborted) sensors.value = rows;
    } catch {
      // 读取失败时保留上次结果，探针数量由总览统计单独给出。
    }
  },
  { immediate: true },
);
const blocked = computed(() => sensors.value.filter(item => item.health_summary?.state === 'capture_blocked'));
const names = computed(() =>
  blocked.value
    .slice(0, 3)
    .map(item => item.name)
    .join('、'),
);
</script>

<template>
  <a-alert
    v-if="blocked.length"
    type="error"
    show-icon
    class="section-gap"
    :message="`${blocked.length} 台探针采集受阻：${names}${blocked.length > 3 ? ' 等' : ''}。期间的检测和取证数据不完整。`"
  >
    <template #action><RouterLink to="/traffic/capture/quality">查看采集状态</RouterLink></template>
  </a-alert>
</template>
