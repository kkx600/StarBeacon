<script setup lang="ts">
import RefreshControl from '@starbeacon/shared/components/RefreshControl.vue';
import { defineAsyncComponent, ref, shallowRef } from 'vue';
import { Select as ASelect } from 'ant-design-vue';
import { session } from '../session';
import { overviewWindow } from '../features/overview/overview';
import OverviewPriorities from '../features/overview/OverviewPriorities.vue';
import OverviewWorkspace from '../features/overview/OverviewWorkspace.vue';
const MonitoringCoverage = defineAsyncComponent(() => import('../features/overview/MonitoringCoverage.vue'));
defineProps<{ screen?: boolean }>();
const hours = ref(24),
  window = shallowRef(overviewWindow(24));
function refresh() {
  window.value = overviewWindow(hours.value);
}
</script>
<template>
  <section v-if="session.current.value?.access?.asset_group_id">
    <header class="page-header">
      <div><h1>态势总览</h1></div>
      <div class="filter-actions">
        <a-select
          v-model:value="hours"
          aria-label="统计时间范围"
          :options="[
            { label: '最近 24 小时', value: 24 },
            { label: '最近 48 小时', value: 48 },
            { label: '最近 7 天', value: 168 },
            { label: '最近 30 天', value: 720 },
          ]"
          @change="refresh"
        /><RefreshControl @refresh="refresh" />
      </div>
    </header>
    <OverviewPriorities :window="window" restricted />
    <MonitoringCoverage :window="window" />
  </section>
  <OverviewWorkspace v-else :screen="screen" />
</template>
