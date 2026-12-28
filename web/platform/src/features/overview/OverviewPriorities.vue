<script setup lang="ts">
import { defineAsyncComponent, ref } from 'vue';
import type { CoverageWindow } from './coverage';

defineProps<{ window: CoverageWindow; restricted?: boolean }>();
const active = ref('');
const sections = [
  { key: 'risk', view: defineAsyncComponent(() => import('./IncidentRisk.vue')) },
  { key: 'impact', view: defineAsyncComponent(() => import('./AssetImpact.vue')) },
  { key: 'overdue', view: defineAsyncComponent(() => import('./OverdueTasks.vue')) },
  { key: 'collection', view: defineAsyncComponent(() => import('./CollectionAnomalies.vue')) },
];
</script>

<template>
  <section class="overview-priorities" aria-label="优先处理">
    <component
      :is="item.view"
      v-for="item in restricted ? sections.slice(0, 2) : sections"
      :key="item.key"
      :window="window"
      :mode="active === item.key ? 'detail' : 'summary'"
      @toggle="active = active === item.key ? '' : item.key"
    />
  </section>
</template>

<style scoped>
.overview-priorities {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: var(--section-gap);
  margin-bottom: var(--section-gap);
}
@media (max-width: 1180px) {
  .overview-priorities {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
</style>
