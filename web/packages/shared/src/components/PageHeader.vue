<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue';
import { usePageBar } from '../pageBar';
import PageHelp from './PageHelp.vue';

export interface PageHelpEntry {
  id: number | string;
  message: string;
  description?: string;
}
defineProps<{
  title: string;
  description?: string;
  notice?: string;
  helpEntries?: readonly PageHelpEntry[];
}>();
const bar = usePageBar();
const tabs = bar.tabs;
const actions = ref<HTMLElement>();
onMounted(() => (bar.actions.value = actions.value));
onBeforeUnmount(() => {
  if (bar.actions.value === actions.value) bar.actions.value = undefined;
});
</script>

<template>
  <Teleport :to="tabs" :disabled="!tabs">
    <header class="page-header" :data-docked="!!tabs || undefined">
      <div class="page-heading">
        <h1 :title="title">{{ title }}</h1>
        <PageHelp v-if="description || notice || helpEntries?.length" :title="title">
          <p v-if="description">{{ description }}</p>
          <p v-if="notice">{{ notice }}</p>
          <p v-for="entry in helpEntries" :key="entry.id">
            <template v-if="entry.description"
              ><b>{{ entry.message }}</b> {{ entry.description }}</template
            >
            <template v-else>{{ entry.message }}</template>
          </p>
        </PageHelp>
      </div>
      <div ref="actions" class="page-header-actions"><slot /></div>
    </header>
  </Teleport>
</template>

<style scoped>
.page-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--field-gap);
  min-height: 32px;
  margin-bottom: var(--section-gap);
}
.page-heading {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}
.page-heading h1 {
  margin: 0;
  min-width: 0;
  font-size: 18px;
  line-height: 28px;
  font-weight: 600;
  letter-spacing: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
/* 停靠在页签行时，当前页签就是标题，标题只保留给读屏。 */
.page-header[data-docked] {
  flex: 1;
  margin: 0;
}
.page-header[data-docked] .page-header-actions {
  max-width: none;
  flex: 0 1 auto;
}
.page-header[data-docked] h1 {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip-path: inset(50%);
}
.page-header-actions {
  display: flex;
  flex-wrap: wrap;
  justify-content: flex-end;
  align-items: center;
  gap: var(--related-gap);
  flex: none;
  max-width: 70%;
  margin-inline-start: auto;
}
/* 各页动作顺序一致：次要动作、刷新、主要动作。 */
.page-header-actions > :deep(.refresh-control) {
  order: 1;
}
.page-header-actions > :deep(.ant-btn-primary) {
  order: 2;
}
@media (max-width: 1180px) {
  .page-header-actions > :slotted(.ant-space) {
    flex-wrap: wrap;
    justify-content: flex-end;
  }
}
</style>
