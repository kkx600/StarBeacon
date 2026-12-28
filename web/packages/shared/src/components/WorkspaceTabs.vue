<script setup lang="ts">
import { computed, inject, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { routeLocationKey } from 'vue-router';
import { usePageBar } from '../pageBar';
const props = defineProps<{
  active: string;
  items: { key: string; label: string; href?: string }[];
  label: string;
  panelId?: string;
  disabled?: boolean;
  // 页内的二级页签，不承接页头。
  nested?: boolean;
}>();
const { tabs } = usePageBar();
const dock = ref<HTMLElement>();
// 只剩一个页签时整行不渲染，页头随之回到自己的位置。
watch(dock, (current, previous) => {
  if (current) tabs.value = current;
  else if (tabs.value === previous) tabs.value = undefined;
});
onMounted(() => {
  if (dock.value) tabs.value = dock.value;
});
onBeforeUnmount(() => {
  if (tabs.value === dock.value) tabs.value = undefined;
});
const route = inject(routeLocationKey, undefined);
const visible = computed(() => {
  const allowed = route?.meta.allowedViews;
  if (!Array.isArray(allowed) || !allowed.length) return props.items;
  const filtered = props.items.filter(item => allowed.includes(item.key));
  return filtered.length ? filtered : props.items;
});
const emit = defineEmits<{ change: [key: string] }>();
function follow(event: MouseEvent, key: string) {
  if (event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
  event.preventDefault();
  if (!props.disabled && key !== props.active) emit('change', key);
}
function moveFocus(event: KeyboardEvent) {
  if (props.disabled || !['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
  const items = [...(event.currentTarget as HTMLElement).querySelectorAll<HTMLElement>('[role="tab"]')];
  const current = items.indexOf(event.target as HTMLElement);
  if (current < 0) return;
  const positions: Record<string, number> = {
    ArrowLeft: (current + items.length - 1) % items.length,
    ArrowRight: (current + 1) % items.length,
    Home: 0,
    End: items.length - 1,
  };
  event.preventDefault();
  items[positions[event.key]!]!.focus();
}
</script>
<template>
  <div v-if="visible.length > 1" class="view-tabs" :data-nested="nested || undefined">
    <nav :aria-label="label">
      <div class="workspace-route-tabs" role="tablist" :aria-label="label" @keydown="moveFocus">
        <a
          v-for="item in visible"
          :id="panelId && panelId + '-tab-' + item.key"
          :key="item.key"
          :href="disabled ? undefined : item.href"
          role="tab"
          :aria-controls="panelId"
          :aria-current="item.key === active ? 'page' : undefined"
          :aria-selected="item.key === active"
          :aria-disabled="disabled || undefined"
          :tabindex="item.key === active ? 0 : -1"
          @click="follow($event, item.key)"
          @keydown.enter="!item.href && !disabled && item.key !== active && emit('change', item.key)"
          @keydown.space.prevent="!disabled && item.key !== active && emit('change', item.key)"
          >{{ item.label }}</a
        >
      </div>
    </nav>
    <div v-if="!nested" ref="dock" class="view-tabs-dock"></div>
  </div>
</template>
<style>
.view-tabs {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--related-gap) var(--panel-inset);
  min-width: 0;
  margin-bottom: var(--section-gap);
}
.view-tabs > nav {
  flex: none;
  max-width: 100%;
}
/* 页签与动作放不进一行时，动作整体移到下一行。 */
.view-tabs-dock {
  display: flex;
  flex: 1 1 max-content;
  min-width: 0;
  max-width: 100%;
}
.view-tabs-dock:empty {
  display: none;
}
.workspace-route-tabs {
  display: flex;
  gap: 24px;
  overflow-x: auto;
}
.workspace-route-tabs > a {
  flex: none;
  padding: 4px 0;
  border-bottom: 2px solid transparent;
  font-size: 15px;
  color: var(--text);
  cursor: pointer;
}
.view-tabs[data-nested] .workspace-route-tabs > a {
  font-size: 14px;
}
.workspace-route-tabs > a[aria-selected='true'] {
  color: var(--link);
  font-weight: 600;
  border-bottom-color: var(--primary);
}
.workspace-route-tabs > a:hover,
.workspace-route-tabs > a:focus-visible {
  color: var(--link);
}
</style>
