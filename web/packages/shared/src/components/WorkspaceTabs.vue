<script setup lang="ts">
import { Tabs as ATabs } from 'ant-design-vue';
import { computed, inject } from 'vue';
import { routeLocationKey } from 'vue-router';
const ATabPane = ATabs.TabPane;
const props = defineProps<{
  active: string;
  items: { key: string; label: string; href?: string }[];
  label: string;
  panelId?: string;
  disabled?: boolean;
}>();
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
  const tabs = [...(event.currentTarget as HTMLElement).querySelectorAll<HTMLElement>('[role="tab"]')];
  const current = tabs.indexOf(event.target as HTMLElement);
  if (current < 0) return;
  const positions: Record<string, number> = {
    ArrowLeft: (current + tabs.length - 1) % tabs.length,
    ArrowRight: (current + 1) % tabs.length,
    Home: 0,
    End: tabs.length - 1,
  };
  event.preventDefault();
  tabs[positions[event.key]!]!.focus();
}
</script>
<template>
  <nav v-if="visible.length > 1" class="workspace-tabs" :aria-label="label">
    <div v-if="panelId" class="workspace-route-tabs" role="tablist" :aria-label="label" @keydown="moveFocus">
      <a
        v-for="item in visible"
        :id="panelId + '-tab-' + item.key"
        :key="item.key"
        :href="disabled ? undefined : item.href"
        role="tab"
        :aria-controls="panelId"
        :aria-current="item.key === active ? 'page' : undefined"
        :aria-selected="item.key === active"
        :aria-disabled="disabled || undefined"
        :tabindex="item.key === active ? 0 : -1"
        @click="follow($event, item.key)"
        @keydown.space.prevent="!disabled && item.key !== active && emit('change', item.key)"
        >{{ item.label }}</a
      >
    </div>
    <a-tabs v-else :active-key="active" @change="key => emit('change', String(key))"
      ><a-tab-pane v-for="item in visible" :key="item.key" :tab="item.label"
    /></a-tabs>
  </nav>
</template>
<style>
.workspace-tabs {
  margin-bottom: var(--section-gap);
  min-width: 0;
}
.workspace-tabs .ant-tabs-nav {
  margin: 0;
}
.workspace-tabs .ant-tabs-content-holder {
  display: none;
}
.workspace-tabs .ant-tabs-tab {
  padding: 8px 0;
}
.workspace-route-tabs {
  display: flex;
  gap: 32px;
  overflow-x: auto;
  box-shadow: inset 0 -1px var(--line);
}
.workspace-route-tabs > a {
  flex: none;
  padding: var(--related-gap) 0;
  border-bottom: 2px solid transparent;
  font-size: 13px;
  color: var(--text);
}
.workspace-route-tabs > a[aria-selected='true'] {
  color: var(--link);
  border-bottom-color: var(--primary);
}
.workspace-route-tabs > a:hover,
.workspace-route-tabs > a:focus-visible {
  color: var(--link);
}
</style>
