<script setup lang="ts">
import { computed } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { platformScreens } from '@starbeacon/shared/navigation.ts';
import WorkspaceTabs from '@starbeacon/shared/components/WorkspaceTabs.vue';
const props = defineProps<{ canManage: boolean }>(),
  route = useRoute(),
  router = useRouter();
const screens = computed(() =>
  platformScreens.filter(
    screen =>
      screen.workspace === 'rules' && screen.view && screen.mode !== 'rollouts' && (!screen.admin || props.canManage),
  ),
);
// 回测针对具体规则，从关联规则进入，不单独占一个页签。
const items = computed(() =>
  screens.value
    .filter(screen => screen.view !== 'backtest')
    .map(screen => ({ key: screen.view!, label: screen.view === 'sync' ? '规则自动同步' : screen.title })),
);
const active = computed(() => {
  const view =
    screens.value.find(screen => screen.path === route.path)?.view ?? String(route.meta.workspaceView ?? 'packages');
  return view === 'backtest' ? 'rules' : view;
});
function change(key: string) {
  const target = screens.value.find(screen => screen.view === key);
  if (!target) return;
  const { rule_id: _rule, revision: _revision, ...query } = route.query;
  void router.push({ path: target.path, query, hash: route.hash });
}
</script>
<template><WorkspaceTabs :active="active" :items="items" label="检测规则功能" @change="change" /></template>
