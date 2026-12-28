<script setup lang="ts">
import { computed } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import WorkspaceTabs from '@starbeacon/shared/components/WorkspaceTabs.vue';
import { platformScreens } from '@starbeacon/shared/navigation.ts';

// 同一菜单下的几个独立页面用页签切换，名称和路径取自导航目录。
const props = defineProps<{ workspace: string; label: string }>();
const route = useRoute(),
  router = useRouter();
const screens = computed(() => platformScreens.filter(item => item.workspace === props.workspace));
const items = computed(() => screens.value.map(item => ({ key: item.id, label: item.title, href: item.path })));
const active = computed(() => screens.value.find(item => item.path === route.path)?.id ?? items.value[0]?.key ?? '');
function change(key: string) {
  const path = screens.value.find(item => item.id === key)?.path;
  if (path) void router.push(path);
}
</script>

<template>
  <WorkspaceTabs :active="active" :items="items" :label="label" @change="change" />
</template>
