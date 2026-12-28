<script setup lang="ts">
import { computed, shallowRef } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import RefreshControl from '@starbeacon/shared/components/RefreshControl.vue';
import WorkspaceTabs from '@starbeacon/shared/components/WorkspaceTabs.vue';
import CollectorUpgrade from './CollectorUpgrade.vue';
import PlatformUpgrade from './PlatformUpgrade.vue';
import RuleUpgrade from './RuleUpgrade.vue';

const route = useRoute();
const router = useRouter();
const tabs = [
  { key: 'platform-upgrade', label: '平台升级', href: '/system/settings/versions/platform', view: PlatformUpgrade },
  { key: 'sensor-upgrade', label: '探针升级', href: '/system/settings/versions/collectors', view: CollectorUpgrade },
  { key: 'rule-upgrade', label: '规则升级', href: '/system/settings/versions/rules', view: RuleUpgrade },
];
const active = computed(() => tabs.find(item => item.key === route.meta.workspaceView) ?? tabs[0]!);
const content = shallowRef<{ refresh?: () => unknown }>();
</script>

<template>
  <div class="version-tabs">
    <WorkspaceTabs
      nested
      label="版本管理"
      :active="active.key"
      :items="tabs"
      @change="key => router.push(tabs.find(item => item.key === key)!.href)"
    />
    <RefreshControl @refresh="content?.refresh?.()" />
  </div>
  <component :is="active.view" :key="active.key" ref="content" />
</template>

<style scoped>
.version-tabs {
  display: flex;
  flex-wrap: wrap;
  align-items: start;
  justify-content: space-between;
  gap: var(--related-gap);
}
</style>
