<script setup lang="ts">
import { computed } from 'vue';
import { usePageTitle } from '@starbeacon/shared/utils/usePageTitle.ts';
const pageTitle = usePageTitle('运行与审计');
import WorkspaceTabs from '@starbeacon/shared/components/WorkspaceTabs.vue';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import { useWorkspaceView } from '@starbeacon/shared/utils/useWorkspaceView.ts';
import AuditWorkspace from './AuditWorkspace.vue';
import PlatformHealth from './PlatformHealth.vue';
import { session } from '../../session';
const { view, change } = useWorkspaceView(['health', 'operations', 'logins']);
const limited = computed(() => !!session.current.value?.access && session.current.value.role !== 'admin');
const items = computed(() =>
  [
    { key: 'health', label: '运行状态' },
    { key: 'operations', label: '操作日志' },
    { key: 'logins', label: '登录日志' },
  ].filter(item => item.key !== 'health' || !limited.value),
);
</script>
<template>
  <WorkspaceTabs :active="view" :items="items" label="运行与审计功能" @change="change" />
  <PageHeader
    :title="pageTitle"
    :description="
      limited ? '核对当前租户的操作与登录记录。' : '核对平台运行资源、依赖可用性及当前租户的操作与登录记录。'
    "
  />
  <PlatformHealth v-if="view === 'health'" />
  <AuditWorkspace v-else :category="view === 'operations' ? 'operations' : 'logins'" />
</template>
