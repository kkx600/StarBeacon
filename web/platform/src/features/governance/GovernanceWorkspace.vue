<script setup lang="ts">
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import WorkspaceTabs from '@starbeacon/shared/components/WorkspaceTabs.vue';
import { usePageTitle } from '@starbeacon/shared/utils/usePageTitle.ts';
import { useWorkspaceView } from '@starbeacon/shared/utils/useWorkspaceView.ts';
import RolesWorkspace from './RolesWorkspace.vue';
import OIDCWorkspace from './OIDCWorkspace.vue';
import ServicesWorkspace from './ServicesWorkspace.vue';

const title = usePageTitle('认证与授权');
const { view, change } = useWorkspaceView(['oidc', 'roles', 'services']);
const tabs = [
  { key: 'oidc', label: '登录与会话' },
  { key: 'roles', label: '角色与授权' },
  { key: 'services', label: '服务身份' },
];
</script>

<template>
  <PageHeader :title="title" />
  <WorkspaceTabs label="认证与授权功能" :items="tabs" :active="view" @change="change" />
  <RolesWorkspace v-if="view === 'roles'" />
  <ServicesWorkspace v-else-if="view === 'services'" />
  <OIDCWorkspace v-else />
</template>
