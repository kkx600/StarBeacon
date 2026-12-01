<script setup lang="ts">
import { computed } from 'vue';
import WorkspaceTabs from '@starbeacon/shared/components/WorkspaceTabs.vue';
import { useWorkspaceView } from '@starbeacon/shared/utils/useWorkspaceView.ts';
import DataSourceCatalog from '../features/data-sources/DataSourceCatalog.vue';
import { session } from '../session';
import SyslogSourcesView from './SyslogSourcesView.vue';

const tabs = [
  { key: 'sources', label: '数据源中心' },
  { key: 'syslog', label: 'Syslog 接收' },
  { key: 'quality', label: '数据质量' },
];
const { view, change } = useWorkspaceView(tabs.map(item => item.key));
const identity = computed(() => {
  const user = session.current.value;
  return user ? `${user.tenant_id}:${user.id}:${user.role}:${user.csrf_token}` : '';
});
</script>

<template>
  <WorkspaceTabs :active="view" :items="tabs" label="数据接入视图" @change="change" />
  <SyslogSourcesView v-if="view === 'syslog'" :key="identity" />
  <DataSourceCatalog v-else :key="`${view}:${identity}`" :quality-view="view === 'quality'" />
</template>
