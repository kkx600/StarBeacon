<script setup lang="ts">
import { computed, defineAsyncComponent } from 'vue';
import { RouterLink, useRoute } from 'vue-router';
import {
  AppstoreOutlined,
  CloudUploadOutlined,
  DashboardOutlined,
  DatabaseOutlined,
  SafetyOutlined,
  StopOutlined,
  TeamOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons-vue';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import UsersWorkspace from '../users/UsersWorkspace.vue';
import VersionSettings from '../versions/VersionSettings.vue';
import FeatureDirectory from './FeatureDirectory.vue';
import PacketStorageSettings from './PacketStorageSettings.vue';
import GatewayBlockSettings from './GatewayBlockSettings.vue';
import AutomationSettings from './AutomationSettings.vue';
import EmergencySettings from './EmergencySettings.vue';
import SensorHealthSettings from './SensorHealthSettings.vue';
import MeteringDomainSettings from './MeteringDomainSettings.vue';
import IncidentWorkflowSettings from './IncidentWorkflowSettings.vue';
import { emergencyLocation } from './emergency';

const route = useRoute();
const GroupAssetGrants = defineAsyncComponent(() => import('./GroupAssetGrants.vue'));
const sections = [
  { key: 'users', title: '用户管理', to: '/system/settings/users', icon: TeamOutlined },
  { key: 'versions', title: '版本管理', to: '/system/settings/versions/platform', icon: CloudUploadOutlined },
  {
    key: 'automation',
    title: '自动处置',
    to: { path: '/system/settings', query: { section: 'automation' } },
    icon: ThunderboltOutlined,
  },
  { key: 'emergency', title: '应急控制', to: emergencyLocation, icon: StopOutlined },
  {
    key: 'incident-workflow',
    title: '事件调查',
    to: { path: '/system/settings', query: { section: 'incident-workflow' } },
    icon: SafetyOutlined,
  },
  {
    key: 'gateway-block',
    title: '连接阻断',
    to: { path: '/system/settings', query: { section: 'gateway-block' } },
    icon: SafetyOutlined,
  },
  {
    key: 'traffic',
    title: '全流量存储',
    to: { path: '/system/settings', query: { section: 'traffic' } },
    icon: DatabaseOutlined,
  },
  {
    key: 'sensor-health',
    title: '探针健康',
    to: { path: '/system/settings', query: { section: 'sensor-health' } },
    icon: DashboardOutlined,
  },
  {
    key: 'metering-domains',
    title: '流量计量',
    to: { path: '/system/settings', query: { section: 'metering-domains' } },
    icon: DashboardOutlined,
  },
  {
    key: 'group-assets',
    title: '集团授权',
    to: { path: '/system/settings', query: { section: 'group-assets' } },
    icon: TeamOutlined,
  },
  {
    key: 'features',
    title: '功能目录',
    to: { path: '/system/settings', query: { section: 'features' } },
    icon: AppstoreOutlined,
  },
];
const section = computed(() => {
  if (String(route.meta.workspaceView).endsWith('-upgrade')) return 'versions';
  const name = route.query.section;
  return route.meta.workspaceView !== 'users' && sections.some(item => item.key === name) ? name : 'users';
});
</script>

<template>
  <PageHeader title="系统设置" description="管理用户账号、平台与探针的版本、处置控制、全流量存储和探针健康阈值。" />
  <div class="settings-layout">
    <nav class="panel settings-nav" aria-label="设置分类">
      <RouterLink v-for="item in sections" :key="item.key" :to="item.to" custom v-slot="{ href, navigate }">
        <a :href="href" :aria-current="section === item.key ? 'page' : undefined" @click="navigate">
          <component :is="item.icon" aria-hidden="true" />
          {{ item.title }}
        </a>
      </RouterLink>
    </nav>
    <section class="settings-section" aria-label="当前设置分类">
      <UsersWorkspace v-if="section === 'users'" />
      <VersionSettings v-else-if="section === 'versions'" />
      <AutomationSettings v-else-if="section === 'automation'" />
      <EmergencySettings v-else-if="section === 'emergency'" />
      <IncidentWorkflowSettings v-else-if="section === 'incident-workflow'" />
      <GatewayBlockSettings v-else-if="section === 'gateway-block'" />
      <PacketStorageSettings v-else-if="section === 'traffic'" />
      <SensorHealthSettings v-else-if="section === 'sensor-health'" />
      <MeteringDomainSettings v-else-if="section === 'metering-domains'" />
      <GroupAssetGrants v-else-if="section === 'group-assets'" />
      <FeatureDirectory v-else />
    </section>
  </div>
</template>

<style scoped>
.settings-layout {
  display: grid;
  grid-template-columns: 184px minmax(0, 1fr);
  align-items: start;
  gap: var(--section-gap);
}
.settings-nav {
  display: flex;
  flex-direction: column;
  gap: var(--label-gap);
  padding: var(--related-gap);
  margin-bottom: 0;
}
.settings-nav a {
  display: flex;
  align-items: center;
  gap: var(--related-gap);
  min-height: 38px;
  padding: 0 var(--field-gap);
  border-radius: 6px;
  color: var(--text);
  font-size: 14px;
}
.settings-nav a:hover {
  background: var(--row-hover);
}
.settings-nav a[aria-current='page'] {
  background: var(--progress-surface);
  color: var(--link);
  font-weight: 600;
}
.settings-section {
  min-width: 0;
}
@media (max-width: 1180px) {
  .settings-layout {
    grid-template-columns: 146px minmax(0, 1fr);
  }
}
@media (max-width: 670px) {
  .settings-layout {
    grid-template-columns: minmax(0, 1fr);
  }
  .settings-nav {
    flex-direction: row;
    flex-wrap: wrap;
  }
}
</style>
