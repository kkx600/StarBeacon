<script setup lang="ts">
import { usePageTitle } from '@starbeacon/shared/utils/usePageTitle.ts';
const pageTitle = usePageTitle('流量检索');
import { computed, defineAsyncComponent } from 'vue';
import { useRouter } from 'vue-router';
import WorkspaceTabs from '@starbeacon/shared/components/WorkspaceTabs.vue';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import AsyncWorkspaceState from '@starbeacon/shared/components/AsyncWorkspaceState.vue';
import { useWorkspaceView } from '@starbeacon/shared/utils/useWorkspaceView.ts';
import TrafficEvents from './TrafficEvents.vue';
import { session } from '../../session';
import { packetViewerLink } from './packetView';
import { usePacketViewer } from './usePacketViewer';
const PacketArchiveWorkspace = defineAsyncComponent({
  loader: () => import('@starbeacon/shared/components/PacketArchiveWorkspace.vue'),
  loadingComponent: AsyncWorkspaceState,
  errorComponent: AsyncWorkspaceState,
  delay: 150,
  timeout: 30000,
});
const FullTrafficWorkspace = defineAsyncComponent({
  loader: () => import('./FullTrafficWorkspace.vue'),
  loadingComponent: AsyncWorkspaceState,
  errorComponent: AsyncWorkspaceState,
  delay: 150,
  timeout: 30000,
});
const PacketAnalysisWorkspace = defineAsyncComponent({
  loader: () => import('./PacketAnalysisWorkspace.vue'),
  loadingComponent: AsyncWorkspaceState,
  errorComponent: AsyncWorkspaceState,
  delay: 150,
  timeout: 30000,
});
const { view, change } = useWorkspaceView(['events', 'full-traffic', 'archives', 'packet-analysis']);
const router = useRouter();
const viewer = usePacketViewer();
const views = computed(() => [
  { key: 'events', label: '协议记录' },
  ...(session.current.value?.role === 'admin'
    ? [
        { key: 'full-traffic', label: '全流量回溯' },
        { key: 'archives', label: '原包归档' },
        { key: 'packet-analysis', label: 'PCAP 取证' },
      ]
    : []),
]);
</script>
<template>
  <WorkspaceTabs :active="view" :items="views" label="流量检索功能" @change="change" />
  <TrafficEvents v-if="view === 'events'" />
  <FullTrafficWorkspace v-else-if="view === 'full-traffic'" />
  <PacketAnalysisWorkspace v-else-if="view === 'packet-analysis'" :api="session.api" />
  <template v-else>
    <PageHeader
      :title="pageTitle"
      description="检索和读取探针旁路捕获的实际原包。默认留存 180 天，具体到期时间按归档时生效的留存策略确定。"
      notice="单个切片只覆盖实际捕获的时间段，完整连接可能跨多个切片。"
    />
    <PacketArchiveWorkspace
      :api="session.api"
      :analysis="session.current.value?.role === 'admin'"
      :viewer="viewer"
      @open="archive => router.push(packetViewerLink('archive', archive))"
      @analyze="archive => router.push({ path: '/traffic/packet-analysis', query: { archive } })"
    />
  </template>
</template>
