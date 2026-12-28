<script lang="ts">
import { defineAsyncComponent, type AsyncComponentLoader, type Component } from 'vue';
import AsyncWorkspaceState from '@starbeacon/shared/components/AsyncWorkspaceState.vue';

// 多个规范路径共用组件资源；页面实例仍分别读取自己的业务数据。
function panel<T extends Component>(loader: AsyncComponentLoader<T>) {
  return defineAsyncComponent({
    loader,
    loadingComponent: AsyncWorkspaceState,
    errorComponent: AsyncWorkspaceState,
    delay: 150,
    timeout: 30000,
  });
}
const ReplayWorkspace = panel(() => import('@starbeacon/shared/components/ReplayWorkspace.vue'));
const PacketArchiveWorkspace = panel(() => import('@starbeacon/shared/components/PacketArchiveWorkspace.vue'));
const ProtocolCapabilitiesDialog = panel(() => import('@starbeacon/shared/components/ProtocolCapabilitiesDialog.vue'));
const DetectionQualityDialog = panel(() => import('@starbeacon/shared/components/DetectionQualityDialog.vue'));
const SensorMetrics = panel(() => import('@starbeacon/shared/components/SensorMetrics.vue'));
const CollectorSyslogPanel = panel(() => import('./CollectorSyslogPanel.vue'));
const CollectorIdentity = panel(() => import('./CollectorIdentity.vue'));
const ResponseConfiguration = panel(() => import('./ResponseConfiguration.vue'));
const UpgradePanel = panel(() => import('@starbeacon/shared/components/UpgradePanel.vue'));
const ResponseConnectors = panel(() => import('@starbeacon/shared/components/ResponseConnectors.vue'));
</script>
<script setup lang="ts">
import { refreshing } from '@starbeacon/shared/refresh.ts';
import RefreshControl from '@starbeacon/shared/components/RefreshControl.vue';
import { useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import { computed, shallowRef } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import HealthSummary from './HealthSummary.vue';
import CollectorInterfacePanel from './CollectorInterfacePanel.vue';
import LocalPacketRetention from './LocalPacketRetention.vue';
import CaptureForm from '@starbeacon/shared/components/CaptureForm.vue';
import WorkspaceTabs from '@starbeacon/shared/components/WorkspaceTabs.vue';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import { useWorkspaceView } from '@starbeacon/shared/utils/useWorkspaceView.ts';
import { session } from '../../session';
import { collectorScreens, collectorScreen, collectorWorkspaces } from '../../navigation';
import { useCollector } from './useCollector';
import { useCollectorDiagnostics } from './useCollectorDiagnostics';
import { mirrorInterfaces } from '@starbeacon/shared/hostMetrics.ts';
import type { CaptureSettings } from '@starbeacon/shared/types.ts';
import { captureErrors, formatHealthErrors } from '@starbeacon/shared/types.ts';
const message = useFeedback();
const route = useRoute(),
  router = useRouter();
const mountedPath = route.path;
const { view } = useWorkspaceView(
  collectorScreens.map(screen => screen.view),
  'interfaces',
);
const destinations = computed(() => {
  const { task: ignoredTask, ...query } = route.query;
  return collectorScreens.map(screen => {
    const to = { path: screen.path, query, hash: route.hash };
    return { key: screen.view, label: screen.title, href: router.resolve(to).href, to };
  });
});
const screen = computed(() => collectorScreen(view.value)!);
const workspaceTitle = computed(
  () => collectorWorkspaces.find(workspace => workspace.id === route.meta.navWorkspace)?.title ?? '采集器管理',
);
// 页签进入目标视图的规范路径；专属任务选择不带入其他页面。
function change(key: string) {
  if (saving.value) return;
  const target = destinations.value.find(item => item.key === key);
  if (target) return router.push(target.to);
}
const administrator = computed(() => session.current?.value?.role === 'admin');
// 规范路径切换由新实例接管；离开挂载路径后本实例不再发起读取。
const currentPath = computed(() => route.path === mountedPath);
// 首次打开才挂载诊断弹窗。关闭后保留实例，由弹窗完成退场和焦点恢复。
const protocolsOpen = shallowRef<boolean | null>(null);
const qualityOpen = shallowRef<boolean | null>(null);
const observed = computed(() => ['overview', 'interfaces', 'capture', 'responses', 'syslog'].includes(view.value));
const { health, interfaces, capture, pending, saving, error, refresh, save } = useCollector({
  resources: () => {
    if (!administrator.value || !currentPath.value) return [];
    const selected: ('health' | 'interfaces' | 'capture')[] = [];
    if (['overview', 'responses', 'syslog'].includes(view.value)) selected.push('health');
    if (['interfaces', 'capture'].includes(view.value)) selected.push('interfaces');
    if (['interfaces', 'capture'].includes(view.value)) selected.push('capture');
    return selected;
  },
});
const {
  health: diagnosticHealth,
  capture: diagnosticCapture,
  pending: diagnosticPending,
  error: diagnosticError,
  refresh: refreshDiagnostics,
} = useCollectorDiagnostics({
  enabled: () => administrator.value && currentPath.value,
  open: () => protocolsOpen.value === true || qualityOpen.value === true,
});
// 时间跨度与采集器保留的样本一致：实时 10 分钟、1 小时和 1 天。
const metricRanges = [
  { value: 'live', label: '最近 10 分钟', seconds: 600, refresh: 5 },
  { value: 'hour', label: '最近 1 小时', seconds: 3600, refresh: 15 },
  { value: 'day', label: '最近 24 小时', seconds: 86400, refresh: 60 },
];
const loadMetrics = (range: { value: string }, signal: AbortSignal) =>
  session.api.request<unknown>('/metrics?range=' + range.value, { signal });
async function submit(settings: CaptureSettings) {
  try {
    if (await save(settings)) {
      const value = capture.value;
      if (value.status === 'running') message.success('采集配置已应用');
      else if (value.status === 'stopped') message.success('采集已停止');
      else if (value.error_code) message.warning(captureErrors[value.error_code] ?? '配置已保存，实际执行状态需要核对');
      else message.success('采集目标保存成功，等待应用');
    }
  } catch (e) {
    message.error(e instanceof Error ? e.message : '保存失败');
  }
}
</script>
<template>
  <template v-if="administrator && currentPath">
    <WorkspaceTabs
      :active="view"
      :items="destinations"
      :label="workspaceTitle + '功能'"
      panel-id="collector-screen"
      :disabled="saving"
      @change="change"
    />
    <div
      id="collector-screen"
      :role="Array.isArray(route.meta.allowedViews) && route.meta.allowedViews.length > 1 ? 'tabpanel' : undefined"
      :aria-label="screen.title"
    >
      <PageHeader :title="screen.title" :description="screen.description">
        <a-button :disabled="saving" @click="qualityOpen = true">检测质量</a-button
        ><a-button :disabled="saving" @click="protocolsOpen = true">协议能力</a-button
        ><RefreshControl v-if="observed" :loading="pending" :disabled="saving" @refresh="refresh" />
      </PageHeader>
      <template v-if="view === 'interfaces'">
        <StatePanel v-if="pending || error" :loading="pending" :error="error" @retry="refresh" />
        <!-- 短暂读取和失败时移出表格，重试后保留页码并显示本次回读。 -->
        <KeepAlive>
          <CollectorInterfacePanel
            v-if="(!pending || refreshing) && !error"
            :interfaces="interfaces"
            :capture="capture"
            :load="signal => loadMetrics({ value: 'live' }, signal)"
            @changed="refresh"
          />
        </KeepAlive>
      </template>
      <template v-else-if="observed">
        <StatePanel
          :loading="pending"
          :error="error"
          :empty="view === 'overview' && !health && !pending && !error"
          description="尚未取得本机运行状态。"
          @retry="refresh"
        >
          <template v-if="view === 'overview' && health">
            <a-alert
              v-if="health.errors?.length"
              type="error"
              show-icon
              :message="formatHealthErrors(health.errors)"
              class="section-gap"
            />
            <SensorMetrics :ranges="metricRanges" :load="loadMetrics" :mirrors="mirrorInterfaces(health.capture)" />
            <HealthSummary :health="health" />
          </template>
          <CollectorSyslogPanel v-else-if="view === 'syslog'" :health="health" />
          <template v-else-if="view === 'responses'"
            ><ResponseConfiguration /><ResponseConnectors :items="health?.response_connectors ?? []"
          /></template>
          <section v-else class="panel">
            <div class="panel-body">
              <CaptureForm :interfaces="interfaces" :capture="capture" :saving="saving" @save="submit" />
            </div>
          </section>
        </StatePanel>
        <LocalPacketRetention v-if="view === 'capture'" />
      </template>
      <CollectorIdentity v-else-if="view === 'identity'" />
      <UpgradePanel v-else-if="view === 'upgrade'" :api="session.api" path="/upgrade" product="采集器" />
      <PacketArchiveWorkspace v-else-if="view === 'archives'" :api="session.api" local />
      <ReplayWorkspace
        v-else
        :api="session.api"
        :principal="session.current.value"
        local
        @tasks="change('tasks')"
        :view="view === 'tasks' ? 'tasks' : 'samples'"
      />
    </div>
    <ProtocolCapabilitiesDialog
      v-if="protocolsOpen !== null"
      :open="protocolsOpen"
      :report="diagnosticHealth?.protocol_capabilities"
      :capture="diagnosticCapture"
      :error="diagnosticError"
      refreshable
      :loading="diagnosticPending"
      @refresh="refreshDiagnostics"
      @close="protocolsOpen = false"
    />
    <DetectionQualityDialog
      v-if="qualityOpen !== null"
      :open="qualityOpen"
      :capture="diagnosticCapture"
      :error="diagnosticError"
      refreshable
      :loading="diagnosticPending"
      @refresh="refreshDiagnostics"
      @close="qualityOpen = false"
    />
  </template>
  <StatePanel v-else-if="!administrator" error="当前账号没有采集器本地管理权限。请使用具有管理权限的账号登录。" />
</template>
