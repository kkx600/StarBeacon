<script setup lang="ts">
import RefreshControl from '@starbeacon/shared/components/RefreshControl.vue';
import { onMounted, onScopeDispose, reactive, shallowRef, watch } from 'vue';
import { useRouter } from 'vue-router';
import {
  emptyDeviceQuery,
  deviceQuery,
  readDevicePage,
  usableDevice,
  type ResponseDevice,
  type DeviceQuery,
} from '@starbeacon/shared/responseDevices.ts';
import type { Sensor } from '@starbeacon/shared/types.ts';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import { useCursorPageSize } from '@starbeacon/shared/composables/useCursorPageSize.ts';
import { defaultPageSize } from '@starbeacon/shared/pagination.ts';
import ResponseDeviceFilters from '@starbeacon/shared/components/ResponseDeviceFilters.vue';
import ResponseDeviceTable from '@starbeacon/shared/components/ResponseDeviceTable.vue';
import ResponseDeviceDetail from '@starbeacon/shared/components/ResponseDeviceDetail.vue';
import ResponseDialog from '../features/sensors/ResponseDialog.vue';
import ResponseDeviceScopeEditor from '../features/sensors/ResponseDeviceScopeEditor.vue';
import ScreenTabs from '../components/ScreenTabs.vue';
import ManagedDevices from '../features/devices/ManagedDevices.vue';
import { session } from '../session';
const router = useRouter(),
  filters = reactive(emptyDeviceQuery()),
  applied = shallowRef<DeviceQuery>(emptyDeviceQuery());
const items = shallowRef<ResponseDevice[]>([]),
  pending = shallowRef(false),
  error = shallowRef(''),
  filterError = shallowRef(''),
  observedAt = shallowRef(''),
  cursors = shallowRef(['']),
  nextCursor = shallowRef(''),
  selected = shallowRef<ResponseDevice | null>(null),
  responseDevice = shallowRef<ResponseDevice | null>(null),
  responseSensor = shallowRef<Sensor | null>(null);
const { pageSize, changePageSize } = useCursorPageSize(cursors, pending, reloadPage);
const managed = shallowRef<InstanceType<typeof ManagedDevices>>();
let controller: AbortController | undefined,
  stopped = false;
async function refresh() {
  if (stopped) return;
  controller?.abort();
  const current = new AbortController();
  controller = current;
  pending.value = true;
  try {
    const q = { ...applied.value, cursor: cursors.value.at(-1) ?? '', limit: pageSize.value },
      page = await readDevicePage(
        await session.api.request(
          '/response-connectors?' + new URLSearchParams(Object.entries(q).map(([key, value]) => [key, String(value)])),
          { signal: current.signal },
        ),
        q,
      );
    if (current.signal.aborted) return;
    items.value = page.items;
    nextCursor.value = page.next_cursor;
    observedAt.value = page.observed_at;
    error.value = '';
    if (selected.value)
      selected.value =
        page.items.find(
          v => v.sensor_id === selected.value?.sensor_id && v.connector_id === selected.value?.connector_id,
        ) ?? null;
  } catch (cause) {
    if (!current.signal.aborted) error.value = cause instanceof Error ? cause.message : '联动设备读取失败';
  } finally {
    if (controller === current) pending.value = false;
  }
}
function reloadAll() {
  void managed.value?.refresh();
  void refresh();
}
function search() {
  try {
    applied.value = deviceQuery(filters);
    filterError.value = '';
    items.value = [];
    selected.value = null;
    cursors.value = [''];
    nextCursor.value = '';
    void refresh();
  } catch (cause) {
    filterError.value = (cause as Error).message;
  }
}
function reset() {
  Object.assign(filters, emptyDeviceQuery());
  search();
}
function page(next: boolean) {
  if (pending.value || (next && !nextCursor.value) || (!next && cursors.value.length <= 1)) return;
  cursors.value = next ? [...cursors.value, nextCursor.value] : cursors.value.slice(0, -1);
  reloadPage();
}
function reloadPage() {
  items.value = [];
  selected.value = null;
  nextCursor.value = '';
  void refresh();
}
function actions(v: ResponseDevice) {
  void router.push({ path: '/response/actions', query: { sensor_id: v.sensor_id, device_id: v.device_id } });
}
function respond(v: ResponseDevice) {
  if (!usableDevice(v) || session.current.value?.role !== 'admin') return;
  selected.value = null;
  responseDevice.value = v;
  responseSensor.value = {
    id: v.sensor_id,
    name: v.sensor_name,
    registration_id: v.registration_id,
    active: true,
    status: 'online',
    last_seen: v.last_seen,
    created_at: '',
    health: {},
  } as Sensor;
}
function closeResponse() {
  responseSensor.value = null;
  responseDevice.value = null;
}
function submitted(id: string) {
  const target = responseDevice.value;
  closeResponse();
  if (target)
    void router.push({
      path: '/response/actions',
      query: { sensor_id: target.sensor_id, device_id: target.device_id, task: id },
    });
}
watch(
  () => [session.current.value?.tenant_id, session.current.value?.id, session.current.value?.role],
  () => {
    controller?.abort();
    closeResponse();
    selected.value = null;
    items.value = [];
    Object.assign(filters, emptyDeviceQuery());
    applied.value = emptyDeviceQuery();
    cursors.value = [''];
    pageSize.value = defaultPageSize;
    nextCursor.value = '';
    error.value = '';
    filterError.value = '';
    if (session.current.value?.role === 'admin') void refresh();
  },
);
onMounted(() => {
  if (session.current.value?.role === 'admin') void refresh();
});
onScopeDispose(() => {
  stopped = true;
  controller?.abort();
});
</script>
<template>
  <ScreenTabs workspace="devices" label="联动设备功能" />
  <PageHeader
    title="联动设备"
    description="集中配置联动设备和执行采集器，并核对每台采集器实际连接的设备、观测时效和响应动作。"
    notice="设备核验状态来自最近一次探针上报，过期、离线与停用状态分别核对。"
  >
    <RefreshControl :loading="pending" @refresh="reloadAll" />
  </PageHeader>
  <ManagedDevices v-if="session.current.value?.role === 'admin'" ref="managed" />
  <ResponseDeviceFilters :model="filters" :pending="pending" @search="search" @reset="reset" />
  <a-alert v-if="filterError" type="error" show-icon :message="filterError" class="section-gap" />
  <section class="panel table-panel">
    <div v-if="error && items.length" class="panel-body">
      <a-alert
        type="warning"
        show-icon
        message="设备目录更新失败"
        :description="error + '。当前显示上次成功读取的目录，请刷新核对。'"
      />
    </div>
    <StatePanel
      :loading="pending && !items.length"
      :error="items.length ? undefined : error"
      :empty="!items.length"
      description="没有找到联动设备。平台配置的设备同步后，以及采集器本机文件中的设备，都会随心跳出现在这里。"
      @retry="refresh"
      ><ResponseDeviceTable :items="items" @view="selected = $event" @actions="actions" @respond="respond"
    /></StatePanel>
    <ListPager
      mode="cursor"
      :page="cursors.length"
      :page-size="pageSize"
      :count="pending || error ? undefined : items.length"
      :has-previous="cursors.length > 1"
      :has-next="!error && !!nextCursor"
      :disabled="pending"
      @previous="page(false)"
      @next="page(true)"
      @update:page-size="changePageSize"
    />
  </section>
  <ResponseDeviceDetail
    :device="selected"
    :observed-at="observedAt"
    @close="selected = null"
    @actions="actions"
    @respond="respond"
  >
    <template #device-scope>
      <ResponseDeviceScopeEditor
        v-if="selected"
        :key="
          selected.sensor_id +
          '/' +
          selected.registration_id +
          '/' +
          selected.connector_id +
          '/' +
          selected.config_sha256
        "
        :device="selected"
      />
    </template>
  </ResponseDeviceDetail>
  <ResponseDialog :sensor="responseSensor" :binding="responseDevice" @close="closeResponse" @submitted="submitted" />
</template>
