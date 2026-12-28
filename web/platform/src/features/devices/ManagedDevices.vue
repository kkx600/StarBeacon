<script setup lang="ts">
import { onMounted, onScopeDispose, shallowRef } from 'vue';
import { Alert, Button, Dropdown, Menu, MenuItem, type TableColumnType } from 'ant-design-vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { useConfirm, useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { isRecord } from '@starbeacon/shared/utils/validate.ts';
import { session } from '../../session';
import ManagedDeviceForm from './ManagedDeviceForm.vue';
import {
  activeExecutor,
  executorStates,
  standbys,
  validManagedDevice,
  type DeviceExecutor,
  type ManagedDevice,
} from './managedDevices';

const feedback = useFeedback();
const dialogs = useConfirm();
const items = shallowRef<ManagedDevice[]>([]);
const loading = shallowRef(true);
const error = shallowRef('');
const problem = shallowRef('');
const editing = shallowRef<{ item: ManagedDevice | null }>();
let reader: AbortController | undefined;
let timer: ReturnType<typeof setTimeout> | undefined;
let disposed = false;
const columns: TableColumnType<ManagedDevice>[] = [
  { key: 'name', title: '设备', width: 220 },
  { key: 'origin', title: '管理地址', width: 210 },
  { key: 'kind', title: '接入方式', width: 150 },
  { key: 'executors', title: '执行采集器', width: 330 },
  { key: 'action', title: '操作', width: 170, fixed: 'right' },
];

async function load() {
  clearTimeout(timer);
  reader?.abort();
  const request = new AbortController();
  reader = request;
  loading.value = true;
  try {
    const value = await session.api.request<unknown>('/response-devices', { signal: request.signal });
    if (request.signal.aborted) return;
    if (!isRecord(value) || !Array.isArray(value.items) || !value.items.every(validManagedDevice))
      throw new Error('联动设备配置没有完整返回。');
    items.value = value.items;
    error.value = '';
  } catch (cause) {
    if (!request.signal.aborted) error.value = cause instanceof Error ? cause.message : '联动设备配置读取失败。';
  } finally {
    if (reader === request) {
      loading.value = false;
      // 配置同步和换台在后台进行，有设备没有就绪时自动刷新。
      if (!disposed && items.value.some(item => activeExecutor(item)?.state !== 'ready'))
        timer = setTimeout(load, 5000);
    }
  }
}
async function change(run: () => Promise<unknown>, done: string) {
  problem.value = '';
  try {
    await run();
    feedback.success(done);
  } catch (cause) {
    problem.value = cause instanceof Error ? cause.message : '操作失败，请重试。';
  }
  await load();
}
function remove(item: ManagedDevice) {
  dialogs.confirm({
    title: `删除 ${item.name}？`,
    content: '删除后采集器不再连接这台设备，凭据同时删除。使用它的策略和编排不会改变，但不能再执行。',
    okText: '删除',
    okType: 'danger',
    cancelText: '取消',
    onOk: () =>
      change(
        () =>
          session.api.request('/response-devices/' + encodeURIComponent(item.id) + '?revision=' + item.revision, {
            method: 'DELETE',
          }),
        '设备已删除',
      ),
  });
}
function turn(item: ManagedDevice, target: DeviceExecutor) {
  dialogs.confirm({
    title: `改由 ${target.sensor_name} 执行？`,
    content: '已有的封禁和隔离保持有效，之后由新的采集器回读和解除。',
    okText: '切换',
    cancelText: '取消',
    onOk: () =>
      change(
        () =>
          session.api.request('/response-devices/' + encodeURIComponent(item.id) + '/switch', {
            method: 'POST',
            body: { sensor_id: target.sensor_id },
          }),
        '已切换执行采集器',
      ),
  });
}
function saved() {
  editing.value = undefined;
  feedback.success('设备已保存，正在同步到采集器');
  void load();
}
onMounted(load);
onScopeDispose(() => {
  disposed = true;
  clearTimeout(timer);
  reader?.abort();
});
defineExpose({ refresh: load });
</script>

<template>
  <section class="panel table-panel">
    <div class="table-toolbar">
      <h2>平台配置的设备</h2>
      <Button type="primary" @click="editing = { item: null }">添加设备</Button>
    </div>
    <Alert v-if="problem" type="error" show-icon :message="problem" class="device-problem" />
    <StatePanel
      :loading="loading && !items.length"
      :error="items.length ? '' : error"
      :empty="!items.length"
      description="还没有在平台配置设备。添加后平台把配置同步到执行采集器，不需要登录采集器修改文件。"
      @retry="load"
    >
      <ListTable :columns="columns" :data-source="items" :scroll="{ x: 1080 }">
        <template #bodyCell="{ column, record }">
          <template v-if="column.key === 'name'">
            <div>{{ record.name }}</div>
            <small class="technical muted">{{ record.id }} · v{{ record.revision }}</small>
          </template>
          <span v-else-if="column.key === 'origin'" class="technical">{{ record.device.origin }}</span>
          <template v-else-if="column.key === 'kind'">{{
            record.device.plugin ? '插件 ' + record.device.plugin.id : '固定 HTTP 协议'
          }}</template>
          <div v-else-if="column.key === 'executors'" class="device-executors">
            <div v-for="executor in record.executors" :key="executor.sensor_id">
              <span :class="{ 'device-active': executor.active }">{{ executor.sensor_name }}</span>
              <StatusTag v-bind="executorStates[executor.state]" />
              <small v-if="executor.active" class="muted">正在执行</small>
              <small v-if="executor.error" class="device-error">{{ executor.error }}</small>
            </div>
            <small v-if="record.switch_reason" class="muted"
              >{{ formatTime(record.active_since) }} 换台：{{ record.switch_reason }}</small
            >
          </div>
          <template v-else-if="column.key === 'action'">
            <Button type="link" size="small" @click="editing = { item: record }">修改</Button>
            <Dropdown v-if="standbys(record).length" :trigger="['click']">
              <Button type="link" size="small">换台</Button>
              <template #overlay>
                <Menu>
                  <MenuItem v-for="target in standbys(record)" :key="target.sensor_id" @click="turn(record, target)">
                    {{ target.sensor_name }}
                  </MenuItem>
                </Menu>
              </template>
            </Dropdown>
            <Button type="link" size="small" danger @click="remove(record)">删除</Button>
          </template>
        </template>
      </ListTable>
    </StatePanel>
  </section>
  <ManagedDeviceForm
    v-if="editing"
    :key="editing.item ? editing.item.id + editing.item.revision : 'new'"
    :item="editing.item"
    @saved="saved"
    @close="editing = undefined"
  />
</template>

<style scoped>
.device-problem {
  margin: 0 var(--panel-inset) var(--related-gap);
}
.device-executors,
.device-executors > div {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px 8px;
}
.device-executors {
  flex-direction: column;
  align-items: flex-start;
}
.device-active {
  font-weight: 600;
}
.device-error {
  color: var(--danger);
}
</style>
