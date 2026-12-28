<script setup lang="ts">
import { computed, onMounted, onScopeDispose, shallowRef, watch } from 'vue';
import { onBeforeRouteLeave } from 'vue-router';
import ListFilters from '@starbeacon/shared/components/ListFilters.vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import PackageSummary from '@starbeacon/shared/components/PackageSummary.vue';
import PackageUpload from '@starbeacon/shared/components/PackageUpload.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { useConfirm } from '@starbeacon/shared/composables/useFeedback.ts';
import { sensorConnectionTones } from '@starbeacon/shared/statusTones.ts';
import { formatTime, type Sensor } from '@starbeacon/shared/types.ts';
import { validUpgradePackage, type UpgradePackage } from '@starbeacon/shared/upgrades.ts';
import { session } from '../../session';
import { useSensors } from '../sensors/useSensors';
import { useCollectorUpgrades, type CollectorProgress } from './useCollectorUpgrades';

const labels = { online: '在线', offline: '离线', disabled: '停用' } as const;
const tones: Record<CollectorProgress['state'], 'neutral' | 'info' | 'success' | 'danger'> = {
  waiting: 'neutral',
  sending: 'info',
  running: 'info',
  done: 'success',
  failed: 'danger',
};
const dialogs = useConfirm();
const keyword = shallowRef('');
const { items, pending, error, cursors, pageSize, nextCursor, refresh, search, previous, next, changePageSize } =
  useSensors();
const { progress, running, start } = useCollectorUpgrades();
const ready = shallowRef(false);
const reason = shallowRef('');
const item = shallowRef<UpgradePackage | null>(null);
const problem = shallowRef('');
const selected = shallowRef<string[]>([]);
let controller: AbortController | undefined;

const version = (sensor: Sensor) => sensor.health.version || '—';
// 只有在线、已建立管理通道且版本不同的采集器可以升级。
function blocked(sensor: Sensor) {
  if (!item.value) return '请先上传升级包';
  if (version(sensor) === item.value.version) return '已是目标版本';
  if (!sensor.active) return '采集器已停用';
  if (!sensor.console) return '没有建立管理通道';
  if (item.value.kind === 'update' && version(sensor) !== item.value.base_version)
    return `增量包只能用于 ${item.value.base_version}`;
  return '';
}
const targets = computed(() => items.value.filter(sensor => selected.value.includes(sensor.id) && !blocked(sensor)));
const columns = [
  { title: '探针名称', dataIndex: 'name', width: 170, ellipsis: true },
  { title: '探针编号', dataIndex: 'id', width: 150, className: 'technical', ellipsis: true },
  { title: '连接状态', key: 'status', width: 90 },
  { title: '当前版本', key: 'version', width: 130 },
  { title: '升级状态', key: 'progress' },
  { title: '最近心跳', key: 'observed', width: 158 },
];
const selection = computed(() => ({
  selectedRowKeys: selected.value,
  onChange: (keys: (string | number)[]) => (selected.value = keys.map(String)),
  getCheckboxProps: (sensor: Sensor) => ({
    disabled: running.value || !!blocked(sensor),
    'aria-label': '选择 ' + sensor.name,
  }),
}));

async function load() {
  controller?.abort();
  const current = new AbortController();
  controller = current;
  problem.value = '';
  try {
    const value = await session.api.request<{ enabled: boolean; reason?: string; package: unknown }>(
      '/upgrade/collectors',
      {
        signal: current.signal,
      },
    );
    if (current.signal.aborted) return;
    if (value.package !== null && !validUpgradePackage(value.package)) throw new Error('升级包信息没有完整返回。');
    reason.value = value.enabled ? '' : value.reason || '平台没有开启探针升级。';
    item.value = value.package;
  } catch (cause) {
    if (!current.signal.aborted) problem.value = cause instanceof Error ? cause.message : '读取升级包失败。';
  } finally {
    if (!current.signal.aborted) ready.value = true;
  }
}
async function discard() {
  problem.value = '';
  try {
    await session.api.request('/upgrade/collectors/package', { method: 'DELETE' });
    item.value = null;
    selected.value = [];
  } catch (cause) {
    problem.value = cause instanceof Error ? cause.message : '删除失败，请重试。';
  }
}
function confirm() {
  const target = item.value;
  if (!target) return;
  const sensors = targets.value;
  dialogs.confirm({
    title: `升级 ${sensors.length} 台采集器到 ${target.version}`,
    content: '逐台进行，一台正常运行后才开始下一台，失败时停止。升级中的采集器会暂停采集一到几分钟，请保持本页面打开。',
    okText: '开始升级',
    cancelText: '取消',
    onOk: () => {
      void start(sensors, target.version).then(refresh);
    },
  });
}
watch(items, value => (selected.value = selected.value.filter(id => value.some(sensor => sensor.id === id))));
// 未开始的采集器由本页面依次提交，离开后不会继续。
onBeforeRouteLeave(
  () => !running.value || window.confirm('升级还在进行，离开后未开始的采集器不会继续升级。确定离开吗？'),
);
onMounted(load);
onScopeDispose(() => controller?.abort());
defineExpose({ refresh: () => Promise.all([load(), refresh()]) });
</script>

<template>
  <a-alert v-if="problem" type="error" show-icon :message="problem" class="section-gap" />
  <a-alert v-if="reason" type="info" show-icon :message="reason" class="section-gap" />
  <section v-if="ready && !reason" class="panel">
    <div class="panel-header">
      <h2>采集器升级包</h2>
      <a-button v-if="item" :disabled="running" @click="discard">更换升级包</a-button>
    </div>
    <div class="panel-body">
      <PackageSummary v-if="item" :item="item" />
      <PackageUpload
        v-else
        :api="session.api"
        path="/upgrade/collectors/package"
        product="采集器"
        @uploaded="item = $event"
      />
    </div>
  </section>
  <section class="panel table-panel">
    <a-form :model="{ keyword }" layout="horizontal" @finish="search(keyword, '', '')">
      <ListFilters label="探针筛选" :columns="2" embedded>
        <a-form-item label="探针" html-for="upgrade-keyword">
          <a-input id="upgrade-keyword" v-model:value="keyword" :maxlength="128" placeholder="名称、编号或站点" />
        </a-form-item>
        <template #actions>
          <a-button html-type="submit" :loading="pending">查询</a-button>
          <a-button type="primary" :disabled="!targets.length || running" :loading="running" @click="confirm"
            >升级所选{{ targets.length ? `（${targets.length}）` : '' }}</a-button
          >
        </template>
      </ListFilters>
    </a-form>
    <StatePanel
      :loading="pending && !items.length"
      :error="error"
      :empty="!items.length"
      description="没有匹配的探针。"
      @retry="refresh"
    >
      <ListTable
        :columns="columns"
        :data-source="[...items]"
        row-key="id"
        :row-selection="selection"
        :scroll="{ x: 900 }"
      >
        <template #bodyCell="{ column, record }">
          <StatusTag
            v-if="column.key === 'status'"
            :value="labels[record.status as Sensor['status']]"
            :tone="sensorConnectionTones[record.status as Sensor['status']]"
          />
          <span v-else-if="column.key === 'version'" class="technical">{{ version(record as Sensor) }}</span>
          <template v-else-if="column.key === 'progress'">
            <StatusTag
              v-if="progress[record.id]"
              :value="progress[record.id]!.text"
              :tone="tones[progress[record.id]!.state]"
            />
            <span v-else class="upgrade-note">{{ blocked(record as Sensor) || '可以升级' }}</span>
          </template>
          <template v-else-if="column.key === 'observed'">{{ formatTime(record.health.observed_at) }}</template>
        </template>
      </ListTable>
      <ListPager
        mode="cursor"
        :page="cursors.length"
        :page-size="pageSize"
        :count="items.length"
        :has-previous="cursors.length > 1"
        :has-next="!!nextCursor"
        :disabled="pending || running"
        @previous="previous"
        @next="next"
        @update:page-size="changePageSize"
      />
    </StatePanel>
  </section>
</template>

<style scoped>
.upgrade-note {
  color: var(--muted);
}
</style>
