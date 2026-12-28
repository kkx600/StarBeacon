<script setup lang="ts">
import { computed, onMounted, onScopeDispose, shallowRef } from 'vue';
import ListFilters from '@starbeacon/shared/components/ListFilters.vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import PackageSummary from '@starbeacon/shared/components/PackageSummary.vue';
import PackageUpload from '@starbeacon/shared/components/PackageUpload.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { sensorConnectionTones } from '@starbeacon/shared/statusTones.ts';
import { formatTime, type Sensor } from '@starbeacon/shared/types.ts';
import { validUpgradePackage, type UpgradePackage } from '@starbeacon/shared/upgrades.ts';
import { session } from '../../session';
import { useSensors } from '../sensors/useSensors';
import UpgradeRolloutForm from './UpgradeRolloutForm.vue';
import UpgradeRollouts from './UpgradeRollouts.vue';
import type { UpgradeProduct, UpgradeRollout } from './upgradeRollout';

const labels = { online: '在线', offline: '离线', disabled: '停用' } as const;
const keyword = shallowRef('');
const { items, pending, error, cursors, pageSize, nextCursor, refresh, search, previous, next, changePageSize } =
  useSensors();
const ready = shallowRef(false);
const reason = shallowRef('');
const item = shallowRef<UpgradePackage | null>(null);
const problem = shallowRef('');
// 选择跨页保留，提交时由平台再次核对每一台。
const selected = shallowRef<Sensor[]>([]);
const creating = shallowRef<UpgradeProduct>();
const rollouts = shallowRef<InstanceType<typeof UpgradeRollouts>>();
let controller: AbortController | undefined;

const version = (sensor: Sensor) => sensor.health.version || '—';
const engine = (sensor: Sensor) => sensor.health.protocol_capabilities?.engine_version || '—';
// 在线并已建立管理通道的采集器才能远程升级，程序升级还要求版本不同。
const unreachable = (sensor: Sensor) => (!sensor.active ? '采集器已停用' : !sensor.console ? '没有建立管理通道' : '');
function blocked(sensor: Sensor) {
  if (unreachable(sensor)) return unreachable(sensor);
  if (!item.value) return '请先上传升级包';
  if (version(sensor) === item.value.version) return '已是目标版本';
  if (item.value.kind === 'update' && version(sensor) !== item.value.base_version)
    return `增量包只能用于 ${item.value.base_version}`;
  return '';
}
const programs = computed(() => selected.value.filter(sensor => !blocked(sensor)));
const targets = computed(() => (creating.value === 'collector' ? programs.value : selected.value));
const columns = [
  { title: '探针名称', dataIndex: 'name', width: 170, ellipsis: true },
  { title: '探针编号', dataIndex: 'id', width: 150, className: 'technical', ellipsis: true },
  { title: '连接状态', key: 'status', width: 90 },
  { title: '采集器版本', key: 'version', width: 130 },
  { title: '检测引擎', key: 'engine', width: 100 },
  { title: '程序升级', key: 'progress' },
  { title: '最近心跳', key: 'observed', width: 158 },
];
const selection = computed(() => ({
  selectedRowKeys: selected.value.map(sensor => sensor.id),
  onChange: (keys: (string | number)[]) => {
    const known = [...selected.value.filter(sensor => !items.value.some(row => row.id === sensor.id)), ...items.value];
    selected.value = known.filter(sensor => keys.includes(sensor.id)).slice(0, 200);
  },
  getCheckboxProps: (sensor: Sensor) => ({
    disabled: !!unreachable(sensor),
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
  } catch (cause) {
    problem.value = cause instanceof Error ? cause.message : '删除失败，请重试。';
  }
}
function created(value: UpgradeRollout) {
  creating.value = undefined;
  selected.value = [];
  rollouts.value?.show(value);
}
onMounted(load);
onScopeDispose(() => controller?.abort());
defineExpose({ refresh: () => Promise.all([load(), refresh(), rollouts.value?.refresh()]) });
</script>

<template>
  <a-alert v-if="problem" type="error" show-icon :message="problem" class="section-gap" />
  <a-alert v-if="reason" type="info" show-icon :message="reason" class="section-gap" />
  <section v-if="ready && !reason" class="panel">
    <div class="panel-header">
      <h2>采集器升级包</h2>
      <a-button v-if="item" @click="discard">更换升级包</a-button>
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
          <a-button type="primary" :disabled="!programs.length" @click="creating = 'collector'"
            >升级采集器{{ programs.length ? `（${programs.length}）` : '' }}</a-button
          >
          <a-button :disabled="!selected.length" @click="creating = 'engine'"
            >升级检测引擎{{ selected.length ? `（${selected.length}）` : '' }}</a-button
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
        :scroll="{ x: 1000 }"
      >
        <template #bodyCell="{ column, record }">
          <StatusTag
            v-if="column.key === 'status'"
            :value="labels[record.status as Sensor['status']]"
            :tone="sensorConnectionTones[record.status as Sensor['status']]"
          />
          <span v-else-if="column.key === 'version'" class="technical">{{ version(record as Sensor) }}</span>
          <span v-else-if="column.key === 'engine'" class="technical">{{ engine(record as Sensor) }}</span>
          <span v-else-if="column.key === 'progress'" class="upgrade-note">{{
            blocked(record as Sensor) || '可以升级'
          }}</span>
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
        :disabled="pending"
        @previous="previous"
        @next="next"
        @update:page-size="changePageSize"
      />
    </StatePanel>
  </section>
  <UpgradeRollouts ref="rollouts" @finished="refresh" />
  <UpgradeRolloutForm
    v-if="creating"
    :product="creating"
    :version="item?.version ?? ''"
    :sensors="targets"
    @created="created"
    @close="creating = undefined"
  />
</template>

<style scoped>
.upgrade-note {
  color: var(--muted);
}
</style>
