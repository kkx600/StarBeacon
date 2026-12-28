<script setup lang="ts">
import { computed, onMounted, onScopeDispose, shallowRef } from 'vue';
import { Alert, Button, Input, Modal } from 'ant-design-vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { defaultPageSize, tablePagination } from '@starbeacon/shared/pagination.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { isRecord } from '@starbeacon/shared/utils/validate.ts';
import { session } from '../../session';
import {
  finished,
  productVersion,
  rolloutNote,
  rolloutStates,
  targetNote,
  targetStates,
  validUpgradeRollout,
  type UpgradeRollout,
  type UpgradeTarget,
} from './upgradeRollout';

const emit = defineEmits<{ finished: [] }>();
const items = shallowRef<UpgradeRollout[]>([]);
const pages = shallowRef(['']);
const next = shallowRef('');
const pageSize = shallowRef(defaultPageSize);
const loading = shallowRef(true);
const error = shallowRef('');
const detail = shallowRef<UpgradeRollout>();
const detailError = shallowRef('');
const reason = shallowRef('');
const stopping = shallowRef(false);
let reader: AbortController | undefined;
let timer: ReturnType<typeof setTimeout> | undefined;
let disposed = false;
const columns = [
  { key: 'name', title: '任务', width: 230 },
  { key: 'product', title: '内容', width: 150 },
  { key: 'state', title: '状态', width: 110 },
  { key: 'batches', title: '目标', width: 90 },
  { key: 'creator', title: '创建人', width: 120 },
  { key: 'created', title: '创建时间', width: 158 },
  { key: 'action', title: '操作', width: 84, fixed: 'right' as const },
];
const targetColumns = [
  { key: 'sensor', title: '采集器', width: 190 },
  { key: 'batch', title: '批次', width: 76 },
  { key: 'state', title: '状态', width: 112 },
  { key: 'version', title: '版本', width: 170 },
  { key: 'note', title: '说明', width: 260 },
];
const progress = computed(() => {
  const targets = detail.value?.targets ?? [];
  return `${targets.filter(item => item.state === 'succeeded').length} / ${targets.length} 台已完成`;
});
const versions = (item: UpgradeTarget) =>
  item.from_version && item.to_version && item.from_version !== item.to_version
    ? `${item.from_version} → ${item.to_version}`
    : item.to_version || item.from_version || '—';

async function load() {
  clearTimeout(timer);
  reader?.abort();
  const request = new AbortController();
  reader = request;
  loading.value = true;
  try {
    const query = new URLSearchParams({ cursor: pages.value.at(-1) ?? '', limit: String(pageSize.value) });
    const value = await session.api.request<unknown>('/upgrade-rollouts?' + query, { signal: request.signal });
    if (request.signal.aborted) return;
    if (!isRecord(value) || !Array.isArray(value.items) || !value.items.every(validUpgradeRollout))
      throw new Error('升级任务没有完整返回。');
    const ended = items.value.some(
      item =>
        !finished(item) && value.items && (value.items as UpgradeRollout[]).some(n => n.id === item.id && finished(n)),
    );
    items.value = value.items;
    next.value = typeof value.next_cursor === 'string' ? value.next_cursor : '';
    error.value = '';
    if (detail.value) await open(detail.value.id, request.signal);
    if (ended) emit('finished');
  } catch (cause) {
    if (!request.signal.aborted) error.value = cause instanceof Error ? cause.message : '升级任务读取失败。';
  } finally {
    if (reader === request) {
      loading.value = false;
      // 任务由平台在后台执行，页面只负责显示进度，离开后不受影响。
      if (!disposed && items.value.some(item => !finished(item))) timer = setTimeout(load, 4000);
    }
  }
}
async function open(id: string, signal?: AbortSignal) {
  detailError.value = '';
  try {
    const value = await session.api.request<unknown>('/upgrade-rollouts/' + encodeURIComponent(id), { signal });
    if (!validUpgradeRollout(value) || !value.targets) throw new Error('升级明细没有完整返回。');
    detail.value = value;
  } catch (cause) {
    if (!signal?.aborted) detailError.value = cause instanceof Error ? cause.message : '升级明细读取失败。';
  }
}
async function stop() {
  const current = detail.value;
  if (!current || stopping.value || !reason.value.trim()) return;
  stopping.value = true;
  detailError.value = '';
  try {
    await session.api.request('/upgrade-rollouts/' + encodeURIComponent(current.id) + '/stop', {
      method: 'POST',
      body: { reason: reason.value.trim() },
    });
    reason.value = '';
    await load();
  } catch (cause) {
    detailError.value = cause instanceof Error ? cause.message : '停止失败，请重试。';
  } finally {
    stopping.value = false;
  }
}
function turn(to: string[]) {
  pages.value = to;
  void load();
}
function close() {
  detail.value = undefined;
  detailError.value = reason.value = '';
}
onMounted(load);
onScopeDispose(() => {
  disposed = true;
  clearTimeout(timer);
  reader?.abort();
});
defineExpose({ refresh: load, show: (item: UpgradeRollout) => ((detail.value = item), turn([''])) });
</script>

<template>
  <section class="panel table-panel">
    <div class="table-toolbar"><h2>升级任务</h2></div>
    <Alert v-if="detailError && !detail" type="error" show-icon :message="detailError" class="rollout-error" />
    <StatePanel
      :loading="loading && !items.length"
      :error="error"
      :empty="!items.length"
      description="还没有升级任务。"
      @retry="load"
    >
      <ListTable :columns="columns" :data-source="items" :scroll="{ x: 942 }">
        <template #bodyCell="{ column, record }">
          <template v-if="column.key === 'name'">{{ record.spec.name }}</template>
          <template v-else-if="column.key === 'product'">{{ productVersion(record.spec) }}</template>
          <StatusTag v-else-if="column.key === 'state'" v-bind="rolloutStates[record.state]" />
          <template v-else-if="column.key === 'batches'">{{ record.spec.sensors.length }} 台</template>
          <template v-else-if="column.key === 'creator'">{{ record.creator_name }}</template>
          <template v-else-if="column.key === 'created'">{{ formatTime(record.created_at) }}</template>
          <Button v-else-if="column.key === 'action'" type="link" size="small" @click="open(record.id)">查看</Button>
        </template>
      </ListTable>
      <ListPager
        mode="cursor"
        :page="pages.length"
        :page-size="pageSize"
        :count="items.length"
        :has-previous="pages.length > 1"
        :has-next="!!next"
        :disabled="loading"
        @previous="turn(pages.slice(0, -1))"
        @next="turn([...pages, next])"
        @update:page-size="value => ((pageSize = value), turn(['']))"
      />
    </StatePanel>
  </section>
  <Modal v-if="detail" open :title="detail.spec.name" :width="880" :footer="null" @cancel="close">
    <div class="rollout-detail">
      <Alert v-if="detailError" type="error" show-icon :message="detailError" />
      <div class="rollout-summary">
        <StatusTag v-bind="rolloutStates[detail.state]" />
        <span>{{ productVersion(detail.spec) }}</span>
        <span>{{ progress }}</span>
        <span class="muted"
          >首批 {{ detail.spec.canary_count }} 台，之后每批 {{ detail.spec.batch_size }} 台，每批观察
          {{ detail.spec.observation_seconds }} 秒</span
        >
      </div>
      <p v-if="rolloutNote(detail)" class="muted">
        {{ rolloutNote(detail) }}{{ detail.stop_reason ? '原因：' + detail.stop_reason : '' }}
      </p>
      <ListTable
        :columns="targetColumns"
        :data-source="detail.targets ?? []"
        row-key="ordinal"
        :pagination="tablePagination()"
        :scroll="{ x: 808 }"
      >
        <template #bodyCell="{ column, record }">
          <template v-if="column.key === 'sensor'">
            <div>{{ record.sensor_name }}</div>
            <small class="technical muted">{{ record.sensor_id }}</small>
          </template>
          <template v-else-if="column.key === 'batch'">{{
            record.batch === 0 ? '首批' : `第 ${record.batch + 1} 批`
          }}</template>
          <StatusTag v-else-if="column.key === 'state'" v-bind="targetStates[record.state]" />
          <span v-else-if="column.key === 'version'" class="technical">{{ versions(record) }}</span>
          <template v-else-if="column.key === 'note'">{{ targetNote(record) }}</template>
        </template>
      </ListTable>
      <form v-if="!finished(detail) && detail.state !== 'stopping'" class="rollout-stop" @submit.prevent="stop">
        <Input v-model:value="reason" :maxlength="512" aria-label="停止原因" placeholder="停止原因" />
        <Button danger html-type="submit" :disabled="!reason.trim()" :loading="stopping">停止后面的批次</Button>
      </form>
    </div>
  </Modal>
</template>

<style scoped>
.rollout-error {
  margin: 0 var(--panel-inset) var(--related-gap);
}
.rollout-detail {
  display: grid;
  gap: var(--related-gap);
}
.rollout-detail p {
  margin: 0;
}
.rollout-summary {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--field-gap);
}
.rollout-stop {
  display: flex;
  gap: var(--field-gap);
}
</style>
