<script setup lang="ts">
import { computed, onScopeDispose, ref, shallowRef, watch } from 'vue';
import { Modal as AModal, Table as ATable } from 'ant-design-vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import PriorityPanel from './PriorityPanel.vue';
import PageHelp from '@starbeacon/shared/components/PageHelp.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { defaultPageSize } from '@starbeacon/shared/pagination.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { session } from '../../session';
import type { CoverageWindow } from './coverage';
import {
  canViewCollection,
  collectionQueues,
  collectionReason,
  validCollection,
  type CollectionAnomaly,
  type CollectionPage,
  type CollectionQueue,
} from './collectionAnomalies';

const props = defineProps<{ window: CoverageWindow; mode?: 'summary' | 'detail' }>();
const emit = defineEmits<{ toggle: [] }>();
const allowed = computed(() => canViewCollection(session.current.value));
const data = shallowRef<CollectionPage>();
const expanded = ref(false),
  loading = ref(false),
  error = ref('');
const selected = shallowRef<CollectionAnomaly>();
let request: AbortController | undefined;

function clear() {
  request?.abort();
  data.value = undefined;
  selected.value = undefined;
  expanded.value = false;
  loading.value = false;
  error.value = '';
}
onScopeDispose(clear);
async function load(
  queue: CollectionQueue = 'open',
  page = 1,
  limit = defaultPageSize,
  snapshot = '',
  details = false,
) {
  const user = session.current.value;
  if (!user || !allowed.value) return;
  request?.abort();
  const active = new AbortController();
  request = active;
  const window = { ...props.window };
  loading.value = true;
  error.value = '';
  selected.value = undefined;
  try {
    const result = await session.api.request<unknown>('/overview/collection-anomalies', {
      method: 'POST',
      body: { ...window, queue, page, limit, ...(snapshot ? { snapshot } : {}) },
      signal: AbortSignal.any([active.signal, AbortSignal.timeout(30000)]),
    });
    if (active.signal.aborted) return;
    if (
      !validCollection(result, user.tenant_id, window, queue, page, limit) ||
      (snapshot && result.snapshot !== snapshot)
    )
      throw new Error('采集异常明细与期末快照不一致，请刷新');
    data.value = result;
    expanded.value = details;
  } catch (e) {
    if (!active.signal.aborted) {
      error.value = e instanceof Error ? e.message : '暂时无法核对采集记录';
      data.value = undefined;
      expanded.value = false;
    }
  } finally {
    if (!active.signal.aborted) loading.value = false;
  }
}
function refresh() {
  clear();
  void load();
}
function show(queue: CollectionQueue, page = 1, limit = data.value?.limit ?? defaultPageSize) {
  if (data.value) void load(queue, page, limit, data.value.snapshot, true);
}
watch(
  () => [
    props.window.start,
    props.window.end,
    session.current.value?.tenant_id,
    session.current.value?.id,
    session.current.value?.role,
    session.current.value?.access,
    allowed.value,
  ],
  refresh,
  { immediate: true, flush: 'sync' },
);
function showEvidence(id: string) {
  selected.value = data.value?.items.find(item => item.id === id);
}
const columns = [
  { title: '编号', dataIndex: 'id', ellipsis: true },
  { title: '探针／来源', key: 'source', ellipsis: true },
  { title: '异常原因', key: 'reason', ellipsis: true },
  { title: '最近记录', key: 'updated', width: 172 },
  { title: '操作', key: 'detail', width: 78 },
];
function togglePanel() {
  if (
    props.mode === 'summary' &&
    data.value &&
    (data.value.open || data.value.unverified || data.value.recovered) &&
    !expanded.value &&
    !loading.value
  )
    show(data.value.open ? 'open' : data.value.unverified ? 'unverified' : 'recovered');
  emit('toggle');
}
</script>
<template>
  <PriorityPanel
    v-if="allowed"
    title="证据采集异常"
    warning
    :mode="mode"
    :loading="loading"
    :error="error"
    :value="data?.observed ? data.open : undefined"
    :note="
      data?.observed
        ? '项待处理' + (data.unverified ? ' · 历史待核实 ' + data.unverified : '')
        : data?.unverified
          ? '期末数量待核实'
          : '暂无可核实的采集记录'
    "
    @toggle="togglePanel"
  >
    <section class="panel section-gap" aria-label="证据采集异常">
      <div class="panel-header">
        <h2>
          证据采集异常
          <PageHelp title="采集异常统计口径"
            ><p>
              期末待处理包含上期遗留。恢复按取得可比正常采样的时间归期。旧镜像口记录缺少恢复时间时单列待核实。
            </p></PageHelp
          >
        </h2>
      </div>
      <StatePanel :loading="loading && !data" :empty="false" :error="error" @retry="refresh">
        <div v-if="data" class="collection-content">
          <strong v-if="data.observed">期末待处理 {{ data.open }} 项</strong>
          <strong v-else>{{ data.unverified ? '期末数量待核实' : '暂无可核实的采集记录' }}</strong>
          <div v-if="data.open || data.recovered || data.unverified" class="filter-actions">
            <template v-for="(label, key) in collectionQueues" :key="key">
              <a-button
                v-if="data[key]"
                :disabled="loading"
                :aria-pressed="expanded && data.queue === key"
                @click="show(key)"
                >{{ label }}（{{ data[key] }}）</a-button
              >
            </template>
            <a-button
              v-if="expanded"
              type="link"
              @click="
                expanded = false;
                selected = undefined;
              "
              >收起明细</a-button
            >
          </div>
          <template v-if="expanded">
            <div class="table-wrap">
              <a-table
                :columns="columns"
                :data-source="data.items"
                :pagination="false"
                row-key="id"
                table-layout="fixed"
              >
                <template #bodyCell="{ column, record }">
                  <template v-if="column.key === 'source'"
                    >{{ record.sensor_id }} ／ {{ record.interface || '采集引擎' }}</template
                  >
                  <template v-else-if="column.key === 'reason'">{{ collectionReason(record.reason) }}</template>
                  <template v-else-if="column.key === 'updated'">{{ formatTime(record.last_recorded_at) }}</template>
                  <button
                    v-else-if="column.key === 'detail'"
                    type="button"
                    class="record-link"
                    @click="showEvidence(record.id)"
                  >
                    依据
                  </button>
                </template>
              </a-table>
            </div>
            <ListPager
              :page="data.page"
              :page-size="data.limit"
              :total="data[data.queue]"
              :disabled="loading"
              @change="(page, size) => data && show(data.queue, page, size)"
            />
          </template>
        </div>
      </StatePanel>
      <a-modal v-if="selected" open title="采集异常依据" :footer="null" :width="650" @cancel="selected = undefined">
        <dl class="collection-facts">
          <dt>异常原因</dt>
          <dd>{{ collectionReason(selected.reason) }}</dd>
          <dt>探针／注册代次</dt>
          <dd>{{ selected.sensor_id }} ／ {{ selected.registration_id }}</dd>
          <template v-if="selected.site"
            ><dt>站点</dt>
            <dd>{{ selected.site }}</dd></template
          >
          <dt>{{ selected.interface ? '镜像网卡' : '引擎运行标识' }}</dt>
          <dd>{{ selected.interface || selected.engine_run_id }}</dd>
          <template v-if="selected.config_sha256"
            ><dt>配置摘要</dt>
            <dd>{{ selected.config_sha256 }}</dd></template
          >
          <dt>首次记录</dt>
          <dd>{{ formatTime(selected.first_recorded_at) }}</dd>
          <template v-if="selected.confirmed_open_at"
            ><dt>确认异常</dt>
            <dd>{{ formatTime(selected.confirmed_open_at) }}</dd></template
          >
          <dt>{{ selected.state === 'recovered' ? '确认恢复' : '最近记录' }}</dt>
          <dd>{{ formatTime(selected.last_recorded_at) }}</dd>
          <dt>首次记录编号</dt>
          <dd>{{ selected.first_evidence_id }}</dd>
          <template v-if="selected.first_evidence_id !== selected.last_evidence_id"
            ><dt>最近记录编号</dt>
            <dd>{{ selected.last_evidence_id }}</dd></template
          >
        </dl>
      </a-modal>
    </section>
  </PriorityPanel>
</template>
<style scoped>
.collection-content {
  display: grid;
  min-width: 0;
  gap: var(--related-gap);
  padding: var(--panel-inset);
}
.collection-facts {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr);
  gap: var(--related-gap) var(--panel-inset);
}
.collection-facts dd {
  margin: 0;
  overflow-wrap: anywhere;
}
</style>
