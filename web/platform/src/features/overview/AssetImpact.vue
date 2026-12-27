<script setup lang="ts">
import { onScopeDispose, ref, shallowRef, watch } from 'vue';
import { Input as AInput } from 'ant-design-vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import PriorityPanel from './PriorityPanel.vue';
import PageHelp from '@starbeacon/shared/components/PageHelp.vue';
import { defaultPageSize } from '@starbeacon/shared/pagination.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { session } from '../../session';
import { validImpact, type ImpactQueue, type ImpactPage } from './assetImpact';
import type { CoverageWindow } from './coverage';

const props = defineProps<{ window: CoverageWindow; mode?: 'summary' | 'detail' }>();
const emit = defineEmits<{ toggle: [] }>();
const organization = ref(''),
  domain = ref('');
const filters = shallowRef({ organization_id: '', network_domain: '' });
const data = shallowRef<ImpactPage>(),
  error = ref(''),
  loading = ref(false);
const expanded = ref('');
let controller: AbortController | undefined;
function reset() {
  controller?.abort();
  expanded.value = '';
  data.value = undefined;
  error.value = '';
  loading.value = false;
}
onScopeDispose(reset);
async function load(
  queue: ImpactQueue = 'confirmed',
  page = 1,
  limit: number = defaultPageSize,
  snapshot = '',
  asset = '',
) {
  controller?.abort();
  const user = session.current.value;
  if (!user) {
    reset();
    return;
  }
  const active = new AbortController();
  controller = active;
  const window = { ...props.window };
  const scope = { ...filters.value, tenant_id: user.tenant_id, asset_group_id: user.access?.asset_group_id ?? '' };
  error.value = '';
  expanded.value = '';
  loading.value = true;
  try {
    const result = await session.api.request<unknown>('/overview/asset-impact', {
      method: 'POST',
      body: { ...window, ...filters.value, queue, page, limit, ...(snapshot ? { snapshot } : {}) },
      signal: AbortSignal.any([active.signal, AbortSignal.timeout(30000)]),
    });
    if (active.signal.aborted) return;
    if (!validImpact(result, scope, window, queue, page, limit) || (snapshot && snapshot !== result.snapshot))
      throw new Error('资产明细与当前范围或统计快照不一致，请刷新');
    data.value = result;
    expanded.value = asset;
  } catch (e) {
    if (!active.signal.aborted) {
      data.value = undefined;
      error.value = e instanceof Error ? e.message : '关键资产影响统计暂不可用';
    }
  } finally {
    if (!active.signal.aborted) loading.value = false;
  }
}
function refresh() {
  reset();
  void load();
}
function apply() {
  filters.value = { organization_id: organization.value.trim(), network_domain: domain.value.trim() };
  refresh();
}
function select(queue: ImpactQueue, page = 1, limit = data.value?.limit ?? defaultPageSize, asset = '') {
  if (data.value) void load(queue, page, limit, data.value.snapshot, asset);
}
function toggle(id: string) {
  if (expanded.value === id) {
    expanded.value = '';
    return;
  }
  const p = data.value;
  if (p) select(p.queue, p.page, p.limit, id);
}
watch(
  () => [
    props.window,
    session.current.value?.tenant_id,
    session.current.value?.id,
    session.current.value?.role,
    session.current.value?.access,
  ],
  (next, prev) => {
    if (prev && next.slice(1).some((v, i) => v !== prev[i + 1])) {
      organization.value = domain.value = '';
      filters.value = { organization_id: '', network_domain: '' };
    }
    refresh();
  },
  { immediate: true, flush: 'sync' },
);
const columns = [
  { title: '编号', dataIndex: 'id', ellipsis: true },
  { title: '资产名称', dataIndex: 'name', ellipsis: true },
  { title: '网络域', dataIndex: 'network_domain', ellipsis: true },
  { title: '发生时间', key: 'at', width: 174 },
  { title: '依据', key: 'basis', width: 118 },
];
const basis = { host: '端点进程结果', service: '业务不可用', alert: '关联告警' } as const;
</script>

<template>
  <PriorityPanel
    title="受影响关键资产"
    :mode="mode"
    :loading="loading"
    :error="error"
    :value="data?.confirmed || !data?.without_evidence ? data?.confirmed : undefined"
    :note="
      data
        ? (data.without_evidence && !data.confirmed ? '暂无可核实记录 · ' : '台已确认 · ') +
          '待核实 ' +
          data.pending +
          ' 台' +
          (data.without_evidence ? ' · 缺少证据 ' + data.without_evidence + ' 台' : '')
        : ''
    "
    :filtered="!!(filters.organization_id || filters.network_domain)"
    @toggle="emit('toggle')"
  >
    <section class="panel impact-panel section-gap" aria-label="受影响关键资产">
      <div class="panel-header">
        <h2>
          受影响关键资产
          <PageHelp title="受影响关键资产"
            ><p>
              按所选期间去重。人工研判引用的独立端点或业务证据须指向同一台关键资产。期内已恢复的资产仍计入。只有告警关联的资产进入待核实。
            </p>
            <p v-if="data?.definition === 'critical-asset-impact.v2'">后续补录的已核实影响归入实际发生日。</p></PageHelp
          >
        </h2>
      </div>
      <div class="panel-body">
        <form class="filter-actions" @submit.prevent="apply">
          <a-input
            v-model:value="organization"
            aria-label="关键资产组织编号"
            placeholder="组织编号"
            allow-clear
            :maxlength="64"
          />
          <a-input
            v-model:value="domain"
            aria-label="关键资产网络域"
            placeholder="网络域"
            allow-clear
            :maxlength="128"
          />
          <a-button html-type="submit">查询关键资产</a-button>
        </form>
        <StatePanel :loading="loading && !data" :empty="false" :error="error" @retry="refresh">
          <template v-if="data">
            <div class="filter-actions">
              <a-button
                :type="data.queue === 'confirmed' ? 'primary' : 'default'"
                :aria-pressed="data.queue === 'confirmed'"
                :disabled="loading"
                @click="select('confirmed')"
                >已确认受影响
                {{ data.confirmed || !data.without_evidence ? data.confirmed : '暂无可核实记录' }}</a-button
              >
              <a-button
                :type="data.queue === 'pending' ? 'primary' : 'default'"
                :aria-pressed="data.queue === 'pending'"
                :disabled="loading"
                @click="select('pending')"
                >待核实 {{ data.pending }}</a-button
              >
            </div>
            <p v-if="data.without_evidence" class="muted">
              另有 {{ data.without_evidence }} 台关键资产缺少可用于判断影响的证据。
            </p>
            <p class="muted">
              {{ formatTime(data.window.start) }} 至 {{ formatTime(data.window.end) }} ·
              {{ data.scope.asset_group_id || '全部授权资产组' }} · {{ data.scope.organization_id || '全部授权组织' }} ·
              {{ data.scope.network_domain || '全部授权网络域' }}
            </p>
            <template v-if="data.items.length">
              <ListTable :columns="columns" :data-source="data.items">
                <template #bodyCell="{ column, record }">
                  <template v-if="column.key === 'at'">{{ formatTime(record.occurred_at) }}</template>
                  <a-button
                    v-else-if="column.key === 'basis'"
                    type="link"
                    size="small"
                    :aria-expanded="expanded === record.id"
                    :disabled="loading"
                    @click="toggle(record.id)"
                    >{{ basis[record.basis as keyof typeof basis] }}</a-button
                  >
                </template>
              </ListTable>
              <template v-for="item in data.items" :key="item.id">
                <div v-if="expanded === item.id" class="impact-refs">
                  <strong>{{ item.name }}的证据引用</strong>
                  <ul>
                    <li v-for="r in item.references" :key="r">
                      <code>{{ r }}</code>
                    </li>
                  </ul>
                </div>
              </template>
              <ListPager
                :page="data.page"
                :page-size="data.limit"
                :total="data[data.queue]"
                :disabled="loading"
                @change="(page, limit) => select(data!.queue, page, limit)"
              />
            </template>
            <p v-else class="muted">
              {{
                data.confirmed + data.pending + data.without_evidence === 0
                  ? '当前授权范围内没有关键资产。'
                  : data.queue === 'pending'
                    ? '所选期间没有待核实的关联告警。'
                    : '所选期间暂无已核实的影响记录。'
              }}
            </p>
          </template>
        </StatePanel>
      </div>
    </section>
  </PriorityPanel>
</template>

<style scoped>
.impact-panel h2,
.impact-panel .filter-actions {
  display: flex;
  align-items: center;
  gap: var(--related-gap);
}
.impact-panel .filter-actions {
  justify-content: flex-start;
  flex-wrap: wrap;
  margin: var(--related-gap) 0;
}
.impact-panel .filter-actions :deep(.ant-input-affix-wrapper) {
  width: 160px;
}
.impact-refs {
  margin-top: var(--related-gap);
  overflow-wrap: anywhere;
}
</style>
