<script setup lang="ts">
import { computed, onScopeDispose, ref, shallowRef, watch } from 'vue';
import { Input as AInput, Modal as AModal, Select as ASelect } from 'ant-design-vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import PriorityPanel from './PriorityPanel.vue';
import PageHelp from '@starbeacon/shared/components/PageHelp.vue';
import { defaultPageSize } from '@starbeacon/shared/pagination.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import AlertSourceProgress from './AlertSourceProgress.vue';
import { session } from '../../session';
import type { CoverageWindow } from './coverage';
import {
  riskFactors,
  riskBandText,
  scoreText,
  validRiskPage,
  type Queue,
  type RiskPage,
  type RiskRow,
} from './incidentRisk';

const props = defineProps<{ window: CoverageWindow; mode?: 'summary' | 'detail' }>();
const emit = defineEmits<{ toggle: [] }>();
const organization = ref(''),
  domain = ref(''),
  criticality = ref('');
const filters = shallowRef({ organization_id: '', network_domain: '', criticality: '' });
const data = shallowRef<RiskPage | null>(null),
  detail = shallowRef<RiskRow | null>(null);
const error = ref(''),
  pending = ref(false);
let controller: AbortController | undefined;
function clear() {
  controller?.abort();
  data.value = null;
  detail.value = null;
  error.value = '';
  pending.value = false;
}
onScopeDispose(clear);
async function load(queue: Queue = 'high', page = 1, limit: number = defaultPageSize, snapshot = '', rowID = '') {
  controller?.abort();
  const active = new AbortController();
  controller = active;
  const user = session.current.value;
  if (!user) {
    clear();
    return;
  }
  const { organization_id, network_domain, criticality } = filters.value;
  const scope = {
    tenant_id: user.tenant_id,
    asset_group_id: user.access?.asset_group_id ?? '',
    organization_id,
    network_domain,
  };
  const window = { ...props.window };
  pending.value = true;
  error.value = '';
  detail.value = null;
  try {
    const result = await session.api.request<unknown>('/overview/incident-risk', {
      method: 'POST',
      body: { ...window, ...filters.value, queue, page, limit, ...(snapshot ? { snapshot } : {}) },
      signal: AbortSignal.any([active.signal, AbortSignal.timeout(30000)]),
    });
    if (active.signal.aborted) return;
    if (
      !validRiskPage(result, scope, window, criticality, queue, page, limit) ||
      (snapshot && result.snapshot !== snapshot)
    )
      throw new Error('评分快照与当前范围不一致，请刷新');
    data.value = result;
    if (rowID) detail.value = result.items.find(item => item.id === rowID) ?? null;
  } catch (e) {
    if (!active.signal.aborted) {
      data.value = null;
      error.value = e instanceof Error ? e.message : '事件风险统计暂不可用';
    }
  } finally {
    if (!active.signal.aborted) pending.value = false;
  }
}
function refresh() {
  clear();
  void load();
}
function apply() {
  filters.value = {
    organization_id: organization.value.trim(),
    network_domain: domain.value.trim(),
    criticality: criticality.value,
  };
  refresh();
}
watch(
  () => [
    props.window,
    session.current.value?.id,
    session.current.value?.tenant_id,
    session.current.value?.role,
    session.current.value?.access,
  ],
  (next, prev) => {
    if (prev && next.slice(1).some((v, i) => v !== prev[i + 1])) {
      organization.value = domain.value = criticality.value = '';
      filters.value = { organization_id: '', network_domain: '', criticality: '' };
    }
    refresh();
  },
  { immediate: true, flush: 'sync' },
);
function select(queue: Queue) {
  if (data.value) void load(queue, 1, data.value.limit, data.value.snapshot);
}
function turn(page: number, limit: number) {
  if (data.value) void load(data.value.queue, page, limit, data.value.snapshot);
}
function openRow(id: string) {
  const p = data.value;
  if (p) void load(p.queue, p.page, p.limit, p.snapshot, id);
}
const columns = [
  { title: '编号', dataIndex: 'id', ellipsis: true },
  { title: '风险分数', key: 'score', width: 120 },
  { title: '风险等级', key: 'band', width: 100 },
  { title: '操作', key: 'action', width: 120 },
];
const options = [
  { value: '', label: '全部重要性' },
  { value: 'critical', label: '关键' },
  { value: 'high', label: '高' },
  { value: 'normal', label: '普通' },
  { value: 'low', label: '低' },
];
const complete = computed(() => data.value?.alert_progress?.state === 'complete' && !data.value.history_incomplete);
const scopeText = computed(() => {
  const p = data.value;
  return p
    ? [
        p.scope.asset_group_id || '全部授权资产组',
        p.scope.organization_id || '全部授权组织',
        p.scope.network_domain || '全部授权网络域',
        options.find(item => item.value === p.criticality)?.label,
      ].join(' · ')
    : '';
});
</script>
<template>
  <PriorityPanel
    title="待处理高风险事件"
    :mode="mode"
    :loading="pending"
    :error="error"
    :value="data?.high"
    :prefix="complete ? '共' : '已观测'"
    :note="data ? '起 · 证据不足 ' + data.uncertain + ' 起' : ''"
    :filtered="!!(filters.organization_id || filters.network_domain || filters.criticality)"
    @toggle="emit('toggle')"
  >
    <section class="panel risk-panel section-gap" aria-label="待处理高风险事件">
      <div class="panel-header">
        <h2>
          待处理高风险事件
          <PageHelp title="待处理高风险事件"
            ><p>
              统计窗口结束时仍待处理的事件，包括更早打开的事件。仅使用授权范围内的证据。最低可能分达到 80
              分时计入高风险，区间跨过 80 分时单列为证据不足。全租户核对期末前 24
              小时的告警来源。按资产组、组织、网络域或重要性筛选时显示已观测数量。
            </p></PageHelp
          >
        </h2>
      </div>
      <div class="panel-body">
        <form class="filter-actions" @submit.prevent="apply">
          <a-input
            v-model:value="organization"
            aria-label="风险统计组织编号"
            placeholder="组织编号"
            :maxlength="64"
            allow-clear
          /><a-input
            v-model:value="domain"
            aria-label="风险统计网络域"
            placeholder="网络域"
            :maxlength="128"
            allow-clear
          /><a-select v-model:value="criticality" aria-label="资产重要性" :options="options" /><a-button
            html-type="submit"
            >查询事件风险</a-button
          >
        </form>
        <StatePanel :loading="pending && !data" :error="error" :empty="false" @retry="refresh">
          <template v-if="data">
            <p aria-live="polite">
              <strong>{{ complete ? '完整总数' : '已观测' }}</strong>
            </p>
            <div class="filter-actions">
              <a-button
                :type="data.queue === 'high' ? 'primary' : 'default'"
                :aria-pressed="data.queue === 'high'"
                :disabled="pending"
                @click="select('high')"
                >已确认高风险 {{ data.high }}</a-button
              >
              <a-button
                :type="data.queue === 'uncertain' ? 'primary' : 'default'"
                :aria-pressed="data.queue === 'uncertain'"
                :disabled="pending"
                @click="select('uncertain')"
                >证据不足 {{ data.uncertain }}</a-button
              >
            </div>
            <p v-if="data.history_incomplete" class="muted">部分历史修订已缺失，以上仅计入可核实的事件。</p>
            <p class="muted">统计截至 {{ formatTime(data.window.end) }} · {{ scopeText }}</p>
            <details v-if="data.alert_progress && data.alert_progress.state !== 'complete'">
              <summary>核对期末前 24 小时的告警来源</summary>
              <AlertSourceProgress :progress="data.alert_progress" />
            </details>
            <template v-if="data.items.length">
              <ListTable :columns="columns" :data-source="data.items">
                <template #bodyCell="{ column, record }"
                  ><template v-if="column.key === 'score'">{{ scoreText(record as RiskRow) }}</template
                  ><template v-else-if="column.key === 'band'">{{ riskBandText(record as RiskRow) }}</template
                  ><a-button
                    v-else-if="column.key === 'action'"
                    type="link"
                    size="small"
                    :disabled="pending"
                    @click="openRow(record.id)"
                    >查看评分依据</a-button
                  ></template
                >
              </ListTable>
              <ListPager
                :page="data.page"
                :page-size="data.limit"
                :total="data.queue === 'high' ? data.high : data.uncertain"
                :disabled="pending"
                @change="turn"
              />
            </template>
            <p v-else class="muted">
              {{
                complete
                  ? data.queue === 'high'
                    ? '当前范围没有已确认的待处理高风险事件。'
                    : '当前范围没有跨越高风险分界的待核事件。'
                  : '当前范围暂未观测到此类事件。'
              }}
            </p>
          </template>
        </StatePanel>
      </div>
      <a-modal :open="!!detail" title="事件评分依据" :width="820" :footer="null" @cancel="detail = null">
        <template v-if="detail && data">
          <p>
            事件 {{ detail.id }} · 风险分数 {{ scoreText(detail) }}（{{ riskBandText(detail) }}） ·
            {{ formatTime(data.window.end) }}
          </p>
          <p class="muted">
            {{ data.definition }} · {{ scopeText
            }}<template v-if="detail.incident_revision"> · 事件修订 {{ detail.incident_revision }}</template>
          </p>
          <dl class="risk-factors">
            <div v-for="(f, i) in detail.factors" :key="f.key">
              <dt>{{ riskFactors[i][1] }}（{{ f.weight }}%）</dt>
              <dd>
                <strong>{{ scoreText(f) }}</strong> · {{ f.reason }}
                <details v-if="f.references.length">
                  <summary>证据引用（{{ f.references.length }}）</summary>
                  <ul>
                    <li v-for="r in f.references" :key="r">
                      <code>{{ r }}</code>
                    </li>
                  </ul>
                </details>
              </dd>
            </div>
          </dl>
          <p class="muted">
            评分回执 <code>{{ detail.receipt }}</code>
          </p>
        </template>
      </a-modal>
    </section>
  </PriorityPanel>
</template>
<style scoped>
.risk-panel .filter-actions {
  justify-content: flex-start;
  margin: var(--related-gap) 0;
  flex-wrap: wrap;
}
.risk-panel .filter-actions :deep(.ant-input-affix-wrapper) {
  width: 160px;
}
.risk-panel .filter-actions :deep(.ant-select) {
  min-width: 130px;
}
.risk-panel h2 {
  display: flex;
  align-items: center;
  gap: var(--related-gap);
}
.risk-factors {
  display: grid;
  gap: var(--related-gap);
}
.risk-factors > div {
  display: grid;
  grid-template-columns: 150px minmax(0, 1fr);
  gap: var(--related-gap);
}
.risk-factors dd {
  margin: 0;
}
code {
  overflow-wrap: anywhere;
}
</style>
