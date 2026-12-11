<script setup lang="ts">
import { computed, onScopeDispose, ref, shallowRef, watch } from 'vue';
import { Button as AButton } from 'ant-design-vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import PageHelp from '@starbeacon/shared/components/PageHelp.vue';
import { tablePagination } from '@starbeacon/shared/pagination.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';
import { instant } from '@starbeacon/shared/utils/instant.ts';
import { session } from '../../session';
import { canViewCollection } from './collectionAnomalies';
import { keys, type CoverageWindow } from './coverage';
import { readGroupContributions, type Contribution, type GroupCompany } from './groupContributions';

type Metric = { status: 'complete' | 'observed'; count: string } | { status: 'unknown'; count: null };
type Counts = Record<'overdue' | 'open' | 'unverified', Metric>;
const metrics = [
  { key: 'overdue', title: '逾期调查任务' },
  { key: 'open', title: '期末采集异常' },
  { key: 'unverified', title: '历史状态待核实' },
] as const;
const columns = [
  { title: '子公司编号', dataIndex: 'tenant_id', ellipsis: true, className: 'technical' },
  { title: '子公司名称', dataIndex: 'name', ellipsis: true },
  ...metrics.map(m => ({ ...m, width: 116 })),
  { title: '操作', key: 'check', width: 64 },
];
const props = defineProps<{ window: CoverageWindow }>();
const allowed = computed(() => canViewCollection(session.current.value));
const opened = ref(false),
  busy = ref(false),
  error = ref('');
const rows = shallowRef<Contribution<GroupCompany, Counts>[]>([]);
const endpoint = '/overview/group-operations';
let controller: AbortController | undefined;

function label(metric: Metric) {
  if (metric.status === 'unknown') return '未知';
  const value = formatNumber(BigInt(metric.count));
  return metric.status === 'observed' ? '已观测 ' + value : value;
}
const totals = computed(() =>
  metrics.map(m => {
    let sum = 0n,
      known = 0,
      complete = true;
    for (const row of rows.value) {
      const v = row.counts?.[m.key];
      if (!v || v.status === 'unknown') continue;
      sum += BigInt(v.count);
      known++;
      complete &&= v.status === 'complete';
    }
    const text = known ? (complete && known === rows.value.length ? '合计 ' : '已观测 ') + formatNumber(sum) : '未知';
    return { ...m, text, known };
  }),
);

function sameWindow(v: unknown, w: CoverageWindow) {
  return (
    keys(v, 'start end') &&
    typeof v.start === 'string' &&
    typeof v.end === 'string' &&
    instant(v.start) === instant(w.start) &&
    instant(v.end) === instant(w.end)
  );
}
function validMetric(v: unknown, knownStatus: 'complete' | 'observed'): v is Metric {
  return (
    keys(v, 'status count') &&
    ((v.status === 'unknown' && v.count === null) ||
      (v.status === knownStatus && typeof v.count === 'string' && /^(0|[1-9]\d{0,18})$/.test(v.count)))
  );
}
async function companies(w: CoverageWindow, signal: AbortSignal): Promise<GroupCompany[]> {
  const v = await session.api.request<unknown>(endpoint, { method: 'POST', body: w, signal });
  if (!keys(v, 'window items') || !sameWindow(v.window, w) || !Array.isArray(v.items))
    throw new Error('子公司运营授权清单未能完整返回。');
  const seen = new Set<string>();
  return v.items.map(item => {
    if (
      !keys(item, 'tenant_id name') ||
      typeof item.tenant_id !== 'string' ||
      !item.tenant_id ||
      seen.has(item.tenant_id) ||
      typeof item.name !== 'string' ||
      !item.name
    )
      throw new Error('子公司运营授权清单无效。');
    seen.add(item.tenant_id);
    return { tenant_id: item.tenant_id, name: item.name };
  });
}
async function counts(company: GroupCompany, w: CoverageWindow, signal: AbortSignal): Promise<Counts> {
  const v = await session.api.request<unknown>(endpoint + '/' + encodeURIComponent(company.tenant_id), {
    method: 'POST',
    body: w,
    signal,
  });
  if (
    !keys(v, 'window overdue open unverified') ||
    !sameWindow(v.window, w) ||
    !validMetric(v.overdue, 'complete') ||
    !validMetric(v.open, 'observed') ||
    !validMetric(v.unverified, 'observed')
  )
    throw new Error('运营计数与本次统计时点或完整性不符。');
  return { overdue: v.overdue, open: v.open, unverified: v.unverified };
}
function clear() {
  controller?.abort();
  rows.value = [];
  busy.value = false;
  error.value = '';
}
async function load(only?: string) {
  const previous = rows.value;
  clear();
  if (!allowed.value || !opened.value) return;
  const w = { ...props.window };
  const start = instant(w.start),
    end = instant(w.end);
  if (start === null || end === null || start >= end) {
    error.value = '请选择有效的统计期间。';
    return;
  }
  const current = new AbortController();
  controller = current;
  busy.value = true;
  try {
    const { signal } = current;
    const result = await readGroupContributions(
      signal,
      () => companies(w, signal),
      row => counts(row, w, signal),
      previous,
      only,
    );
    if (!signal.aborted) rows.value = result;
  } catch (cause) {
    if (!current.signal.aborted) error.value = cause instanceof Error ? cause.message : '集团运营汇总暂不可用。';
  } finally {
    if (controller === current) busy.value = false;
  }
}
function toggle(event: Event) {
  opened.value = (event.currentTarget as HTMLDetailsElement).open;
}
watch(
  [
    opened,
    allowed,
    () => props.window.start,
    () => props.window.end,
    () => session.current.value?.tenant_id,
    () => session.current.value?.id,
    () => session.current.value?.access,
  ],
  () => {
    void load();
  },
  { flush: 'sync' },
);
onScopeDispose(clear);
</script>

<template>
  <details v-if="allowed" class="panel group-operations" @toggle="toggle">
    <summary>集团运营汇总</summary>
    <div v-if="opened" class="operations-body">
      <div class="table-toolbar">
        <h2>
          子公司运营统计
          <PageHelp title="集团运营汇总">
            <p>
              逾期任务按期末修订核对。采集异常和历史待核实数按已有采样统计，无可核实数量时显示未知。案件、任务和探针证据由子公司保管。
            </p>
          </PageHelp>
        </h2>
        <AButton :loading="busy" @click="load()">核对全部</AButton>
      </div>
      <p class="muted">
        统计时点 <time :datetime="window.end">{{ formatTime(window.end) }}</time>
      </p>
      <p v-if="busy" role="status">正在核对子公司运营统计。</p>
      <a-alert v-else-if="error" type="error" :message="error" show-icon />
      <p v-else-if="!rows.length" class="muted">该时点没有已授权运营汇总的子公司。</p>
      <template v-else>
        <ul class="operation-totals" aria-label="集团运营合计" aria-live="polite">
          <li v-for="m in totals" :key="m.key">
            <strong>{{ m.title }}</strong> {{ m.text }} <small>（{{ m.known }}／{{ rows.length }} 家有数）</small>
          </li>
        </ul>
        <ListTable
          :columns="columns"
          :data-source="rows"
          row-key="tenant_id"
          :pagination="tablePagination()"
          :scroll="{ x: 700 }"
        >
          <template #bodyCell="{ column, record }">
            <AButton
              v-if="column.key === 'check'"
              type="link"
              size="small"
              :aria-label="'核对' + record.name"
              @click="load(record.tenant_id)"
              >核对</AButton
            >
            <template v-else-if="column.key === 'overdue' || column.key === 'open' || column.key === 'unverified'">
              <span v-if="record.counts">{{ label(record.counts[column.key]) }}</span>
              <span v-else :title="record.error">{{ record.error ? '暂不可用' : '待核对' }}</span>
            </template>
          </template>
        </ListTable>
      </template>
    </div>
  </details>
</template>

<style scoped>
.group-operations {
  padding: var(--panel-inset);
  margin-block: var(--section-gap);
}
summary {
  cursor: pointer;
  font-weight: 600;
}
.operations-body {
  margin-block-start: var(--related-gap);
}
.operation-totals {
  display: flex;
  flex-wrap: wrap;
  gap: var(--related-gap);
  padding: 0;
  list-style: none;
}
.operation-totals small {
  color: var(--muted);
}
</style>
