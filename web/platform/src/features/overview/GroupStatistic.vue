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

type Status = 'complete' | 'observed';
type Metric = { status: Status; count: string } | { status: 'unknown'; count: null };
type Counts = Record<string, Metric>;
// 集团按统计期间逐家核对的数量。授权由子公司单独签发，明细留在子公司。
const props = defineProps<{
  window: CoverageWindow;
  title: string;
  heading: string;
  subject: string;
  endpoint: string;
  // statuses 是该项允许的完整性，例如采集异常只有采样，不会是完整总数。
  metrics: readonly { key: string; title: string; statuses: readonly Status[] }[];
}>();
const columns = computed(() => [
  { key: 'tenant', title: '子公司编号', dataIndex: 'tenant_id', ellipsis: true, className: 'technical' },
  { key: 'name', title: '子公司名称', dataIndex: 'name', ellipsis: true },
  ...props.metrics.map(({ key, title }) => ({ key, title, width: props.metrics.length > 3 ? 96 : 116 })),
  { title: '操作', key: 'check', width: 64 },
]);
const allowed = computed(() => canViewCollection(session.current.value));
const opened = ref(false),
  busy = ref(false),
  error = ref('');
const rows = shallowRef<Contribution<GroupCompany, Counts>[]>([]);
let controller: AbortController | undefined;

function label(metric: Metric) {
  if (metric.status === 'unknown') return '未知';
  const value = formatNumber(BigInt(metric.count));
  return metric.status === 'observed' ? '已观测 ' + value : value;
}
const totals = computed(() =>
  props.metrics.map(m => {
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
function validMetric(v: unknown, statuses: readonly Status[]): v is Metric {
  return (
    keys(v, 'status count') &&
    ((v.status === 'unknown' && v.count === null) ||
      (statuses.includes(v.status as Status) && typeof v.count === 'string' && /^(0|[1-9]\d{0,18})$/.test(v.count)))
  );
}
async function companies(w: CoverageWindow, signal: AbortSignal): Promise<GroupCompany[]> {
  const v = await session.api.request<unknown>(props.endpoint, { method: 'POST', body: w, signal });
  if (!keys(v, 'window items') || !sameWindow(v.window, w) || !Array.isArray(v.items))
    throw new Error('子公司授权清单未能完整返回。');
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
      throw new Error('子公司授权清单无效。');
    seen.add(item.tenant_id);
    return { tenant_id: item.tenant_id, name: item.name };
  });
}
async function counts(company: GroupCompany, w: CoverageWindow, signal: AbortSignal): Promise<Counts> {
  const v = await session.api.request<unknown>(props.endpoint + '/' + encodeURIComponent(company.tenant_id), {
    method: 'POST',
    body: w,
    signal,
  });
  const counts: Counts = {};
  const valid =
    keys(v, ['window', ...props.metrics.map(m => m.key)].join(' ')) &&
    sameWindow(v.window, w) &&
    props.metrics.every(m => {
      const value = v[m.key];
      return validMetric(value, m.statuses) && (counts[m.key] = value);
    });
  if (!valid) throw new Error('返回的数量与本次统计时点或完整性不符。');
  return counts;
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
    if (!current.signal.aborted) error.value = cause instanceof Error ? cause.message : `${props.title}暂不可用。`;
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
  <details v-if="allowed" class="panel group-statistic" @toggle="toggle">
    <summary>{{ title }}</summary>
    <div v-if="opened" class="statistic-body">
      <div class="table-toolbar">
        <h2>
          {{ heading }}
          <PageHelp :title="title"
            ><p><slot /></p
          ></PageHelp>
        </h2>
        <AButton :loading="busy" @click="load()">核对全部</AButton>
      </div>
      <p class="muted">
        统计时点 <time :datetime="window.end">{{ formatTime(window.end) }}</time>
      </p>
      <p v-if="busy" role="status">正在核对{{ heading }}。</p>
      <a-alert v-else-if="error" type="error" :message="error" show-icon />
      <p v-else-if="!rows.length" class="muted">该时点没有已授权{{ subject }}的子公司。</p>
      <template v-else>
        <ul class="statistic-totals" :aria-label="heading + '合计'" aria-live="polite">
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
            <template v-else-if="metrics.some(m => m.key === column.key)">
              <span v-if="record.counts">{{ label(record.counts[column.key]!) }}</span>
              <span v-else :title="record.error">{{ record.error ? '暂不可用' : '待核对' }}</span>
            </template>
          </template>
        </ListTable>
      </template>
    </div>
  </details>
</template>

<style scoped>
.group-statistic {
  padding: var(--panel-inset);
  margin-block: var(--section-gap);
}
summary {
  cursor: pointer;
  font-weight: 600;
}
.statistic-body {
  margin-block-start: var(--related-gap);
}
.statistic-totals {
  display: flex;
  flex-wrap: wrap;
  gap: var(--related-gap);
  padding: 0;
  list-style: none;
}
.statistic-totals small {
  color: var(--muted);
}
</style>
