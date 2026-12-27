<script setup lang="ts">
import { computed, onScopeDispose, ref, shallowRef, watch } from 'vue';
import { Button as AButton } from 'ant-design-vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import PageHelp from '@starbeacon/shared/components/PageHelp.vue';
import { tablePagination } from '@starbeacon/shared/pagination.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';
import { session } from '../../session';
import { instant } from './assetImpact';
import { keys, type CoverageWindow } from './coverage';
import { readGroupContributions, type Contribution, type GroupCompany } from './groupContributions';
import { isDateText } from '@starbeacon/shared/utils/validate.ts';

interface Source extends GroupCompany {
  window: CoverageWindow;
}
interface Counts {
  confirmed: string;
  pending: string;
  without_evidence: string;
}
const props = defineProps<{ window: CoverageWindow }>();
const rows = shallowRef<Contribution<Source, Counts>[]>([]);
const opened = ref(false),
  busy = ref(false),
  error = ref('');
let controller: AbortController | undefined;
const path = '/overview/group-asset-impact';
const metrics = [
  { title: '已核实受影响', key: 'confirmed' },
  { title: '仅关联告警', key: 'pending' },
  { title: '缺少证据', key: 'without_evidence' },
] as const;
const columns = [
  { title: '子公司编号', dataIndex: 'tenant_id', ellipsis: true, className: 'technical' },
  { title: '子公司名称', dataIndex: 'name', ellipsis: true },
  { title: '实际统计期间', key: 'window', width: 166 },
  ...metrics.map(m => ({ ...m, width: 96 })),
  { title: '操作', key: 'check', width: 64 },
];
const totals = computed(() => {
  const sum = { confirmed: 0n, pending: 0n, without_evidence: 0n };
  let checked = 0;
  for (const row of rows.value) {
    if (!row.counts) continue;
    checked++;
    for (const m of metrics) sum[m.key] += BigInt(row.counts[m.key]);
  }
  return { sum, checked, partial: rows.value.some(row => instant(row.window.start) > instant(props.window.start)) };
});
function validWindow(value: unknown): value is CoverageWindow {
  return (
    keys(value, 'start end') &&
    isDateText(value.start) &&
    isDateText(value.end) &&
    instant(value.start) < instant(value.end)
  );
}
function sameWindow(a: CoverageWindow, b: CoverageWindow) {
  return instant(a.start) === instant(b.start) && instant(a.end) === instant(b.end);
}
async function sources(period: CoverageWindow, signal: AbortSignal): Promise<Source[]> {
  const v = await session.api.request<unknown>(path, { method: 'POST', body: period, signal });
  if (!keys(v, 'window items') || !validWindow(v.window) || !sameWindow(v.window, period) || !Array.isArray(v.items))
    throw new Error('子公司关键资产授权清单未能完整返回。');
  const seen = new Set<string>();
  return v.items.map(item => {
    if (
      !keys(item, 'tenant_id name window') ||
      typeof item.tenant_id !== 'string' ||
      !item.tenant_id ||
      seen.has(item.tenant_id) ||
      typeof item.name !== 'string' ||
      !item.name ||
      !validWindow(item.window) ||
      instant(item.window.start) < instant(period.start) ||
      instant(item.window.end) !== instant(period.end)
    )
      throw new Error('子公司关键资产授权期间与查询不符。');
    seen.add(item.tenant_id);
    return { tenant_id: item.tenant_id, name: item.name, window: item.window };
  });
}
const countString = (v: unknown): v is string => typeof v === 'string' && /^(0|[1-9]\d{0,18})$/.test(v);
async function counts(row: Source, period: CoverageWindow, signal: AbortSignal): Promise<Counts> {
  const v = await session.api.request<unknown>(path + '/' + encodeURIComponent(row.tenant_id), {
    method: 'POST',
    body: period,
    signal,
  });
  if (
    !keys(v, 'window confirmed pending without_evidence') ||
    !validWindow(v.window) ||
    !sameWindow(v.window, row.window) ||
    !countString(v.confirmed) ||
    !countString(v.pending) ||
    !countString(v.without_evidence)
  )
    throw new Error('关键资产计数与本次授权期间不符。');
  return { confirmed: v.confirmed, pending: v.pending, without_evidence: v.without_evidence };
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
  const period = { ...props.window };
  if (!validWindow(period)) {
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
      () => sources(period, signal),
      row => counts(row, period, signal),
      previous,
      only,
      (left, right) => sameWindow(left.window, right.window),
    );
    if (!signal.aborted) rows.value = result;
  } catch (cause) {
    if (!current.signal.aborted) error.value = cause instanceof Error ? cause.message : '集团关键资产统计暂不可用。';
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
    () => props.window.start,
    () => props.window.end,
    () => session.current.value?.tenant_id,
    () => session.current.value?.id,
    () => session.current.value?.role,
    () => session.current.value?.access,
  ],
  () => {
    clear();
    if (opened.value && session.current.value) void load();
  },
  { flush: 'sync' },
);
onScopeDispose(clear);
</script>

<template>
  <details class="panel group-impact" @toggle="toggle">
    <summary>集团授权关键资产影响</summary>
    <div v-if="opened" class="impact-body">
      <div class="table-toolbar">
        <h2>
          子公司关键资产影响
          <PageHelp title="集团关键资产影响"
            ><p>各公司按实际授权期间和本公司资产编号去重。仅关联告警的资产尚缺独立影响依据。</p></PageHelp
          >
        </h2>
        <AButton :loading="busy" @click="load()">核对全部</AButton>
      </div>
      <p class="muted">查询期间 {{ formatTime(window.start) }} 至 {{ formatTime(window.end) }}</p>
      <p v-if="busy" role="status">正在核对子公司关键资产影响。</p>
      <a-alert v-else-if="error" type="error" :message="error" show-icon />
      <p v-else-if="!rows.length" class="muted">所选期间没有可共享关键资产影响的子公司。</p>
      <template v-else>
        <p v-if="totals.checked" aria-live="polite">
          <strong>{{ totals.checked === rows.length ? '合计' : '已观测' }}</strong>
          <span v-if="totals.partial">（含部分期间）</span>
          <span v-for="m in metrics" :key="m.key"> · {{ m.title }} {{ formatNumber(totals.sum[m.key]) }}</span>
          · 已核对 {{ totals.checked }}／{{ rows.length }} 家
        </p>
        <p v-else role="status">尚未取得可核对的关键资产数量。</p>
        <ListTable
          :columns="columns"
          :data-source="rows"
          row-key="tenant_id"
          :pagination="tablePagination()"
          :scroll="{ x: 738 }"
        >
          <template #bodyCell="{ column, record }">
            <div v-if="column.key === 'window'" class="impact-period">
              <time :datetime="record.window.start" :title="formatTime(record.window.start, { fraction: 'source' })">{{
                formatTime(record.window.start)
              }}</time>
              <span
                >至
                <time :datetime="record.window.end" :title="formatTime(record.window.end, { fraction: 'source' })">{{
                  formatTime(record.window.end)
                }}</time></span
              >
            </div>
            <AButton
              v-else-if="column.key === 'check'"
              type="link"
              size="small"
              :aria-label="'核对' + record.name"
              @click="load(record.tenant_id)"
              >核对</AButton
            >
            <template
              v-else-if="column.key === 'confirmed' || column.key === 'pending' || column.key === 'without_evidence'"
            >
              <span v-if="record.counts">{{ formatNumber(BigInt(record.counts[column.key])) }}</span>
              <span v-else :title="record.error">{{ record.error ? '暂不可用' : '待核对' }}</span>
            </template>
          </template>
        </ListTable>
      </template>
    </div>
  </details>
</template>

<style scoped>
.group-impact {
  padding: var(--panel-inset);
  margin-block: var(--section-gap);
}
summary {
  cursor: pointer;
  font-weight: 600;
}
.impact-body {
  margin-block-start: var(--related-gap);
}
.impact-period {
  display: grid;
  white-space: nowrap;
}
</style>
