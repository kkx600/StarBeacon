<script setup lang="ts">
import { computed, onScopeDispose, ref, shallowRef, watch } from 'vue';
import { Button as AButton, Input as AInput } from 'ant-design-vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import PageHelp from '@starbeacon/shared/components/PageHelp.vue';
import { tablePagination } from '@starbeacon/shared/pagination.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';
import { session } from '../../session';

interface Company {
  tenant_id: string;
  name: string;
}
interface Counts {
  as_of: string;
  high: string;
  uncertain: string;
  history_incomplete: boolean;
  counts_complete?: boolean;
}
interface Row extends Company {
  counts?: Counts;
  error?: string;
}
const props = defineProps<{ asOf: string }>();
const opened = ref(false),
  date = ref(''),
  busy = ref(false),
  error = ref('');
const rows = shallowRef<Row[]>([]);
let controller: AbortController | undefined;
const asOf = computed(() =>
  date.value ? (Number.isFinite(Date.parse(date.value)) ? new Date(date.value).toISOString() : '') : props.asOf,
);
const columns = [
  { title: '子公司编号', dataIndex: 'tenant_id', ellipsis: true, className: 'technical' },
  { title: '子公司名称', dataIndex: 'name', ellipsis: true },
  { title: '待处理高风险', key: 'high', width: 112 },
  { title: '证据不足', key: 'uncertain', width: 102 },
  { title: '操作', key: 'check', width: 80 },
];
const complete = (counts: Counts) => counts.counts_complete === true && !counts.history_incomplete;
const totals = computed(() => {
  let high = 0n,
    uncertain = 0n,
    checked = 0,
    partial = false;
  for (const row of rows.value)
    if (row.counts) {
      high += BigInt(row.counts.high);
      uncertain += BigInt(row.counts.uncertain);
      checked++;
      partial ||= !complete(row.counts);
    }
  return {
    high: formatNumber(high),
    uncertain: formatNumber(uncertain),
    checked,
    partial: partial || checked < rows.value.length,
  };
});
const base = '/overview/group-risk';
function clear() {
  controller?.abort();
  rows.value = [];
  error.value = '';
  busy.value = false;
}
function sameTime(v: unknown, expected: string) {
  return typeof v === 'string' && Date.parse(v) === Date.parse(expected);
}
async function sources(at: string, signal: AbortSignal) {
  const res = await session.api.request<{ as_of: string; items: Company[] }>(base, {
    method: 'POST',
    body: { as_of: at },
    signal,
  });
  if (
    !res ||
    !sameTime(res.as_of, at) ||
    !Array.isArray(res.items) ||
    !res.items.every(
      r => r && typeof r.tenant_id === 'string' && !!r.tenant_id && typeof r.name === 'string' && !!r.name,
    ) ||
    new Set(res.items.map(r => r.tenant_id)).size !== res.items.length
  )
    throw new Error('子公司风险授权清单未能完整返回。');
  return res.items;
}
async function read(row: Row, at: string, signal: AbortSignal) {
  try {
    const v = await session.api.request<Counts>(base + '/' + encodeURIComponent(row.tenant_id), {
      method: 'POST',
      body: { as_of: at },
      signal,
    });
    const count = (n: unknown) => typeof n === 'string' && /^(0|[1-9]\d{0,18})$/.test(n);
    if (
      !v ||
      !sameTime(v.as_of, at) ||
      !count(v.high) ||
      !count(v.uncertain) ||
      typeof v.history_incomplete !== 'boolean' ||
      (v.counts_complete !== undefined && typeof v.counts_complete !== 'boolean')
    )
      throw new Error('风险计数未能完整返回。');
    row.counts = v;
  } catch (cause) {
    if (!signal.aborted) row.error = cause instanceof Error ? cause.message : '统计暂不可用';
  }
}
async function load(only?: string) {
  controller?.abort();
  const current = new AbortController();
  controller = current;
  const at = asOf.value;
  const old = new Map(rows.value.map(r => [r.tenant_id, r]));
  rows.value = [];
  error.value = '';
  if (!at || Date.parse(at) > Date.now()) {
    busy.value = false;
    error.value = '请选择已发生的统计时点。';
    return;
  }
  busy.value = true;
  try {
    const signal = current.signal,
      list = await sources(at, signal);
    if (signal.aborted) return;
    const result: Row[] = list.map(c => (only && c.tenant_id !== only ? { ...old.get(c.tenant_id), ...c } : { ...c }));
    const work = result.filter(r => !only || r.tenant_id === only);
    // 分公司逐家出数，同一轮最多发起三个读取。读取结束后按仍生效的授权重新合计。
    const queue = work.values();
    async function run() {
      for (const row of queue) {
        if (signal.aborted) return;
        await read(row, at, signal);
      }
    }
    await Promise.all(Array.from({ length: Math.min(3, work.length) }, run));
    if (signal.aborted) return;
    const final = work.length ? await sources(at, signal) : list;
    if (signal.aborted) return;
    const byID = new Map(result.map(r => [r.tenant_id, r]));
    rows.value = final.map(c => ({ ...byID.get(c.tenant_id), ...c }));
  } catch (cause) {
    if (!current.signal.aborted) error.value = cause instanceof Error ? cause.message : '集团风险统计暂不可用。';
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
    asOf,
    () => session.current.value?.tenant_id,
    () => session.current.value?.id,
    () => session.current.value?.access,
    () => session.current.value?.role,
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
  <details class="panel group-risk" @toggle="toggle">
    <summary>集团授权风险汇总</summary>
    <div v-if="opened" class="group-risk-body">
      <div class="table-toolbar">
        <h2>
          子公司风险
          <PageHelp title="子公司风险"
            ><p>
              两项计数与子公司普通观测者的期末队列对账。案件历史或期末前 24
              小时告警来源未核齐时显示已观测数量。可逐家重新核对。
            </p></PageHelp
          >
        </h2>
        <div class="filter-actions">
          <label>统计时点 <AInput v-model:value="date" type="datetime-local" aria-label="集团风险统计时点" /></label
          ><AButton :loading="busy" @click="load()">核对全部</AButton>
        </div>
      </div>
      <p class="muted" v-if="asOf">统计时间 {{ formatTime(asOf) }}</p>
      <p v-if="busy" role="status">正在核对子公司风险。</p>
      <a-alert v-else-if="error" type="error" :message="error" show-icon />
      <p v-else-if="!rows.length" class="muted">所选时点没有可共享风险汇总的子公司。</p>
      <template v-else>
        <p v-if="totals.checked" aria-live="polite">
          <strong>{{ totals.partial ? '已观测' : '合计' }}</strong> · 待处理高风险 {{ totals.high }} · 证据不足
          {{ totals.uncertain }} · 已核对 {{ totals.checked }}／{{ rows.length }} 家
        </p>
        <p v-else role="status">尚未取得可核对的风险计数。</p>
        <ListTable :columns="columns" :data-source="rows" row-key="tenant_id" :pagination="tablePagination()">
          <template #bodyCell="{ column, record }">
            <template v-if="column.key === 'high' || column.key === 'uncertain'"
              ><span v-if="record.counts"
                >{{ complete(record.counts) ? '' : '已观测 '
                }}{{ formatNumber(BigInt(record.counts[column.key])) }}</span
              ><span v-else :title="record.error">{{ record.error ? '暂不可用' : '待核对' }}</span></template
            >
            <AButton
              v-else-if="column.key === 'check'"
              type="link"
              size="small"
              :aria-label="'核对' + record.name"
              @click="load(record.tenant_id)"
              >核对</AButton
            >
          </template>
        </ListTable>
      </template>
    </div>
  </details>
</template>
<style scoped>
.group-risk {
  padding: var(--panel-inset);
  margin-block: var(--section-gap);
}
summary {
  cursor: pointer;
  font-weight: 600;
}
.group-risk-body {
  margin-block-start: var(--related-gap);
}
.filter-actions label {
  display: flex;
  align-items: center;
  gap: var(--related-gap);
  white-space: nowrap;
}
</style>
