<script setup lang="ts">
import { computed, onScopeDispose, ref, shallowRef, watch } from 'vue';
import ListFilters from '@starbeacon/shared/components/ListFilters.vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { defaultPageSize } from '@starbeacon/shared/pagination.ts';
import { formatTime, modelJobStates, taskStates } from '@starbeacon/shared/types.ts';
import { session } from '../../session';
import { deliveryNames } from '../notifications/notifications';
import { actionNames } from './audits';

interface Step {
  kind: string;
  reference: string;
  request_id?: string;
  state: string;
  at: string;
}
interface Trace {
  reference: string;
  steps: Step[];
  truncated: boolean;
}
const traceID = ref('');
const result = shallowRef<Trace>();
const pending = shallowRef(false);
const error = shallowRef('');
const page = ref(1);
const pageSize = ref(defaultPageSize);
let controller: AbortController | undefined;
const rows = computed(() =>
  (result.value?.steps ?? []).slice((page.value - 1) * pageSize.value, page.value * pageSize.value),
);
const columns = [
  { title: '业务编号', dataIndex: 'reference', width: 150, className: 'technical', ellipsis: true },
  { title: '环节', key: 'kind', width: 106 },
  { title: '状态或操作', key: 'state', width: 173, ellipsis: true },
  { title: '请求编号', key: 'request', width: 126, className: 'technical', ellipsis: true },
  { title: '记录时间', key: 'time', width: 160 },
];
const kinds: Record<string, string> = {
  audit: '操作审计',
  analysis: '智能分析',
  triage: '告警研判',
  rules: '规则生成',
  plugin: '插件生成',
  connector: '探针任务',
  notification: '通知投递',
  ingress: '接入确认',
  index: '索引写入',
  search: '可检索',
  first_failure: '首次失败',
};
const states: Record<string, string> = {
  ...taskStates,
  ...modelJobStates,
  ...deliveryNames,
};
const rowKey = (row: Step) => `${row.kind}/${row.reference}/${row.at}/${row.request_id ?? ''}/${row.state}`;

function resetResult() {
  controller?.abort();
  result.value = undefined;
  pending.value = false;
  error.value = '';
}
watch(traceID, resetResult);
watch(
  () => session.current.value?.tenant_id,
  () => {
    traceID.value = '';
    resetResult();
  },
);
onScopeDispose(resetResult);

async function load() {
  resetResult();
  const id = traceID.value.trim();
  if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(id)) {
    error.value = '请输入有效的请求编号或业务编号。';
    return;
  }
  const request = new AbortController();
  controller = request;
  pending.value = true;
  page.value = 1;
  try {
    const value = await session.api.request<Trace>(`/platform/traces/${encodeURIComponent(id)}`, {
      signal: request.signal,
    });
    if (!request.signal.aborted) result.value = value;
  } catch (e) {
    if (!request.signal.aborted) error.value = e instanceof Error ? e.message : '业务追踪读取失败';
  } finally {
    if (controller === request) pending.value = false;
  }
}
</script>

<template>
  <section class="panel table-panel">
    <div class="table-toolbar"><h2>业务追踪</h2></div>
    <div class="panel-body">
      <a-form :model="{ traceID }" layout="horizontal" @finish="load">
        <ListFilters label="业务追踪筛选" :columns="2">
          <a-form-item label="请求或业务编号" html-for="operational-trace-id">
            <a-input id="operational-trace-id" v-model:value="traceID" :maxlength="64" />
          </a-form-item>
          <template #actions><a-button type="primary" html-type="submit" :loading="pending">查询</a-button></template>
        </ListFilters>
      </a-form>
    </div>
    <a-alert v-if="result?.truncated" type="info" show-icon message="已显示最近 100 项追踪记录。" />
    <StatePanel
      v-if="result || pending || error"
      :loading="pending"
      :error="error"
      :empty="!rows.length"
      description="没有匹配的追踪记录。"
      @retry="load"
    >
      <ListTable :columns="columns" :data-source="rows" :row-key="rowKey" :scroll="{ x: 715 }">
        <template #bodyCell="{ column, record }">
          <span v-if="column.key === 'kind'">{{ kinds[record.kind] }}</span>
          <span v-else-if="column.key === 'state'" :title="record.state">{{
            record.kind === 'audit' ? (actionNames[record.state] ?? record.state) : (states[record.state] ?? '—')
          }}</span>
          <span v-else-if="column.key === 'request'" :title="record.request_id">{{ record.request_id || '—' }}</span>
          <span v-else-if="column.key === 'time'">{{ formatTime(record.at) }}</span>
        </template>
      </ListTable>
      <ListPager v-model:page="page" v-model:page-size="pageSize" :total="result?.steps.length ?? 0" />
    </StatePanel>
  </section>
</template>
