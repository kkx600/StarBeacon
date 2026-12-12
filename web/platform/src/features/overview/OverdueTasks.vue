<script setup lang="ts">
import { computed, onScopeDispose, ref, shallowRef, watch } from 'vue';
import { Table as ATable } from 'ant-design-vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import PriorityPanel from './PriorityPanel.vue';
import PageHelp from '@starbeacon/shared/components/PageHelp.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { defaultPageSize } from '@starbeacon/shared/pagination.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { session } from '../../session';
import { incidentTaskStatusTones, taskStatuses } from '../incidents/incidentTask';
import type { CoverageWindow } from './coverage';
import { canViewOverdueTasks, validOverdueTasks, type OverdueTasksPage } from './overdueTasks';

const props = defineProps<{ window: CoverageWindow; mode?: 'summary' | 'detail' }>();
const emit = defineEmits<{ toggle: [] }>();
const allowed = computed(() => canViewOverdueTasks(session.current.value));
const data = shallowRef<OverdueTasksPage>();
const expanded = ref(false),
  loading = ref(false),
  error = ref('');
let request: AbortController | undefined;
function reset() {
  request?.abort();
  expanded.value = false;
  data.value = undefined;
  loading.value = false;
  error.value = '';
}
onScopeDispose(reset);
async function load(page = 1, limit = defaultPageSize, snapshot = '', details = false) {
  const user = session.current.value;
  if (!user || !allowed.value) return;
  request?.abort();
  const active = new AbortController();
  request = active;
  const window = { ...props.window };
  loading.value = true;
  error.value = '';
  try {
    const result = await session.api.request<unknown>('/overview/overdue-tasks', {
      method: 'POST',
      body: { ...window, page, limit, ...(snapshot ? { snapshot } : {}) },
      signal: AbortSignal.any([active.signal, AbortSignal.timeout(30000)]),
    });
    if (active.signal.aborted) return;
    if (!validOverdueTasks(result, user.tenant_id, window, page, limit) || (snapshot && result.snapshot !== snapshot))
      throw new Error('逾期任务明细与统计范围不一致，请刷新');
    data.value = result;
    expanded.value = details;
  } catch (e) {
    if (!active.signal.aborted) {
      data.value = undefined;
      expanded.value = false;
      error.value = e instanceof Error ? e.message : '逾期任务统计暂不可用';
    }
  } finally {
    if (!active.signal.aborted) loading.value = false;
  }
}
function refresh() {
  reset();
  void load();
}
function show(page = 1, limit = data.value?.limit ?? defaultPageSize) {
  if (data.value) void load(page, limit, data.value.snapshot, true);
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

const columns = [
  { title: '编号', dataIndex: 'id', ellipsis: true },
  { title: '任务名称', dataIndex: 'title', ellipsis: true },
  { title: '状态', key: 'status', width: 86 },
  { title: '负责人', key: 'assignee', ellipsis: true },
  { title: '截止时间', key: 'due', width: 176 },
  { title: '事件', key: 'incident', width: 100 },
];
function togglePanel() {
  if (props.mode === 'summary' && data.value && data.value.total && !expanded.value && !loading.value) show();
  emit('toggle');
}
</script>
<template>
  <PriorityPanel
    v-if="allowed"
    title="逾期调查任务"
    warning
    :mode="mode"
    :loading="loading"
    :error="error"
    :value="data?.total"
    note="项待处理"
    @toggle="togglePanel"
  >
    <section class="panel section-gap" aria-label="逾期调查任务">
      <div class="panel-header">
        <h2>
          逾期调查任务
          <PageHelp title="逾期任务口径"
            ><p>按期末的任务修订统计已过截止时间、仍待处理或处理中的任务，包含上期遗留。</p></PageHelp
          >
        </h2>
      </div>
      <StatePanel :loading="loading && !data" :empty="false" :error="error" @retry="refresh">
        <div v-if="data" class="overdue-content">
          <div class="filter-actions">
            <strong>期末逾期 {{ data.total }} 项</strong>
            <a-button
              v-if="data.total"
              :disabled="loading"
              :aria-expanded="expanded"
              @click="expanded ? (expanded = false) : show()"
            >
              {{ expanded ? '收起明细' : '查看逾期任务' }}
            </a-button>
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
                  <StatusTag
                    v-if="column.key === 'status'"
                    :value="taskStatuses[record.status as keyof typeof taskStatuses]"
                    :tone="incidentTaskStatusTones[record.status as keyof typeof taskStatuses]"
                  />
                  <template v-else-if="column.key === 'assignee'">{{ record.assignee_name || '未分派' }}</template>
                  <template v-else-if="column.key === 'due'">{{ formatTime(record.due_at) }}</template>
                  <router-link
                    v-else-if="column.key === 'incident'"
                    :to="{ path: '/incidents', query: { incident_id: record.incident_id } }"
                    >查看事件</router-link
                  >
                </template>
              </a-table>
            </div>
            <ListPager
              :page="data.page"
              :page-size="data.limit"
              :total="data.total"
              :disabled="loading"
              @change="show"
            />
          </template>
        </div>
      </StatePanel>
    </section>
  </PriorityPanel>
</template>
<style scoped>
.overdue-content {
  display: grid;
  min-width: 0;
  gap: var(--related-gap);
  padding: var(--panel-inset);
}
</style>
