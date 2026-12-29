<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref, shallowRef, watch } from 'vue';
import { Button as AButton, Input as AInput, Modal as AModal, Select as ASelect } from 'ant-design-vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import PageHelp from '@starbeacon/shared/components/PageHelp.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { tablePagination } from '@starbeacon/shared/pagination.ts';
import { statusTerms } from '@starbeacon/shared/terms.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { session } from '../../session';

const labels = { active: '已生效', expired: '已过期', revoked: '已撤销', disabled: '停用' } as const;
interface Grant {
  recipient_id: string;
  name: string;
  expires_at: string;
  revision: number;
  effective_from?: string;
  state: keyof typeof labels;
}
const metrics = {
  assets: { label: '登记资产数', path: '/governance/group-asset-grants' },
  risk: { label: '风险汇总', path: '/governance/group-risk-grants' },
  impact: { label: '关键资产影响', path: '/governance/group-asset-impact-grants' },
  alerts: { label: '告警汇总', path: '/governance/group-alert-grants' },
  operations: { label: '运营汇总', path: '/governance/group-operations-grants' },
};
const metric = ref<keyof typeof metrics>('assets');
const hasStart = computed(() => metric.value !== 'assets');
const endpoint = computed(() => metrics[metric.value].path);
const options = Object.entries(metrics).map(([value, { label }]) => ({ value, label }));
const columns = computed(() => [
  { title: '集团租户编号', dataIndex: 'recipient_id', ellipsis: true, className: 'technical' },
  { title: '集团名称', dataIndex: 'name', ellipsis: true },
  ...(hasStart.value ? [{ title: '共享起点', key: 'effective', width: 164 }] : []),
  { title: '截止时间', key: 'expires', width: 164 },
  { title: '状态', key: 'state', width: 78 },
  { title: '操作', key: 'actions', width: 105 },
]);
const grants = shallowRef<Grant[]>([]);
const loading = ref(true),
  busy = ref(false),
  error = ref(''),
  saveError = ref('');
const mode = ref<'grant' | 'revoke'>();
const selected = shallowRef<Grant>();
const recipient = ref(''),
  expires = ref('');
const canSave = computed(
  () => !!recipient.value.trim() && (mode.value === 'revoke' || Date.parse(expires.value) > Date.now()),
);
let reader: AbortController | undefined;
let writer: AbortController | undefined;

function valid(v: unknown): v is Grant {
  if (!v || typeof v !== 'object') return false;
  const row = v as Partial<Grant>;
  return (
    typeof row.recipient_id === 'string' &&
    !!row.recipient_id &&
    typeof row.name === 'string' &&
    typeof row.expires_at === 'string' &&
    Number.isFinite(Date.parse(row.expires_at)) &&
    (!hasStart.value || (typeof row.effective_from === 'string' && Number.isFinite(Date.parse(row.effective_from)))) &&
    typeof row.revision === 'number' &&
    Number.isSafeInteger(row.revision) &&
    row.revision > 0 &&
    typeof row.state === 'string' &&
    Object.hasOwn(labels, row.state)
  );
}
async function load() {
  reader?.abort();
  const current = new AbortController();
  reader = current;
  loading.value = true;
  error.value = '';
  try {
    const response = await session.api.request<{ items: unknown }>(endpoint.value, { signal: current.signal });
    if (current.signal.aborted) return;
    if (!Array.isArray(response.items) || !response.items.every(valid)) throw new Error('集团授权清单未能完整返回。');
    grants.value = response.items;
  } catch (cause) {
    if (!current.signal.aborted) error.value = cause instanceof Error ? cause.message : '无法读取集团授权。';
  } finally {
    if (reader === current) loading.value = false;
  }
}
function edit(action: 'grant' | 'revoke', row?: Grant) {
  selected.value = row;
  recipient.value = row?.recipient_id ?? '';
  expires.value = '';
  saveError.value = '';
  mode.value = action;
}
async function save() {
  const action = mode.value;
  if (!action || busy.value || !canSave.value) return;
  const id = recipient.value.trim();
  const current = new AbortController();
  writer = current;
  busy.value = true;
  saveError.value = '';
  try {
    const saved = await session.api.request<unknown>(endpoint.value, {
      method: 'POST',
      signal: current.signal,
      body: {
        recipient_id: id,
        expected_revision: selected.value?.revision ?? 0,
        action,
        ...(action === 'grant' ? { expires_at: new Date(expires.value).toISOString() } : {}),
      },
    });
    if (current.signal.aborted) return;
    if (!valid(saved) || saved.recipient_id !== id) throw new Error('授权结果未能完整返回，请刷新核对。');
    grants.value = [...grants.value.filter(g => g.recipient_id !== id), saved].sort((a, b) =>
      a.recipient_id.localeCompare(b.recipient_id),
    );
    mode.value = undefined;
  } catch (cause) {
    if (!current.signal.aborted) saveError.value = cause instanceof Error ? cause.message : '未能保存集团授权。';
  } finally {
    if (writer === current) busy.value = false;
  }
}
watch(
  metric,
  () => {
    writer?.abort();
    mode.value = undefined;
    selected.value = undefined;
    grants.value = [];
    void load();
  },
  { flush: 'sync' },
);
onMounted(load);
onScopeDispose(() => {
  reader?.abort();
  writer?.abort();
});
</script>

<template>
  <section class="panel table-panel" aria-label="集团授权">
    <div class="table-toolbar">
      <h2>
        集团授权
        <PageHelp title="集团授权">
          <template v-if="hasStart"
            ><p v-if="metric === 'risk'">
              集团可查看本公司普通观测者在同一时点看到的待处理高风险数和证据不足数。事件调查留在本公司。
            </p>
            <p v-else-if="metric === 'operations'">
              集团观测人员可核对逾期调查任务、采集异常和历史状态待核实的数量。一次撤销对三项同时生效，明细留在本公司。
            </p>
            <p v-else>
              集团可查看授权期间已核实受影响、仅关联告警和缺少证据的关键资产数。资产名称、IP 和证据留在本公司。
            </p>
            <p>首次授权从生效时点开始。到期前续期保留原起点，撤销或到期后重签采用新的共享起点。</p></template
          >
          <template v-else
            ><p>集团可在总览和报告中查看本公司的登记资产数。各子公司按自己的资产编号计数。</p>
            <p>到期前续期，旧报告保留原先的数量。撤销或到期后重签，本公司的数据从下一份报告开始共享。</p></template
          >
        </PageHelp>
      </h2>
      <div class="filter-actions">
        <label for="group-grant-metric">共享指标</label>
        <ASelect id="group-grant-metric" v-model:value="metric" :disabled="busy" :options="options" />
        <AButton :loading="loading" @click="load">刷新</AButton>
        <AButton type="primary" :disabled="loading || !!error" @click="edit('grant')">新增授权</AButton>
      </div>
    </div>
    <StatePanel :loading="loading" :error="error" :empty="!grants.length" description="暂无集团授权。" @retry="load">
      <ListTable
        row-key="recipient_id"
        :data-source="grants"
        :columns="columns"
        :pagination="tablePagination()"
        :scroll="hasStart ? { x: 736 } : undefined"
      >
        <template #bodyCell="{ column, record }">
          <template v-if="column.key === 'effective'">{{ formatTime(record.effective_from) }}</template>
          <template v-else-if="column.key === 'expires'">{{ formatTime(record.expires_at) }}</template>
          <StatusTag
            v-else-if="column.key === 'state'"
            :value="labels[record.state]"
            :tone="statusTerms[labels[record.state]]"
          />
          <template v-else-if="column.key === 'actions'">
            <AButton type="link" size="small" @click="edit('grant', record)">授权</AButton>
            <AButton v-if="record.state === 'active'" type="link" size="small" @click="edit('revoke', record)"
              >撤销</AButton
            >
          </template>
        </template>
      </ListTable>
    </StatePanel>
    <AModal
      :open="!!mode"
      :title="mode === 'revoke' ? '撤销集团授权' : '授权共享' + metrics[metric].label"
      :confirm-loading="busy"
      :ok-button-props="{ disabled: !canSave }"
      :cancel-button-props="{ disabled: busy }"
      :closable="!busy"
      :mask-closable="!busy"
      @ok="save"
      @cancel="!busy && (mode = undefined)"
    >
      <p v-if="mode === 'revoke'">撤销后，{{ selected?.name }} 将无法再查询本公司的{{ metrics[metric].label }}。</p>
      <div v-else class="grant-form">
        <label class="required">集团租户编号<AInput v-model:value="recipient" :disabled="!!selected" /></label>
        <label class="required">授权截止时间（本地时间）<AInput v-model:value="expires" type="datetime-local" /></label>
      </div>
      <a-alert v-if="saveError" type="error" :message="saveError" show-icon />
    </AModal>
  </section>
</template>

<style scoped>
.grant-form,
.grant-form label {
  display: grid;
  gap: var(--related-gap);
}
.grant-form {
  margin-block: var(--section-gap);
}
</style>
