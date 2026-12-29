<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref, shallowRef } from 'vue';
import { RouterLink } from 'vue-router';
import { Alert, Button, Input, Modal, type TableColumnType } from 'ant-design-vue';
import { formatTime } from '@starbeacon/shared/types.ts';
import { useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { session } from '../../session';
import { approverNames, readApprovers, type Approver } from './approvers';
import {
  canDecide,
  decideRequest,
  readRequests,
  requestStates,
  requestTarget,
  type RequestDecision,
  type ResponseRequest,
} from './responseRequests';

const emit = defineEmits<{ pending: [count: number] }>();
const feedback = useFeedback();
const items = shallowRef<ResponseRequest[]>([]);
const approvers = shallowRef<Approver[]>([]);
const loading = shallowRef(true);
const error = shallowRef('');
const selected = shallowRef<{ item: ResponseRequest; decision: RequestDecision }>();
const reason = ref('');
const saving = shallowRef(false);
const saveError = shallowRef('');
let reader: AbortController | undefined;
let writer: AbortController | undefined;
const actor = computed(() => session.current.value?.id);
const isAdmin = computed(() => session.current.value?.role === 'admin');
const columns: TableColumnType<ResponseRequest>[] = [
  { key: 'target', title: '处置', width: 190 },
  { key: 'reason', title: '操作依据', width: 220, ellipsis: true },
  { key: 'device', title: '执行采集器', width: 170 },
  { key: 'requester', title: '申请人', width: 170 },
  { key: 'progress', title: '审批', width: 240 },
  { key: 'state', title: '状态', width: 110 },
  { key: 'actions', title: '操作', width: 130, fixed: 'right' },
];
const titles: Record<RequestDecision, string> = { approve: '同意处置', reject: '驳回处置', withdraw: '撤回申请' };
const name = (value: string) => approverNames(value, approvers.value);

async function refresh() {
  reader?.abort();
  const request = new AbortController();
  reader = request;
  loading.value = true;
  error.value = '';
  try {
    const [rows, people] = await Promise.all([readRequests(request.signal), readApprovers(request.signal)]);
    if (request.signal.aborted) return;
    items.value = rows;
    approvers.value = people;
    emit('pending', rows.filter(row => row.state === 'pending').length);
  } catch (cause) {
    if (!request.signal.aborted) error.value = cause instanceof Error ? cause.message : '处置申请读取失败。';
  } finally {
    if (reader === request) loading.value = false;
  }
}
function open(item: ResponseRequest, decision: RequestDecision) {
  selected.value = { item, decision };
  reason.value = '';
  saveError.value = '';
}
async function submit() {
  const current = selected.value;
  if (!current || saving.value) return;
  const request = new AbortController();
  writer = request;
  saving.value = true;
  saveError.value = '';
  try {
    const result = await decideRequest(current.item, current.decision, reason.value.trim(), request.signal);
    if (request.signal.aborted) return;
    selected.value = undefined;
    feedback.success(
      result.state === 'issued'
        ? '审批已完成，设备任务已签发'
        : current.decision === 'approve'
          ? '已同意，等待下一级审批'
          : titles[current.decision] + '已登记',
    );
    await refresh();
  } catch (cause) {
    if (!request.signal.aborted) saveError.value = cause instanceof Error ? cause.message : '提交结果待核对，请刷新。';
  } finally {
    if (writer === request) saving.value = false;
  }
}
onMounted(refresh);
onScopeDispose(() => {
  reader?.abort();
  writer?.abort();
});
defineExpose({ refresh });
</script>

<template>
  <StatePanel
    :loading="loading && !items.length"
    :error="items.length ? '' : error"
    :empty="!items.length"
    title="没有处置申请"
    description="在“系统设置 > 自动处置”中开启人工处置审批后，人工下发的封禁和隔离会先在这里等待审批。"
    @retry="refresh"
  >
    <Alert v-if="error" type="warning" show-icon class="request-error" :message="error" />
    <ListTable :columns="columns" :data-source="items" row-key="id" :scroll="{ x: 1230 }">
      <template #bodyCell="{ column, record }">
        <template v-if="column.key === 'target'">
          <div class="technical">{{ requestTarget(record) }}</div>
          <small
            >{{ record.kind === 'response.block' ? '限时封禁' : '限时隔离主机' }} ·
            {{ record.intent.ttl_seconds }} 秒</small
          >
        </template>
        <template v-else-if="column.key === 'reason'">{{ record.intent.reason }}</template>
        <template v-else-if="column.key === 'device'">
          <div>{{ record.sensor_name || record.sensor_id }}</div>
          <small class="technical">{{ record.intent.connector_id }}</small>
        </template>
        <template v-else-if="column.key === 'requester'">
          <div>{{ name(record.created_by) }}</div>
          <small>{{ formatTime(record.created_at) }}</small>
        </template>
        <template v-else-if="column.key === 'progress'">
          <div v-for="(level, index) in record.approver_ids" :key="index">
            第 {{ index + 1 }} 级
            {{
              record.approvals[index]
                ? name(record.approvals[index].actor_id) + ' 已同意'
                : approverNames(level, approvers)
            }}
          </div>
          <small v-if="record.state === 'pending'">{{ formatTime(record.confirm_until) }} 前有效</small>
          <small v-else-if="record.note">{{ record.note }}</small>
        </template>
        <StatusTag
          v-else-if="column.key === 'state'"
          :value="requestStates[record.state].label"
          :tone="requestStates[record.state].tone"
        />
        <div v-else-if="column.key === 'actions'" class="table-row-actions">
          <template v-if="canDecide(record, actor)">
            <Button type="link" size="small" @click="open(record, 'approve')">同意</Button>
            <Button type="link" size="small" danger @click="open(record, 'reject')">驳回</Button>
          </template>
          <Button
            v-else-if="record.state === 'pending' && record.created_by === actor"
            type="link"
            size="small"
            @click="open(record, 'withdraw')"
            >撤回</Button
          >
          <RouterLink
            v-else-if="record.task_id && isAdmin"
            :to="{ path: '/response/actions', query: { task: record.task_id } }"
            >查看任务</RouterLink
          >
        </div>
      </template>
    </ListTable>
  </StatePanel>
  <Modal
    v-if="selected"
    open
    :title="titles[selected.decision]"
    :ok-text="titles[selected.decision]"
    cancel-text="返回"
    :confirm-loading="saving"
    :ok-button-props="{ disabled: selected.decision === 'reject' && !reason.trim() }"
    :closable="!saving"
    :mask-closable="!saving"
    @ok="submit"
    @cancel="!saving && (selected = undefined)"
  >
    <p>
      {{ selected.item.kind === 'response.block' ? '限时封禁' : '限时隔离主机' }}
      <span class="technical">{{ requestTarget(selected.item) }}</span>，{{ selected.item.intent.ttl_seconds }} 秒。
    </p>
    <p>{{ selected.item.intent.reason }}</p>
    <template v-if="selected.decision !== 'approve'">
      <label for="request-reason">{{ selected.decision === 'reject' ? '驳回原因' : '撤回原因（可选）' }}</label>
      <Input id="request-reason" v-model:value="reason" :maxlength="500" :disabled="saving" />
    </template>
    <Alert v-if="saveError" type="error" show-icon class="request-error" :message="saveError" />
  </Modal>
</template>

<style scoped>
.request-error {
  margin: var(--related-gap) 0;
}
</style>
