<script setup lang="ts">
import { computed, onScopeDispose, shallowRef, watch } from 'vue';
import { Alert, Button, Checkbox, Modal, type TableColumnType } from 'ant-design-vue';
import { RouterLink } from 'vue-router';
import { useCursorPageSize } from '@starbeacon/shared/composables/useCursorPageSize.ts';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { formatTime } from '@starbeacon/shared/types.ts';
import { session } from '../../session';
import {
  readEmergency,
  resumeEmergency,
  revocationStates,
  stopEmergency,
  type EmergencyPage,
  type EmergencyRevocation,
} from './emergency';

const account = computed(() => {
  const user = session.current.value;
  return user?.role === 'admin' ? user.tenant_id + '/' + user.id : '';
});
const page = shallowRef<EmergencyPage>();
const cursors = shallowRef(['']);
const loading = shallowRef(false);
const loadError = shallowRef('');
const saving = shallowRef(false);
const saveError = shallowRef('');
const choice = shallowRef<'stop' | 'resume'>();
const revoke = shallowRef(false);
const stopKey = shallowRef('');
const { pageSize, changePageSize } = useCursorPageSize(cursors, loading, reload);
let reader: AbortController | undefined;
let writer: AbortController | undefined;
const current = computed(() => page.value?.emergency);
const active = computed(() => !!current.value && current.value.resumed_at === null);
const columns: TableColumnType<EmergencyRevocation>[] = [
  { key: 'original', title: '原任务编号', width: 168, ellipsis: true },
  { key: 'kind', title: '原动作', width: 96 },
  { key: 'until', title: '原租约截止', width: 148 },
  { key: 'state', title: '撤销结果', width: 116 },
  { key: 'proof', title: '回读时间', width: 148 },
];
const resultCodes: Record<string, string> = {
  receipt_missing: '原租约到期前未取得回执',
  original_task_unverified: '原签名任务无法核对',
  authorization_revoked: '原应急授权已撤回',
  device_changed: '设备绑定已变化',
  gateway_unavailable: '原网关未就绪',
  gateway_scope_changed: '原网关配置已变化',
  result_unknown: '未能核对原条目已解除',
};

async function reload() {
  if (!account.value) return;
  reader?.abort();
  const request = new AbortController();
  reader = request;
  loading.value = true;
  loadError.value = '';
  const cursor = cursors.value.at(-1) ?? '';
  try {
    const result = await readEmergency(cursor ? (current.value?.id ?? '') : '', cursor, pageSize.value, request.signal);
    if (!request.signal.aborted) page.value = result;
  } catch (error) {
    if (!request.signal.aborted) loadError.value = error instanceof Error ? error.message : '读取应急状态失败。';
  } finally {
    if (reader === request) loading.value = false;
  }
}
function first() {
  cursors.value = [''];
  void reload();
}
function next() {
  const cursor = page.value?.next_cursor;
  if (!cursor || loading.value) return;
  cursors.value = [...cursors.value, cursor];
  void reload();
}
function previous() {
  if (cursors.value.length === 1 || loading.value) return;
  cursors.value = cursors.value.slice(0, -1);
  void reload();
}
function open() {
  choice.value = active.value ? 'resume' : 'stop';
  stopKey.value = '';
  revoke.value = false;
  saveError.value = '';
}
async function confirm() {
  if (saving.value || !choice.value || !account.value) return;
  const request = new AbortController();
  writer = request;
  saving.value = true;
  saveError.value = '';
  try {
    if (choice.value === 'stop') {
      stopKey.value ||= crypto.randomUUID();
      await stopEmergency(revoke.value, stopKey.value, request.signal);
    } else if (current.value) {
      await resumeEmergency(current.value.id, request.signal);
    }
    if (!request.signal.aborted) {
      choice.value = undefined;
      first();
    }
  } catch (error) {
    if (!request.signal.aborted) saveError.value = error instanceof Error ? error.message : '提交结果待核对。';
  } finally {
    if (writer === request) saving.value = false;
  }
}
function reset() {
  reader?.abort();
  writer?.abort();
  page.value = undefined;
  choice.value = undefined;
  loading.value = false;
  saving.value = false;
}
watch(
  account,
  () => {
    reset();
    first();
  },
  { immediate: true },
);
onScopeDispose(reset);
</script>

<template>
  <section class="panel table-panel">
    <div class="table-toolbar">
      <h2>应急控制</h2>
      <div class="emergency-actions">
        <Button :disabled="loading || saving" @click="first">刷新</Button>
        <Button type="primary" :danger="!active" :disabled="!page || !!loadError || loading || saving" @click="open">
          {{ active ? '解除应急停止' : '应急停止' }}
        </Button>
      </div>
    </div>
    <StatePanel :loading="loading" :error="loadError" @retry="reload">
      <div class="panel-body emergency-summary">
        <span>应急停止</span>
        <StatusTag :value="active ? '已生效' : '未启用'" :tone="active ? 'danger' : 'neutral'" />
        <template v-if="current">
          <span class="muted">开始 {{ formatTime(current.started_at) }}</span>
          <span v-if="current.resumed_at" class="muted">解除 {{ formatTime(current.resumed_at) }}</span>
        </template>
      </div>
      <p v-if="!active" class="panel-body muted emergency-note">
        出现误封或异常处置时使用。启用后立即停止新的人工和自动设备处置，并可撤销仍在期限内的封禁。
      </p>
      <Alert
        v-if="active"
        type="warning"
        show-icon
        message="新的人工和自动设备处置已停止。解除后，待确认项按原时限处理。"
      />
      <StatePanel
        v-if="current?.revoke_active"
        :empty="!page?.items.length"
        title="没有待撤销的原租约"
        description="本次应急停止未发现仍在期限内的设备动作。"
      >
        <ListTable :columns="columns" :data-source="page?.items ?? []" row-key="original_task_id" :scroll="{ x: 676 }">
          <template #bodyCell="{ column, record: item }">
            <RouterLink
              v-if="column.key === 'original'"
              :to="{ path: '/sensors/tasks', query: { task: item.original_task_id } }"
            >
              {{ item.original_task_id }}
            </RouterLink>
            <template v-else-if="column.key === 'kind'">
              {{
                item.source_kind === 'gateway.block_flow'
                  ? '网关阻断'
                  : item.source_kind === 'response.isolate'
                    ? '主机隔离'
                    : '设备封禁'
              }}
            </template>
            <template v-else-if="column.key === 'until'">{{ formatTime(item.lease_until) }}</template>
            <StatusTag
              v-else-if="column.key === 'state'"
              :value="revocationStates[item.state].label"
              :tone="revocationStates[item.state].tone"
            />
            <RouterLink
              v-else-if="item.task_id"
              :to="{ path: '/sensors/tasks', query: { task: item.task_id } }"
              :title="resultCodes[item.code] ?? item.code"
              >{{ item.verified_at ? formatTime(item.verified_at) : '查看撤销任务' }}</RouterLink
            >
            <span v-else :title="resultCodes[item.code] ?? item.code">—</span>
          </template>
        </ListTable>
        <ListPager
          mode="cursor"
          :page="cursors.length"
          :page-size="pageSize"
          :count="page?.items.length ?? 0"
          :has-previous="cursors.length > 1"
          :has-next="!!page?.next_cursor"
          :disabled="loading"
          @next="next"
          @previous="previous"
          @update:page-size="changePageSize"
        />
      </StatePanel>
    </StatePanel>
    <Modal
      :open="!!choice"
      :title="choice === 'resume' ? '解除应急停止' : '应急停止'"
      :ok-text="choice === 'resume' ? '确认解除' : '确认停止'"
      :ok-button-props="{ danger: choice === 'stop' }"
      :confirm-loading="saving"
      :mask-closable="false"
      cancel-text="取消"
      @ok="confirm"
      @cancel="!saving && (choice = undefined)"
    >
      <Alert v-if="saveError" type="error" show-icon :message="saveError" />
      <template v-if="choice === 'stop'">
        <p>停止签发新的人工和自动设备处置任务。</p>
        <Checkbox v-model:checked="revoke" :disabled="saving || !!stopKey">同时撤销有效封禁和网关阻断并回读</Checkbox>
      </template>
      <p v-else>待确认项按原时限继续或过期。自动处置从新观测开始。</p>
    </Modal>
  </section>
</template>

<style scoped>
.emergency-actions,
.emergency-summary {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--related-gap);
}
</style>
