<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref, shallowRef } from 'vue';
import {
  Modal as AModal,
  Popconfirm as APopconfirm,
  Select as ASelect,
  InputPassword as AInputPassword,
  Descriptions as ADescriptions,
} from 'ant-design-vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { formatTime, taskStates, type Sensor } from '@starbeacon/shared/types.ts';
import { useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import { session } from '../../session';
import { pkiID } from './pki';

const ADescriptionsItem = ADescriptions.Item;

interface Operation {
  id: string;
  kind: 'migrate' | 'retire';
  target_tenant_id?: string;
  task_state?: string;
  task_id?: string;
  finished_at: string | null;
  grant_until?: string;
  migration_grant?: string;
  certificates_pending: number;
  drain?: { operation_id: string; observed_at: string; state: string };
}
const props = defineProps<{ sensor: Sensor }>();
const emit = defineEmits<{ close: []; changed: [] }>();
const feedback = useFeedback();
const operation = shallowRef<Operation | null>(null);
const kind = ref<'migrate' | 'retire'>('migrate');
const target = ref('');
const loaded = ref(false);
const pending = ref(false);
const error = ref('');
const path = `/sensors/${encodeURIComponent(props.sensor.id)}/lifecycle`;
const retry = computed(() => ['failed', 'unknown', 'expired', 'cancelled'].includes(operation.value?.task_state ?? ''));
const validTarget = computed(
  () =>
    kind.value === 'retire' || (pkiID(target.value.trim()) && target.value.trim() !== session.current.value?.tenant_id),
);
const drained = computed(
  () =>
    operation.value?.task_state === 'succeeded' &&
    operation.value.drain?.operation_id === operation.value.id &&
    operation.value.drain.state === 'drained',
);
const drainStages: Record<string, string> = {
  settling_inputs: '正在停止采集入口',
  pending_source: '正在读取原租户待传日志',
  pending_upload: '正在补传原租户数据',
  pending_release: '待核对动作撤销回执',
  drained: '已完成排空',
};
let controller: AbortController | undefined;
onScopeDispose(() => controller?.abort());
async function request(action: 'load' | 'begin' | 'finish') {
  if (pending.value) return;
  controller = new AbortController();
  const active = controller;
  pending.value = true;
  error.value = '';
  try {
    if (action === 'load') {
      const result = await session.api.request<{ operation: Operation | null }>(path, { signal: active.signal });
      if (active.signal.aborted) return;
      const previous = operation.value;
      operation.value = result.operation;
      if (previous?.id === result.operation?.id && previous?.migration_grant && result.operation) {
        operation.value = { ...result.operation, migration_grant: previous.migration_grant };
      }
      loaded.value = true;
      return;
    }
    const current = operation.value;
    if ((action === 'begin' && !current && !validTarget.value) || (action === 'finish' && !current)) return;
    const body =
      action === 'begin'
        ? {
            kind: current?.kind ?? kind.value,
            target_tenant_id: current?.target_tenant_id ?? (kind.value === 'migrate' ? target.value.trim() : ''),
          }
        : {};
    const result = await session.api.request<Operation>(action === 'finish' ? `${path}/${current!.id}/finish` : path, {
      method: 'POST',
      body,
      signal: active.signal,
    });
    if (!active.signal.aborted) {
      operation.value = result;
      emit('changed');
    }
  } catch (e) {
    if (!active.signal.aborted) error.value = e instanceof Error ? e.message : '探针迁移与退役状态读取失败';
  } finally {
    if (controller === active) pending.value = false;
  }
}
async function copyGrant() {
  const value = operation.value?.migration_grant;
  if (!value) return;
  try {
    await navigator.clipboard.writeText(value);
    feedback.success('迁移凭据已复制');
  } catch {
    error.value = '复制失败，可展开迁移凭据后手动复制。';
  }
}
onMounted(() => void request('load'));
</script>

<template>
  <AModal
    open
    title="迁移与退役"
    :width="690"
    :footer="null"
    :mask-closable="false"
    :closable="!pending"
    :keyboard="!pending"
    @cancel="emit('close')"
  >
    <p class="page-description">
      {{ sensor.name }} · <span class="technical">{{ sensor.id }}</span>
    </p>
    <a-alert v-if="loaded && error" type="error" show-icon :message="error" class="section-gap" />
    <StatePanel v-if="!loaded" :loading="pending" :error="error" @retry="request('load')" />
    <template v-else-if="!operation">
      <a-alert
        type="info"
        show-icon
        message="准备排空将停止当前探针的新采集。待传数据补传给本租户，历史证据继续保留。"
        class="section-gap"
      />
      <a-form layout="vertical" :disabled="pending">
        <a-form-item label="操作" html-for="probe-lifecycle-kind">
          <ASelect
            id="probe-lifecycle-kind"
            v-model:value="kind"
            :options="[
              { value: 'migrate', label: '跨租户迁移' },
              { value: 'retire', label: '退役' },
            ]"
          />
        </a-form-item>
        <a-form-item v-if="kind === 'migrate'" label="目标租户编号" html-for="probe-lifecycle-target" required>
          <a-input id="probe-lifecycle-target" v-model:value="target" :maxlength="64" />
          <small class="field-hint">目标租户以新身份接收网卡、流量过滤器和采集参数。</small>
        </a-form-item>
      </a-form>
    </template>
    <template v-else>
      <a-descriptions size="small" bordered :column="1" class="section-gap">
        <a-descriptions-item label="操作编号"
          ><span class="technical">{{ operation.id }}</span></a-descriptions-item
        >
        <a-descriptions-item label="操作">{{
          operation.kind === 'migrate' ? '跨租户迁移' : '退役'
        }}</a-descriptions-item>
        <a-descriptions-item v-if="operation.target_tenant_id" label="目标租户编号">{{
          operation.target_tenant_id
        }}</a-descriptions-item>
        <a-descriptions-item label="任务状态">{{
          taskStates[operation.task_state ?? ''] ?? '无数据'
        }}</a-descriptions-item>
        <a-descriptions-item v-if="!operation.finished_at" label="探针回读">
          {{ drainStages[operation.drain?.state ?? ''] ?? '待回读' }} · {{ formatTime(operation.drain?.observed_at) }}
        </a-descriptions-item>
        <a-descriptions-item v-if="operation.finished_at" label="原身份停用时间">{{
          formatTime(operation.finished_at)
        }}</a-descriptions-item>
        <a-descriptions-item v-if="operation.finished_at" label="CA 吊销待核对"
          >{{ operation.certificates_pending }} 张</a-descriptions-item
        >
      </a-descriptions>
      <template v-if="operation.migration_grant">
        <label for="probe-migration-grant">一次性迁移凭据</label>
        <AInputPassword
          id="probe-migration-grant"
          :value="operation.migration_grant"
          readonly
          autocomplete="off"
          class="section-gap"
        />
        <p class="field-hint">
          有效期至 {{ formatTime(operation.grant_until) }}。请交给目标租户管理员，在创建新注册凭据时填写。
        </p>
      </template>
    </template>
    <div v-if="loaded" class="filter-actions">
      <a-button :disabled="pending" @click="emit('close')">关闭</a-button>
      <a-button v-if="operation" :loading="pending" @click="request('load')">刷新状态</a-button>
      <APopconfirm v-if="!operation" title="确认停止探针的新采集并开始排空？" @confirm="request('begin')">
        <a-button type="primary" :disabled="pending || !validTarget">准备排空</a-button>
      </APopconfirm>
      <a-button v-else-if="retry && !operation.finished_at" type="primary" :loading="pending" @click="request('begin')"
        >重试排空</a-button
      >
      <APopconfirm
        v-else-if="!operation.finished_at"
        title="确认永久停用原租户的探针身份？"
        @confirm="request('finish')"
      >
        <a-button type="primary" :disabled="pending || !drained">确认停用原身份</a-button>
      </APopconfirm>
      <a-button v-else-if="operation.migration_grant" type="primary" @click="copyGrant">复制迁移凭据</a-button>
      <a-button
        v-else-if="
          operation.kind === 'migrate' && operation.grant_until && Date.parse(operation.grant_until) > Date.now()
        "
        :loading="pending"
        @click="request('finish')"
        >查看迁移凭据</a-button
      >
    </div>
  </AModal>
</template>
