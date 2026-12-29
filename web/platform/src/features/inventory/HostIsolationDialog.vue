<script setup lang="ts">
import { computed, onScopeDispose, reactive, shallowRef, watch } from 'vue';
import { RouterLink } from 'vue-router';
import { Checkbox as ACheckbox, InputNumber as AInputNumber, Modal as AModal } from 'ant-design-vue';
import { ApiError } from '@starbeacon/shared/api.ts';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import type { ResponseDevice } from '@starbeacon/shared/responseDevices.ts';
import { usableDevice } from '@starbeacon/shared/responseDevices.ts';
import { session } from '../../session';
import type { EDRBinding, InventoryRecord } from './inventory';
import { matchesEDRDevice, readEDRDevices } from './edrDevices';
import { requestLocation, submissionKind } from '../approvals/responseRequests';

const props = defineProps<{ record: InventoryRecord; binding: EDRBinding }>();
defineEmits<{ close: [] }>();
const form = reactive({ ttl: 300, reason: '', confirmed: false });
const device = shallowRef<ResponseDevice>(),
  pending = shallowRef(false),
  saving = shallowRef(false),
  loadError = shallowRef(''),
  error = shallowRef(''),
  taskID = shallowRef(''),
  submitted = shallowRef<ReturnType<typeof submissionKind>>();
const retry = shallowRef(false);
let controller: AbortController | undefined;
let attempt: { key: string; input: object } | undefined;
const identity = computed(() => {
  const u = session.current.value;
  return u?.role === 'admin' ? `${u.tenant_id}/${u.id}/${u.csrf_token}` : '';
});
const reason = computed(() => form.reason.trim());
const eligible = computed(
  () =>
    device.value &&
    form.confirmed &&
    Number.isSafeInteger(form.ttl) &&
    form.ttl >= 30 &&
    form.ttl <= device.value.max_ttl_seconds &&
    reason.value.length > 0 &&
    [...reason.value].length <= 500 &&
    !/\p{Cc}/u.test(reason.value),
);

async function load() {
  controller?.abort();
  device.value = undefined;
  pending.value = false;
  loadError.value = '';
  if (!identity.value) return;
  const current = new AbortController();
  controller = current;
  pending.value = true;
  try {
    const rows = await readEDRDevices(session.api, current.signal, props.binding);
    if (current.signal.aborted) return;
    const row = rows.find(v => matchesEDRDevice(v, props.binding));
    if (!row) throw new Error('EDR 设备尚未就绪或绑定修订已变化，请重新核对资产配置。');
    device.value = row;
    form.ttl = Math.min(300, row.max_ttl_seconds);
  } catch (cause) {
    if (!current.signal.aborted) loadError.value = cause instanceof Error ? cause.message : 'EDR 设备读取失败';
  } finally {
    if (!current.signal.aborted) pending.value = false;
  }
}

async function submit() {
  if (!identity.value || saving.value || taskID.value) return;
  if (!attempt) {
    if (!eligible.value || !device.value) return;
    if (!usableDevice(device.value, Date.now(), 'isolate')) {
      loadError.value = '设备观测已过期，请刷新核对后提交。';
      return;
    }
    attempt = {
      key: crypto.randomUUID(),
      input: {
        kind: 'response.isolate',
        connector_id: props.binding.connector_id,
        config_sha256: props.binding.config_sha256,
        asset: { asset_id: props.record.id, asset_revision: props.record.revision },
        ttl_seconds: form.ttl,
        reason: reason.value,
        confirmed: true,
      },
    };
  }
  const current = new AbortController();
  controller = current;
  saving.value = true;
  error.value = '';
  try {
    const result = await session.api.request<{ id: string }>(
      `/sensors/${encodeURIComponent(props.binding.sensor_id)}/response-tasks`,
      { method: 'POST', headers: { 'Idempotency-Key': attempt.key }, body: attempt.input, signal: current.signal },
    );
    if (current.signal.aborted) return;
    submitted.value = submissionKind(result);
    if (!submitted.value) throw new Error('提交回执不完整，请核对原提交。');
    taskID.value = result.id;
    retry.value = false;
    attempt = undefined;
  } catch (cause) {
    if (!current.signal.aborted) {
      if (cause instanceof ApiError && [400, 401, 403, 404, 409, 413, 422, 429].includes(cause.status))
        attempt = undefined;
      retry.value = !!attempt;
      error.value = cause instanceof Error ? cause.message : '联动提交结果待核对';
    }
  } finally {
    if (!current.signal.aborted) saving.value = false;
  }
}

watch(
  identity,
  () => {
    attempt = undefined;
    saving.value = false;
    retry.value = false;
    taskID.value = '';
    error.value = '';
    form.confirmed = false;
    form.reason = '';
    void load();
  },
  { immediate: true },
);
onScopeDispose(() => controller?.abort());
</script>

<template>
  <a-modal
    title="限时隔离主机"
    open
    :footer="null"
    :closable="!saving"
    :mask-closable="!saving"
    :keyboard="!saving"
    @cancel="$emit('close')"
  >
    <p>资产 {{ record.data.name }} · 修订 {{ record.revision }}</p>
    <p class="technical">{{ binding.device_id }} / {{ binding.host_id }}</p>
    <div v-if="taskID" class="dialog-actions">
      <RouterLink v-if="submitted === 'request'" :to="requestLocation">已提交审批，查看处置申请</RouterLink>
      <RouterLink v-else :to="{ path: '/response/actions', query: { task: taskID } }">查看已受理任务</RouterLink>
      <a-button @click="$emit('close')">关闭</a-button>
    </div>
    <StatePanel
      v-else
      :loading="pending"
      :error="loadError"
      :empty="!device"
      description="尚无可用 EDR 设备。"
      @retry="load"
    >
      <a-alert v-if="error" :message="error" type="error" show-icon class="section-gap" />
      <a-form layout="vertical" :model="form" @finish="submit">
        <a-form-item label="隔离时长（秒）" html-for="edr-isolation-ttl">
          <a-input-number
            id="edr-isolation-ttl"
            v-model:value="form.ttl"
            :min="30"
            :max="device?.max_ttl_seconds"
            :disabled="saving || retry"
          />
        </a-form-item>
        <a-form-item label="操作依据" html-for="edr-isolation-reason">
          <a-textarea
            id="edr-isolation-reason"
            v-model:value="form.reason"
            :maxlength="500"
            :disabled="saving || retry"
          />
        </a-form-item>
        <a-form-item>
          <a-checkbox v-model:checked="form.confirmed" :disabled="saving || retry">确认对该终端执行限时隔离</a-checkbox>
        </a-form-item>
        <div class="dialog-actions">
          <a-button :disabled="saving" @click="$emit('close')">取消</a-button>
          <a-button
            danger
            type="primary"
            html-type="submit"
            :loading="saving"
            :disabled="!identity || (!eligible && !retry)"
            >{{ retry ? '核对原提交' : '提交隔离' }}</a-button
          >
        </div>
      </a-form>
    </StatePanel>
  </a-modal>
</template>
