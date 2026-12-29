<script setup lang="ts">
import { computed, onScopeDispose, shallowRef } from 'vue';
import { RouterLink } from 'vue-router';
import { Alert, Button, Modal, Select } from 'ant-design-vue';
import { emptyDeviceQuery, readDevicePage, usableDevice } from '@starbeacon/shared/responseDevices.ts';
import type { ResponseDevice } from '@starbeacon/shared/responseDevices.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { session } from '../../session';
import type { AnalysisJob } from './analysis';
import { actionNames, describeAction, resultLink, runAction, type ActionResult, type AssistantAction } from './actions';

const props = defineProps<{ job: AnalysisJob; action: AssistantAction; ordinal: number }>();
const done = shallowRef<ActionResult | undefined>(props.job.executed?.find(item => item.ordinal === props.ordinal));
const open = shallowRef(false);
const saving = shallowRef(false);
const loading = shallowRef(false);
const error = shallowRef('');
const devices = shallowRef<ResponseDevice[]>([]);
const chosen = shallowRef<string>();
let request: AbortController | undefined;
const blocking = computed(() => props.action.kind === 'block_ip');
const keyOf = (item: ResponseDevice) => item.sensor_id + '/' + item.connector_id;
const device = computed(() => devices.value.find(item => keyOf(item) === chosen.value));
const expired = computed(
  () => !props.job.finished_at || Date.now() - Date.parse(props.job.finished_at) > 24 * 3600 * 1000,
);
const link = computed(() => done.value && resultLink(done.value));

function begin() {
  request?.abort();
  request = new AbortController();
  return request;
}
async function confirm() {
  open.value = true;
  error.value = '';
  if (!blocking.value) return;
  const current = begin();
  loading.value = true;
  try {
    const query = { ...emptyDeviceQuery(), limit: 100 };
    const page = await readDevicePage(
      await session.api.request(
        '/response-connectors?' +
          new URLSearchParams(Object.entries(query).map(([key, value]) => [key, String(value)])),
        { signal: current.signal },
      ),
      query,
    );
    if (current.signal.aborted) return;
    devices.value = page.items.filter(
      item => usableDevice(item) && item.max_ttl_seconds >= (props.action.minutes ?? 0) * 60,
    );
    chosen.value = devices.value[0] && keyOf(devices.value[0]);
    if (!devices.value.length) error.value = '没有就绪、并且允许这个时长的联动设备。请核对“联动设备”页。';
  } catch (cause) {
    if (!current.signal.aborted) error.value = cause instanceof Error ? cause.message : '联动设备读取失败。';
  } finally {
    if (request === current) loading.value = false;
  }
}
async function submit() {
  if (saving.value || (blocking.value && !device.value)) return;
  const current = begin();
  saving.value = true;
  error.value = '';
  const body: Record<string, string> = device.value
    ? {
        sensor_id: device.value.sensor_id,
        connector_id: device.value.connector_id,
        config_sha256: device.value.config_sha256,
      }
    : props.action.kind === 'create_report'
      ? { timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC' }
      : {};
  try {
    const result = await runAction(props.job, props.ordinal, body, current.signal);
    if (current.signal.aborted) return;
    done.value = result;
    open.value = false;
  } catch (cause) {
    if (!current.signal.aborted) error.value = cause instanceof Error ? cause.message : '执行结果待核对，请刷新对话。';
  } finally {
    if (request === current) saving.value = false;
  }
}
onScopeDispose(() => request?.abort());
</script>

<template>
  <section class="action-card" :aria-label="'操作建议：' + actionNames[action.kind]">
    <div>
      <strong>{{ actionNames[action.kind] }}</strong>
      <span>{{ describeAction(action, job) }}</span>
      <p>{{ action.reason }}</p>
    </div>
    <template v-if="done && link">
      <RouterLink v-if="link.to" :to="link.to" :title="formatTime(done.at)">{{ link.text }}</RouterLink>
      <span v-else class="muted" :title="formatTime(done.at)">{{ link.text }}</span>
    </template>
    <span v-else-if="expired" class="muted">已超过 24 小时</span>
    <Button v-else size="small" @click="confirm">核对并执行</Button>
  </section>
  <Modal
    v-if="open"
    open
    :title="actionNames[action.kind]"
    :width="480"
    ok-text="确认执行"
    cancel-text="返回"
    :confirm-loading="saving"
    :ok-button-props="{ disabled: blocking && !device }"
    :closable="!saving"
    :mask-closable="!saving"
    @ok="submit"
    @cancel="!saving && (open = false)"
  >
    <p>{{ describeAction(action, job) }}</p>
    <p>{{ action.reason }}</p>
    <template v-if="blocking">
      <label for="action-device">执行设备</label>
      <Select
        id="action-device"
        v-model:value="chosen"
        class="action-device"
        :loading="loading"
        :disabled="saving"
        :options="devices.map(item => ({ value: keyOf(item), label: item.device_id + ' · ' + item.sensor_name }))"
        placeholder="选择联动设备"
      />
    </template>
    <p class="muted">以你的账号执行，权限、保护名单和审批与手动操作相同。建议由模型生成，请先核对依据。</p>
    <Alert v-if="error" type="error" show-icon :message="error" />
  </Modal>
</template>

<style scoped>
.action-card {
  display: flex;
  gap: 12px;
  align-items: center;
  justify-content: space-between;
  padding: 10px 14px;
  margin-top: 10px;
  background: var(--table-header);
  border: 1px solid var(--line);
  border-radius: 8px;
}
.action-card strong {
  margin-right: 8px;
}
.action-card p {
  margin: 2px 0 0;
  font-size: 13px;
  color: var(--field-label);
}
.action-card > :last-child {
  flex: none;
}
.action-device {
  width: 100%;
  margin: 6px 0 12px;
}
</style>
