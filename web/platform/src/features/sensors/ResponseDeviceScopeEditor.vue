<script setup lang="ts">
import { computed, onScopeDispose, shallowRef } from 'vue';
import { Button, Alert, Select } from 'ant-design-vue';
import { useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import { readSensorDirectory } from '@starbeacon/shared/sensors.ts';
import { supportsConnector } from '@starbeacon/shared/response.ts';
import type { ResponseDevice } from '@starbeacon/shared/responseDevices.ts';
import type { Sensor } from '@starbeacon/shared/types.ts';
import { session } from '../../session';

interface ScopeInput {
  sensor_id: string;
  registration_id: string;
  connector_id: string;
  device_id: string;
  config_sha256: string;
  network_domain: string;
  observer_sensor_id: string;
  observer_registration_id: string;
  expected_revision: number;
}
type ScopeRecord = Omit<ScopeInput, 'expected_revision'> & { revision: number; updated_by: string };
const props = defineProps<{ device: ResponseDevice }>();
const feedback = useFeedback();
const visible = shallowRef(false);
const pending = shallowRef(false);
const saving = shallowRef(false);
const fault = shallowRef('');
const domains = shallowRef<string[]>([]);
const observers = shallowRef<Sensor[]>([]);
const current = shallowRef<ScopeRecord | null>(null);
const domain = shallowRef('');
const observerID = shallowRef('');
const attempt = shallowRef<ScopeInput>();
let request: AbortController | undefined;

const path = computed(
  () =>
    '/response-device-scopes/' +
    encodeURIComponent(props.device.sensor_id) +
    '/' +
    encodeURIComponent(props.device.connector_id),
);
const observer = computed(() => observers.value.find(sensor => sensor.id === observerID.value));
const capabilities = computed(() =>
  [
    ...(props.device.task_supported && supportsConnector(props.device, 'block')
      ? ['限时封禁', '回读', '解除封禁']
      : []),
    ...(props.device.isolation_supported && supportsConnector(props.device, 'isolate')
      ? ['主机隔离', '隔离回读', '解除隔离']
      : []),
  ].join('、'),
);
function validScope(value: unknown): value is ScopeRecord {
  if (!value || typeof value !== 'object') return false;
  const item = value as Partial<ScopeRecord>;
  return (
    item.sensor_id === props.device.sensor_id &&
    item.connector_id === props.device.connector_id &&
    typeof item.network_domain === 'string' &&
    typeof item.observer_sensor_id === 'string' &&
    typeof item.observer_registration_id === 'string' &&
    Number.isSafeInteger(item.revision) &&
    Number(item.revision) > 0 &&
    typeof item.updated_by === 'string'
  );
}
async function load() {
  if (saving.value || pending.value) return;
  request?.abort();
  const controller = new AbortController();
  request = controller;
  visible.value = true;
  pending.value = true;
  fault.value = '';
  attempt.value = undefined;
  try {
    const [source, sensors] = await Promise.all([
      session.api.request<{ item: unknown; domains: unknown[] }>(path.value, { signal: controller.signal }),
      readSensorDirectory(session.api, controller.signal),
    ]);
    if (controller.signal.aborted) return;
    if (
      !source ||
      !Array.isArray(source.domains) ||
      source.domains.length > 500 ||
      !source.domains.every(item => typeof item === 'string' && item.length > 0 && item.length <= 128) ||
      (source.item !== null && !validScope(source.item))
    )
      throw new Error('网络域范围读取不完整，请重试。');
    domains.value = source.domains as string[];
    current.value = source.item;
    observers.value = sensors.filter(value => value.active && value.registration_id);
    domain.value = source.item?.network_domain ?? '';
    observerID.value = source.item?.observer_sensor_id ?? props.device.sensor_id;
  } catch (cause) {
    if (!controller.signal.aborted) fault.value = cause instanceof Error ? cause.message : '网络域范围读取失败。';
  } finally {
    if (request === controller) pending.value = false;
  }
}
async function save() {
  if (saving.value || pending.value || !observer.value || !domains.value.includes(domain.value)) return;
  const frozen = attempt.value ?? {
    sensor_id: props.device.sensor_id,
    registration_id: props.device.registration_id,
    connector_id: props.device.connector_id,
    device_id: props.device.device_id,
    config_sha256: props.device.config_sha256,
    network_domain: domain.value,
    observer_sensor_id: observer.value.id,
    observer_registration_id: observer.value.registration_id,
    expected_revision: current.value?.revision ?? 0,
  };
  attempt.value = frozen;
  const controller = new AbortController();
  request = controller;
  saving.value = true;
  fault.value = '';
  const timeout = setTimeout(() => controller.abort(), 15000);
  try {
    const result = await session.api.request<unknown>(path.value, {
      method: 'PUT',
      body: frozen,
      signal: controller.signal,
    });
    if (request !== controller) return;
    if (
      !validScope(result) ||
      result.revision !== frozen.expected_revision + 1 ||
      result.network_domain !== frozen.network_domain ||
      result.device_id !== frozen.device_id ||
      result.registration_id !== frozen.registration_id ||
      result.config_sha256 !== frozen.config_sha256 ||
      result.observer_sensor_id !== frozen.observer_sensor_id ||
      result.observer_registration_id !== frozen.observer_registration_id
    )
      throw new Error('范围回执待核对，请重复提交原输入。');
    current.value = result;
    attempt.value = undefined;
    feedback.success('网络域范围已保存。');
  } catch (cause) {
    if (request !== controller) return;
    fault.value = controller.signal.aborted
      ? '提交结果待核对，请重复提交原输入。'
      : cause instanceof Error
        ? cause.message
        : '保存失败。';
  } finally {
    clearTimeout(timeout);
    if (request === controller) saving.value = false;
  }
}
onScopeDispose(() => {
  request?.abort();
  request = undefined;
});
</script>

<template>
  <section class="device-scope section-gap" aria-label="设备能力与网络域">
    <h3>设备能力与网络域</h3>
    <p class="muted">{{ capabilities || '当前未上报可用处置能力' }}</p>
    <Button v-if="!visible" @click="load">管理网络域范围</Button>
    <template v-else>
      <Alert v-if="fault" type="error" show-icon :message="fault" class="section-gap" />
      <p v-if="!pending && !domains.length" class="muted">请先在资产中心启用所属网络域的网段。</p>
      <div v-if="!pending && domains.length" class="scope-fields">
        <label for="device-network-domain">网络域</label>
        <Select
          id="device-network-domain"
          v-model:value="domain"
          :disabled="saving || !!attempt"
          :options="domains.map(value => ({ label: value, value }))"
        />
        <label for="device-observer">观测探针</label>
        <Select
          id="device-observer"
          v-model:value="observerID"
          show-search
          option-filter-prop="label"
          :disabled="saving || !!attempt"
          :options="observers.map(item => ({ label: item.name + ' · ' + item.id, value: item.id }))"
        />
      </div>
      <div class="filter-actions section-gap">
        <Button
          type="primary"
          :loading="saving"
          :disabled="pending || !observer || !domains.includes(domain)"
          @click="save"
          >{{ attempt ? '核对原提交' : '保存网络域范围' }}</Button
        >
        <Button :loading="pending" :disabled="saving" @click="load">刷新</Button>
      </div>
    </template>
  </section>
</template>

<style scoped>
.device-scope h3 {
  margin: 0 0 var(--related-gap);
  font-size: 14px;
}
.scope-fields {
  display: grid;
  grid-template-columns: 80px minmax(0, 1fr);
  gap: var(--related-gap) var(--field-gap);
  align-items: center;
}
</style>
