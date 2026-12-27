<script setup lang="ts">
import { computed, onScopeDispose, reactive, shallowRef } from 'vue';
import { Modal as AModal, Select as ASelect, InputNumber as AInputNumber } from 'ant-design-vue';
import { readSensorDirectory } from '@starbeacon/shared/sensors.ts';
import type { Sensor } from '@starbeacon/shared/types.ts';
import { session } from '../../session';
import { sourceKinds, type SourceSpec } from './dataSources';

defineProps<{ busy: boolean; error: string }>();
const emit = defineEmits<{ save: [spec: SourceSpec]; close: [] }>();
const form = reactive<SourceSpec>({
  name: '',
  kind: 'eve',
  source_key: '',
  sensor_id: '',
  registration_id: '',
  network_domain: '',
  owner_id: session.current.value?.id ?? '',
  events_per_second: 1000,
  bytes_per_second: 4_194_304,
});
const directory = shallowRef<Sensor[]>([]),
  directoryError = shallowRef(''),
  loading = shallowRef(false);
const sensors = computed(() =>
  directory.value.filter(s => s.active).map(s => ({ value: s.id, label: `${s.name} · ${s.id}` })),
);
let request: AbortController | undefined;
onScopeDispose(() => request?.abort());
async function loadSensors() {
  request?.abort();
  const controller = new AbortController();
  request = controller;
  loading.value = true;
  directoryError.value = '';
  try {
    const value = await readSensorDirectory(session.api, controller.signal);
    if (!controller.signal.aborted) directory.value = value;
  } catch (cause) {
    if (!controller.signal.aborted) directoryError.value = cause instanceof Error ? cause.message : '探针目录读取失败';
  } finally {
    if (request === controller) loading.value = false;
  }
}
function chooseSensor(id: string) {
  form.sensor_id = id;
  form.registration_id = directory.value.find(s => s.id === id)?.registration_id ?? '';
}
function submit() {
  emit('save', {
    ...form,
    source_key: form.kind === 'eve' ? '' : form.source_key.trim(),
    name: form.name.trim(),
    network_domain: form.network_domain.trim(),
    owner_id: form.owner_id.trim(),
  });
}
const valid = computed(
  () =>
    !!form.name.trim() &&
    !!form.registration_id &&
    !!form.network_domain.trim() &&
    !!form.owner_id.trim() &&
    (form.kind === 'eve' || !!form.source_key.trim()) &&
    Number.isSafeInteger(form.events_per_second) &&
    Number.isSafeInteger(form.bytes_per_second),
);
void loadSensors();
</script>

<template>
  <a-modal
    title="登记数据源"
    open
    :width="690"
    :footer="null"
    :closable="!busy"
    :mask-closable="!busy"
    @cancel="emit('close')"
  >
    <a-form layout="vertical" :model="form" :disabled="busy" @finish="submit">
      <a-alert v-if="error" :message="error" type="error" show-icon class="section-gap" />
      <a-alert v-if="directoryError" :message="directoryError" type="error" show-icon class="section-gap">
        <template #action><a-button size="small" @click="loadSensors">刷新探针目录</a-button></template>
      </a-alert>
      <div class="source-fields">
        <a-form-item label="名称" html-for="source-name" required
          ><a-input id="source-name" v-model:value="form.name" :maxlength="128"
        /></a-form-item>
        <a-form-item label="来源类型" html-for="source-kind" required>
          <a-select
            id="source-kind"
            v-model:value="form.kind"
            :options="Object.entries(sourceKinds).map(([value, label]) => ({ value, label }))"
            @change="form.source_key = ''"
          />
        </a-form-item>
        <a-form-item label="探针" html-for="source-sensor" required>
          <a-select
            id="source-sensor"
            :value="form.sensor_id || undefined"
            :options="sensors"
            :loading="loading"
            show-search
            option-filter-prop="label"
            @change="chooseSensor(String($event))"
          />
        </a-form-item>
        <a-form-item label="观测域" html-for="source-domain" required
          ><a-input id="source-domain" v-model:value="form.network_domain" :maxlength="128"
        /></a-form-item>
        <a-form-item
          v-if="form.kind !== 'eve'"
          :label="form.kind === 'syslog' ? '接收器来源编号' : '插件／设备编号'"
          html-for="source-key"
          required
        >
          <a-input
            id="source-key"
            v-model:value="form.source_key"
            :maxlength="129"
            :placeholder="form.kind === 'device' ? '插件编号/设备编号' : '采集器已配置的来源编号'"
          />
        </a-form-item>
        <a-form-item label="责任人编号" html-for="source-owner" required
          ><a-input id="source-owner" v-model:value="form.owner_id" :maxlength="64"
        /></a-form-item>
        <a-form-item label="每秒记录配额（EPS）" html-for="source-eps" required
          ><a-input-number
            id="source-eps"
            v-model:value="form.events_per_second"
            :min="1"
            :max="1000000"
            :precision="0"
        /></a-form-item>
        <a-form-item label="每秒字节配额" html-for="source-bytes" required
          ><a-input-number
            id="source-bytes"
            v-model:value="form.bytes_per_second"
            :min="256"
            :max="1073741824"
            :precision="0"
        /></a-form-item>
      </div>
      <div class="dialog-actions">
        <a-button :disabled="busy" @click="emit('close')">取消</a-button>
        <a-button type="primary" html-type="submit" :disabled="!valid" :loading="busy">登记</a-button>
      </div>
    </a-form>
  </a-modal>
</template>

<style scoped>
.source-fields {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  column-gap: var(--field-gap);
}
.source-fields :deep(.ant-input-number) {
  width: 100%;
}
</style>
