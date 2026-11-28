<script setup lang="ts">
import { computed, onScopeDispose, reactive, shallowRef, watch } from 'vue';
import { InputNumber as AInputNumber } from 'ant-design-vue';
import { ApiError } from '@starbeacon/shared/api.ts';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import {
  defaultSensorThresholds,
  maxSensorHealthRevision,
  sensorThresholdFields,
  validSensorThresholds,
  validSensorHealthSettings,
  type SensorHealthSettings,
  type SensorThresholds,
} from '@starbeacon/shared/sensorHealth.ts';
import { session } from '../../session';

const path = '/sensor-health-thresholds';
const settings = shallowRef<SensorHealthSettings>();
const draft = reactive<Record<keyof SensorThresholds, number | null>>({ ...defaultSensorThresholds });
const loading = shallowRef(false);
const saving = shallowRef(false);
const loadError = shallowRef('');
const saveError = shallowRef('');
const conflict = shallowRef(false);
const notice = shallowRef('');
let request: AbortController | undefined;

const dirty = computed(
  () => settings.value && sensorThresholdFields.some(({ key }) => settings.value?.[key] !== draft[key]),
);
function apply(value: SensorHealthSettings) {
  settings.value = value;
  for (const { key } of sensorThresholdFields) draft[key] = value[key];
}
function reset() {
  Object.assign(draft, defaultSensorThresholds);
  saveError.value = '';
  notice.value = '';
}
async function load() {
  request?.abort();
  settings.value = undefined;
  loadError.value = '';
  saveError.value = '';
  notice.value = '';
  saving.value = false;
  conflict.value = false;
  if (session.current.value?.role !== 'admin') {
    loading.value = false;
    loadError.value = '当前账号无权管理探针健康阈值。';
    return;
  }
  const current = new AbortController();
  request = current;
  loading.value = true;
  try {
    const value = await session.api.request<unknown>(path, { signal: current.signal });
    if (current.signal.aborted) return;
    if (!validSensorHealthSettings(value)) throw new Error('探针健康阈值未能完整返回，请重新读取。');
    apply(value);
  } catch (err) {
    if (!current.signal.aborted) loadError.value = err instanceof Error ? err.message : '读取探针健康阈值失败。';
  } finally {
    if (!current.signal.aborted) loading.value = false;
  }
}

async function save() {
  const original = settings.value;
  if (!original || !dirty.value || saving.value || conflict.value || original.revision >= maxSensorHealthRevision)
    return;
  saveError.value = '';
  notice.value = '';
  if (!validSensorThresholds(draft)) {
    saveError.value = '请填写全部阈值并核对范围。丢包率最多保留两位小数，其余阈值使用整数。';
    return;
  }
  const thresholds = { ...draft };
  const current = new AbortController();
  request = current;
  saving.value = true;
  try {
    const result = await session.api.request<unknown>(path, {
      method: 'PUT',
      body: { ...thresholds, expected_revision: original.revision },
      signal: current.signal,
    });
    if (current.signal.aborted) return;
    if (
      !validSensorHealthSettings(result) ||
      result.revision !== original.revision + 1 ||
      sensorThresholdFields.some(({ key }) => result[key] !== thresholds[key])
    )
      throw new Error('保存回执不完整，请重新读取阈值核对结果。');
    apply(result);
    notice.value = '探针健康阈值已保存。';
  } catch (err) {
    if (!current.signal.aborted) {
      conflict.value = err instanceof ApiError && err.status === 409;
      saveError.value = err instanceof Error ? err.message : '保存失败，请重新读取阈值核对结果。';
    }
  } finally {
    if (!current.signal.aborted) saving.value = false;
  }
}

watch(
  () => [session.current.value?.tenant_id, session.current.value?.id, session.current.value?.role].join('/'),
  load,
  { immediate: true },
);
onScopeDispose(() => request?.abort());
</script>

<template>
  <section class="panel">
    <div class="panel-header">
      <h2>探针健康</h2>
    </div>
    <StatePanel :loading="loading" :error="loadError" @retry="load">
      <div v-if="settings" class="panel-body">
        <p class="page-description health-description">
          阈值按租户生效。达到使用率或丢包率阈值时，探针列表提示对应异常。
        </p>
        <a-form layout="vertical" :model="draft" :disabled="saving" @finish="save">
          <div class="threshold-fields">
            <a-form-item
              v-for="field in sensorThresholdFields"
              :key="field.key"
              :label="field.label"
              :html-for="'health-' + field.key"
            >
              <a-input-number
                :id="'health-' + field.key"
                :value="draft[field.key] ?? undefined"
                :min="field.min"
                :max="field.max"
                :step="field.step"
                :addon-after="field.suffix"
                :disabled="saving || conflict"
                @update:value="value => (draft[field.key] = typeof value === 'number' ? value : null)"
              />
            </a-form-item>
          </div>
          <p class="page-description section-gap">
            心跳或宿主机观测超过时限时显示「无数据」。丢包率仅取托管采集的新鲜区间统计。
          </p>
          <a-alert v-if="saveError" type="error" show-icon :message="saveError" class="section-gap" />
          <a-alert v-if="notice" type="success" show-icon :message="notice" class="section-gap" />
          <div class="filter-actions">
            <a-button
              type="primary"
              html-type="submit"
              :loading="saving"
              :disabled="!dirty || conflict || settings.revision >= maxSensorHealthRevision"
              >保存</a-button
            >
            <a-button html-type="button" :disabled="saving || conflict" @click="reset">恢复默认值</a-button>
            <a-button html-type="button" :disabled="saving" @click="load">重新读取</a-button>
          </div>
        </a-form>
      </div>
    </StatePanel>
  </section>
</template>

<style scoped>
.health-description {
  margin: 0 0 var(--panel-inset);
}
.threshold-fields {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(148px, 1fr));
  gap: 0 var(--field-gap);
}
.threshold-fields :deep(.ant-input-number-group-wrapper) {
  width: 100%;
}
</style>
