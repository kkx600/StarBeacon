<script setup lang="ts">
import { computed, onScopeDispose, reactive, shallowRef, watch } from 'vue';
import { Select as ASelect } from 'ant-design-vue';
import ListFilters from '@starbeacon/shared/components/ListFilters.vue';
import SensorField from '@starbeacon/shared/components/SensorField.vue';
import TimeRangeField from '@starbeacon/shared/components/TimeRangeField.vue';
import AdvancedFilter from '../alerts/AdvancedFilter.vue';
import { session } from '../../session';
import { defaultTrafficFilters, trafficKinds, type TrafficFilters } from './traffic';
import type { SavedDefinition } from '../search/savedSearch';
const props = defineProps<{ pending: boolean; applied?: SavedDefinition; fixed?: boolean }>(),
  emit = defineEmits<{ search: [filters: TrafficFilters, hours: number] }>();
const form = reactive({ ...defaultTrafficFilters(), hours: 24 }),
  advanced = shallowRef(false),
  checking = shallowRef(false),
  error = shallowRef('');
const disabled = computed(() => props.pending || checking.value),
  timeOptions = computed(() => [
    ...(props.fixed ? [{ label: '固定时间范围', value: 0 }] : []),
    { label: '最近 24 小时', value: 24 },
    { label: '最近 7 天', value: 168 },
    { label: '最近 30 天', value: 720 },
  ]),
  kindOptions = [
    { label: '全部协议记录', value: '' },
    ...Object.entries(trafficKinds).map(([value, label]) => ({ value, label })),
  ];
const textFields: { key: keyof TrafficFilters; label: string; maxLength: number; placeholder?: string }[] = [
  { key: 'source_ip', label: '源 IP', maxLength: 64 },
  { key: 'destination_ip', label: '目的 IP', maxLength: 64 },
  { key: 'protocol', label: '协议', maxLength: 32, placeholder: 'HTTP、HTTPS、SSH、TCP 等' },
  { key: 'sensor_id', label: '探针标识', maxLength: 64 },
  { key: 'sensor_registration_id', label: '探针注册标识', maxLength: 64 },
  { key: 'source_generation_id', label: '采集实例标识', maxLength: 64 },
  { key: 'flow_id', label: '流标识', maxLength: 20 },
  { key: 'method', label: 'HTTP 方法', maxLength: 16, placeholder: 'GET、POST 等' },
  { key: 'path', label: 'HTTP 路径前缀', maxLength: 1024 },
];
let controller: AbortController | undefined,
  stopped = false;
watch(
  () => props.applied,
  value => {
    if (!value) return;
    controller?.abort();
    checking.value = false;
    error.value = '';
    for (const key of Object.keys(defaultTrafficFilters()) as (keyof TrafficFilters)[]) form[key] = value.terms[key];
    form.hours = value.window.mode === 'absolute' ? 0 : value.window.hours;
    advanced.value = value.mode === 'advanced';
  },
);
async function submit() {
  if (disabled.value || stopped) return;
  error.value = '';
  checking.value = true;
  const current = new AbortController();
  controller = current;
  try {
    if (form.filter) {
      const value = await session.api.request<{ valid: boolean }>('/search/validate', {
        method: 'POST',
        body: { filter: form.filter },
        signal: current.signal,
      });
      if (!value.valid) throw new Error('高级过滤表达式未通过校验');
    }
    if (!current.signal.aborted) {
      const { hours, ...filters } = form;
      emit('search', { ...filters }, hours);
    }
  } catch (e) {
    if (!current.signal.aborted) error.value = e instanceof Error ? e.message : '过滤表达式校验失败';
  } finally {
    if (!current.signal.aborted) checking.value = false;
  }
}
function reset() {
  if (disabled.value) return;
  Object.assign(form, defaultTrafficFilters(), { hours: 24 });
  error.value = '';
  emit('search', defaultTrafficFilters(), 24);
}
onScopeDispose(() => {
  stopped = true;
  controller?.abort();
});
</script>
<template>
  <form @submit.prevent="submit">
    <ListFilters :columns="4" label="流量检索条件">
      <div class="filter-field">
        <label for="traffic-kind">记录类型</label>
        <a-select
          id="traffic-kind"
          v-model:value="form.event_kind"
          aria-label="记录类型"
          :disabled="disabled"
          :options="kindOptions"
        />
      </div>
      <TimeRangeField
        id-prefix="traffic-hours"
        v-model:preset="form.hours"
        :preset-options="timeOptions"
        :disabled="disabled"
      />
      <div v-for="field in textFields" :key="field.key" class="filter-field">
        <label :for="'traffic-filter-' + field.key">{{ field.label }}</label>
        <SensorField
          v-if="field.key === 'sensor_id'"
          :id="'traffic-filter-' + field.key"
          v-model="form.sensor_id"
          :label="field.label"
          :disabled="disabled"
        />
        <a-input
          v-else
          :id="'traffic-filter-' + field.key"
          v-model:value="form[field.key]"
          :aria-label="field.label"
          :disabled="disabled"
          :maxlength="field.maxLength"
          :placeholder="field.placeholder"
          allow-clear
        />
      </div>
      <AdvancedFilter
        v-if="advanced"
        v-model="form.filter"
        dataset="context"
        :disabled="disabled"
        class="filter-detail"
      />
      <a-alert v-if="error" type="error" :message="error" show-icon class="filter-detail" />
      <template #actions>
        <a-button type="primary" html-type="submit" :disabled="props.pending" :loading="checking">查询</a-button
        ><a-button :disabled="disabled" @click="reset">重置</a-button
        ><a-button :disabled="disabled" @click="advanced = !advanced">{{
          advanced ? '收起高级检索' : '高级检索'
        }}</a-button>
      </template>
    </ListFilters>
  </form>
</template>
<style scoped>
.filter-detail {
  grid-column: 1/-1;
  min-width: 0;
}
</style>
