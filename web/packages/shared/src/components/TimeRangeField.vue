<script setup lang="ts" generic="Preset extends string | number = string">
import { computed, inject, onBeforeUnmount, onMounted, ref, shallowRef, useId, watch } from 'vue';
import { filterGrid } from './filterGrid';
import { FormItem as AFormItem, Input as AInput, Select as ASelect } from 'ant-design-vue';

const props = withDefaults(
  defineProps<{
    label?: string;
    presets?: readonly string[];
    presetOptions?: readonly { label: string; value: Preset }[];
    idPrefix?: string;
    required?: boolean;
    startLabel?: string;
    endLabel?: string;
    endHint?: string;
    disabled?: boolean;
    // 接口允许的最长时间窗口，超出的快捷范围不列出。
    maxHours?: number;
  }>(),
  { maxHours: 744, label: '时间范围', startLabel: '开始时间（本地时间）', endLabel: '结束时间（本地时间）' },
);
const preset = defineModel<Preset>('preset');
const start = defineModel<string>('start');
const end = defineModel<string>('end');
const inline = inject(filterGrid, false);
const id = useId();
const fieldId = computed(() => props.idPrefix ?? id);
const options = computed(() => props.presetOptions ?? props.presets?.map(value => ({ value, label: value })));

// 筛选区先给常用范围，需要精确时间时再选“自定义”填写起止时刻。
const ranges = [
  { value: 1, label: '最近 1 小时' },
  { value: 24, label: '最近 24 小时' },
  { value: 168, label: '最近 7 天' },
  { value: 720, label: '最近 30 天' },
];
const recent = computed(() => [
  ...ranges.filter(item => item.value <= props.maxHours),
  { value: 0, label: '自定义时间' },
]);
const hours = shallowRef(0),
  root = ref<HTMLElement>();
const localTime = (at: number) => {
  const date = new Date(at);
  return new Date(at - date.getTimezoneOffset() * 60000).toISOString().slice(0, 19);
};
let own = false;
function apply(value: number) {
  hours.value = value;
  if (!value) return;
  const now = Date.now();
  own = true;
  start.value = localTime(now - value * 3600000);
  end.value = localTime(now);
  own = false;
}
// 外部设置的区间正好截止到现在且长度为常用范围时，按快捷范围显示。
watch(
  [start, end],
  () => {
    if (own || !inline || options.value) return;
    const from = Date.parse(start.value ?? ''),
      to = Date.parse(end.value ?? '');
    const match = recent.value.find(item => item.value && Math.abs(to - from - item.value * 3600000) < 2000);
    hours.value = match && Math.abs(Date.now() - to) < 120000 ? match.value : 0;
  },
  { immediate: true, flush: 'sync' },
);
// 快捷范围以查询时刻为准，页面停留一段时间后再查询也包含最新记录。
let form: HTMLFormElement | null = null;
const renew = () => apply(hours.value);
onMounted(() => {
  if (!inline || options.value) return;
  form = root.value?.closest('form') ?? null;
  form?.addEventListener('submit', renew, true);
});
onBeforeUnmount(() => form?.removeEventListener('submit', renew, true));
</script>

<template>
  <div v-if="options" class="filter-field">
    <label :for="fieldId">{{ label }}</label>
    <ASelect :id="fieldId" :aria-label="label" v-model:value="preset" :options="[...options]" :disabled="disabled" />
  </div>
  <div
    v-else-if="inline"
    ref="root"
    class="filter-field"
    :class="{ 'time-pair': !hours }"
    role="group"
    :aria-label="label"
  >
    <label :for="`${fieldId}-range`">{{ label }}</label>
    <ASelect
      :id="`${fieldId}-range`"
      class="time-range"
      :value="hours"
      :options="recent"
      :aria-label="label"
      :disabled="disabled"
      @update:value="value => apply(Number(value))"
    />
    <template v-if="!hours">
      <AInput
        :id="`${fieldId}-start`"
        v-model:value="start"
        type="datetime-local"
        step="1"
        :aria-label="startLabel"
        :required="required"
        :disabled="disabled"
      />
      <span aria-hidden="true">至</span>
      <AInput
        :id="`${fieldId}-end`"
        v-model:value="end"
        type="datetime-local"
        step="1"
        :aria-label="endLabel"
        :title="endHint"
        :required="required"
        :disabled="disabled"
      />
    </template>
  </div>
  <template v-else>
    <AFormItem :label="startLabel" :html-for="`${fieldId}-start`" :required="required">
      <AInput :id="`${fieldId}-start`" v-model:value="start" type="datetime-local" step="1" :disabled="disabled" />
    </AFormItem>
    <AFormItem :label="endLabel" :html-for="`${fieldId}-end`" :required="required" :extra="endHint">
      <AInput :id="`${fieldId}-end`" v-model:value="end" type="datetime-local" step="1" :disabled="disabled" />
    </AFormItem>
  </template>
</template>

<style scoped>
.time-pair > .time-range {
  flex: 0 0 120px;
}
</style>
