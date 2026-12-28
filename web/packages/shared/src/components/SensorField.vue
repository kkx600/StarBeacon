<script setup lang="ts">
import { computed, inject, onMounted } from 'vue';
import { Input as AInput, Select as ASelect } from 'ant-design-vue';
import { sensorDirectory } from '../sensorDirectory';

// 按名称选择探针。读不到目录时仍可直接填写编号，不影响检索。
defineProps<{ id?: string; label?: string; disabled?: boolean }>();
const model = defineModel<string>({ default: '' });
const directory = inject(sensorDirectory, undefined);
onMounted(() => void directory?.load());
const options = computed(() => {
  const names = directory?.names.value;
  if (!names?.size) return;
  const rows = [...names].map(([value, name]) => ({ value, label: name === value ? value : `${name} · ${value}` }));
  return model.value && !names.has(model.value) ? [{ value: model.value, label: model.value }, ...rows] : rows;
});
</script>

<template>
  <ASelect
    v-if="options"
    :id="id"
    :value="model || undefined"
    :aria-label="label"
    :disabled="disabled"
    :options="options"
    show-search
    allow-clear
    option-filter-prop="label"
    placeholder="全部探针"
    @update:value="value => (model = typeof value === 'string' ? value : '')"
  />
  <AInput
    v-else
    :id="id"
    v-model:value="model"
    :aria-label="label"
    :disabled="disabled"
    :maxlength="64"
    placeholder="探针编号"
    allow-clear
  />
</template>
