<script setup lang="ts">
import { computed, shallowRef, watch } from 'vue';
import { InputNumber as AInputNumber, Select as ASelect } from 'ant-design-vue';

// 接口按秒或字节保存，界面按读起来最顺的单位填写。
const props = defineProps<{
  units: readonly { label: string; factor: number }[];
  min: number;
  max: number;
  id?: string;
  label?: string;
  disabled?: boolean;
}>();
const model = defineModel<number | undefined>();
const suited = (value: number | undefined) =>
  [...props.units].sort((a, b) => b.factor - a.factor).find(unit => value && value % unit.factor === 0)?.factor ??
  props.units[0]!.factor;
const factor = shallowRef(suited(model.value));
watch(model, value => {
  // 外部载入的数值换不成整数时改用更合适的单位，填写过程中保持所选单位。
  if (value && value % factor.value !== 0) factor.value = suited(value);
});
const shown = computed(() => (model.value === undefined ? undefined : model.value / factor.value));
function change(value: unknown) {
  model.value = typeof value === 'number' ? Math.round(value * factor.value) : undefined;
}
function switchUnit(value: unknown) {
  const count = shown.value;
  factor.value = Number(value);
  if (count !== undefined) model.value = Math.min(props.max, Math.max(props.min, Math.round(count * factor.value)));
}
</script>

<template>
  <AInputNumber
    :id="id"
    class="unit-number"
    :value="shown"
    :min="Math.ceil(min / factor)"
    :max="Math.floor(max / factor)"
    :precision="0"
    :aria-label="label"
    :disabled="disabled"
    @update:value="change"
  >
    <template #addonAfter>
      <ASelect
        :value="factor"
        :options="units.map(unit => ({ value: unit.factor, label: unit.label }))"
        :aria-label="(label ?? '') + '单位'"
        :disabled="disabled"
        @update:value="switchUnit"
      />
    </template>
  </AInputNumber>
</template>

<style scoped>
.unit-number {
  width: 100%;
  max-width: 240px;
}
.unit-number :deep(.ant-select) {
  min-width: 76px;
}
</style>
