<script setup lang="ts">
import { Button, Select } from 'ant-design-vue';
import type { SelectValue } from 'ant-design-vue/es/select';
import { maxApprovalLevels, type ApproverOption } from './approvers';

const props = defineProps<{ approvers: ApproverOption[]; optional?: boolean; disabled?: boolean }>();
const levels = defineModel<string[][]>('levels', { required: true });

function choose(index: number, value: SelectValue) {
  levels.value = levels.value.map((level, i) => (i === index && Array.isArray(value) ? value.map(String) : level));
}
function removable() {
  return !props.disabled && levels.value.length > (props.optional ? 0 : 1);
}
</script>

<template>
  <div class="approval-levels">
    <div v-for="(level, index) in levels" :key="index" class="approval-level">
      <span>第 {{ index + 1 }} 级</span>
      <Select
        :value="level"
        mode="multiple"
        :aria-label="`第 ${index + 1} 级审批人`"
        :options="approvers.map(item => ({ value: item.id, label: item.name }))"
        option-filter-prop="label"
        :max-tag-count="4"
        placeholder="任何有处置权限的人"
        :disabled="disabled"
        @update:value="value => choose(index, value)"
      />
      <Button v-if="removable()" type="link" size="small" @click="levels = levels.filter((_, i) => i !== index)"
        >移除</Button
      >
    </div>
    <Button
      v-if="levels.length < maxApprovalLevels"
      size="small"
      class="approval-add"
      :disabled="disabled"
      @click="levels = [...levels, []]"
      >{{ levels.length ? '增加一级' : '添加审批' }}</Button
    >
  </div>
</template>

<style scoped>
.approval-levels {
  display: grid;
  gap: var(--related-gap);
}
.approval-level {
  display: grid;
  grid-template-columns: 48px minmax(0, 1fr) auto;
  align-items: center;
  gap: var(--related-gap);
}
.approval-add {
  justify-self: start;
}
</style>
