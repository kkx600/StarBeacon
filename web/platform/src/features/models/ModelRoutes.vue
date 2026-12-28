<script setup lang="ts">
import { computed } from 'vue';
import { Select } from 'ant-design-vue';
import {
  generativeProvider,
  modelPurposes,
  type ModelProvider,
  type ModelPurpose,
  type ModelRoute,
  type ModelRouteChange,
} from './models';

// 每项用途直接选择默认模型，选中即保存。
const props = defineProps<{
  providers: readonly ModelProvider[];
  routes: readonly ModelRoute[];
  disabled: boolean;
}>();
const emit = defineEmits<{ save: [change: ModelRouteChange] }>();
const hints: Record<ModelPurpose, string> = {
  triage: '判断告警是否需要处理',
  chat: '回答问题、分析附件',
  report: '为日报、周报撰写总结',
  rule_generation: '起草检测规则',
  playbook_draft: '起草响应流程',
  plugin_generation: '根据接口文档生成插件',
};
const rows = computed(() =>
  (Object.keys(modelPurposes) as ModelPurpose[]).map(purpose => {
    const route = props.routes.find(item => item.purpose === purpose);
    const usable = props.providers.filter(item => (purpose === 'triage' ? item.enabled : generativeProvider(item)));
    return {
      purpose,
      route,
      value: route?.provider_id || undefined,
      missing: !!route?.provider_id && !usable.some(item => item.id === route.provider_id),
      options: usable.map(item => ({ value: item.id, label: item.name })),
    };
  }),
);
function choose(row: (typeof rows.value)[number], value: unknown) {
  const provider = typeof value === 'string' ? value : '';
  if (provider !== (row.value ?? ''))
    emit('save', { purpose: row.purpose, provider_id: provider, expected_revision: row.route?.revision ?? 0 });
}
</script>

<template>
  <div class="model-routes">
    <div v-for="row in rows" :key="row.purpose" class="model-route">
      <div>
        <strong>{{ modelPurposes[row.purpose] }}</strong>
        <small>{{ hints[row.purpose] }}</small>
      </div>
      <Select
        :value="row.missing ? undefined : row.value"
        :aria-label="`${modelPurposes[row.purpose]}使用的模型`"
        :placeholder="
          row.missing
            ? '原模型已停用，请重新选择'
            : row.purpose === 'report'
              ? '不使用模型，只出统计结果'
              : '默认使用第一个可用模型'
        "
        :status="row.missing ? 'warning' : undefined"
        :options="row.options"
        :disabled="disabled"
        allow-clear
        @update:value="value => choose(row, value)"
      />
    </div>
  </div>
</template>

<style scoped>
.model-routes {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
  gap: 12px 24px;
}
.model-route {
  display: grid;
  grid-template-columns: 132px minmax(0, 1fr);
  gap: var(--field-gap);
  align-items: center;
}
.model-route > div {
  display: grid;
}
.model-route strong {
  font-size: 14px;
}
.model-route small {
  font-size: 12px;
  color: var(--muted);
  white-space: nowrap;
}
</style>
