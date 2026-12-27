<script setup lang="ts">
import { computed, shallowRef, watch } from 'vue';
import { Modal, Select } from 'ant-design-vue';
import {
  generativeProvider,
  modelPurposes,
  type ModelProvider,
  type ModelPurpose,
  type ModelRoute,
  type ModelRouteChange,
} from './models';

const props = defineProps<{
  providers: readonly ModelProvider[];
  routes: readonly ModelRoute[];
  pending: boolean;
  error: string;
}>();
const emit = defineEmits<{ save: [change: ModelRouteChange]; close: [] }>();
const purpose = shallowRef<ModelPurpose>('triage');
const provider = shallowRef('');
const route = computed(() => props.routes.find(row => row.purpose === purpose.value));
const providers = computed(() =>
  props.providers.filter(item => (purpose.value === 'triage' ? item.enabled : generativeProvider(item))),
);
const options = computed(() => [
  { value: '', label: '手动选择模型' },
  ...providers.value.map(item => ({ value: item.id, label: `${item.name} · ${item.model}` })),
]);
watch(
  [purpose, route],
  () => {
    provider.value = route.value?.provider_id ?? '';
  },
  { immediate: true },
);
const canSave = computed(
  () =>
    !props.pending &&
    provider.value !== (route.value?.provider_id ?? '') &&
    options.value.some(item => item.value === provider.value),
);
function save() {
  if (canSave.value)
    emit('save', {
      purpose: purpose.value,
      provider_id: provider.value,
      expected_revision: route.value?.revision ?? 0,
    });
}
</script>

<template>
  <Modal
    :open="true"
    title="模型任务路由"
    :width="530"
    :footer="null"
    :closable="!pending"
    :keyboard="!pending"
    @cancel="emit('close')"
  >
    <a-alert v-if="error" class="section-gap" type="error" show-icon :message="error" />
    <p class="page-description section-gap">各工作区默认选中已配置的模型。提交后作业使用所选模型的固定修订。</p>
    <a-form :model="{ purpose, provider }" layout="vertical" @finish="save">
      <a-form-item label="任务" html-for="model-route-purpose">
        <Select
          id="model-route-purpose"
          v-model:value="purpose"
          :disabled="pending"
          :options="Object.entries(modelPurposes).map(([value, label]) => ({ value, label }))"
        />
      </a-form-item>
      <a-form-item label="默认模型" html-for="model-route-provider">
        <Select id="model-route-provider" v-model:value="provider" :disabled="pending" :options="options" />
      </a-form-item>
      <a-alert
        v-if="route?.provider_id && !providers.some(item => item.id === route?.provider_id)"
        class="section-gap"
        type="warning"
        show-icon
        message="当前默认模型不可用，请重新选择。"
      />
      <div class="dialog-actions">
        <a-button :disabled="pending" @click="emit('close')">取消</a-button>
        <a-button type="primary" html-type="submit" :disabled="!canSave" :loading="pending">保存路由</a-button>
      </div>
    </a-form>
  </Modal>
</template>
