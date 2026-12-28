<script setup lang="ts">
import { reactive, shallowRef } from 'vue';
import { Alert, Button, Checkbox, Input, InputNumber, Modal } from 'ant-design-vue';
import { ApiError } from '@starbeacon/shared/api.ts';
import { session } from '../../session';
import { validUpgradeRollout, type UpgradeProduct, type UpgradeRollout, type UpgradeSpec } from './upgradeRollout';

const props = defineProps<{ product: UpgradeProduct; version: string; sensors: readonly { id: string }[] }>();
const emit = defineEmits<{ created: [UpgradeRollout]; close: [] }>();
const total = props.sensors.length;
const form = reactive({
  name: props.product === 'collector' ? `升级采集器到 ${props.version}` : '升级检测引擎',
  canary: 1,
  batch: Math.min(10, Math.max(1, total - 1)),
  observe: 120,
  timeout: 60,
  rollback: true,
});
const id = 'upgrade_' + crypto.randomUUID().replaceAll('-', '');
const busy = shallowRef(false);
const error = shallowRef('');

async function submit() {
  if (busy.value) return;
  busy.value = true;
  error.value = '';
  const spec: UpgradeSpec = {
    name: form.name.trim(),
    product: props.product,
    ...(props.product === 'collector' ? { version: props.version } : {}),
    sensors: props.sensors.map(item => item.id),
    auto_rollback: form.rollback,
    canary_count: form.canary,
    batch_size: form.batch,
    observation_seconds: form.observe,
    timeout_seconds: form.timeout * 60,
  };
  try {
    // 编号在打开表单时生成，提交结果未知时重试不会重复创建。
    const value = await session.api.request<unknown>('/upgrade-rollouts', { method: 'POST', body: { id, spec } });
    if (!validUpgradeRollout(value) || value.id !== id) throw new Error('升级任务没有完整返回，请重试。');
    emit('created', value);
  } catch (cause) {
    error.value =
      cause instanceof ApiError || cause instanceof Error ? cause.message : '提交失败，请重试。重试不会重复创建。';
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <Modal
    open
    :title="product === 'collector' ? '分批升级采集器' : '分批升级检测引擎'"
    :width="560"
    :mask-closable="!busy"
    :closable="!busy"
    :footer="null"
    @cancel="emit('close')"
  >
    <form class="rollout-form" @submit.prevent="submit">
      <Alert v-if="error" type="error" show-icon :message="error" />
      <p>
        共 {{ total }} 台。<template v-if="product === 'collector'">目标版本 {{ version }}。</template
        ><template v-else>每台主机从自己的软件源取得最新的 Suricata，没有更新的版本时不改动。</template>
        升级中的采集器会暂停采集一到几分钟。
      </p>
      <label>任务名称<Input v-model:value="form.name" :maxlength="128" :disabled="busy" /></label>
      <div class="rollout-grid">
        <label
          >首批台数<InputNumber
            v-model:value="form.canary"
            :min="1"
            :max="Math.min(20, total)"
            :precision="0"
            :disabled="busy"
        /></label>
        <label
          >之后每批台数<InputNumber v-model:value="form.batch" :min="1" :max="20" :precision="0" :disabled="busy"
        /></label>
        <label
          >每批观察（秒）<InputNumber
            v-model:value="form.observe"
            :min="30"
            :max="3600"
            :precision="0"
            :disabled="busy"
        /></label>
        <label
          >执行期限（分钟）<InputNumber
            v-model:value="form.timeout"
            :min="Math.max(5, Math.ceil((form.observe + 1) / 60))"
            :max="1440"
            :precision="0"
            :disabled="busy"
        /></label>
      </div>
      <Checkbox v-model:checked="form.rollback" :disabled="busy">升级后运行异常时，自动回到原来的版本</Checkbox>
      <p class="field-hint">
        异常包括没有心跳、检测引擎没有检测、内存或处理器超过告警线、丢包率明显升高，持续 1
        分钟才处理。任何一台失败或异常，后面的批次都不再开始。
      </p>
      <div class="rollout-actions">
        <Button :disabled="busy" @click="emit('close')">取消</Button>
        <Button type="primary" html-type="submit" :loading="busy" :disabled="!form.name.trim()">开始升级</Button>
      </div>
    </form>
  </Modal>
</template>

<style scoped>
.rollout-form,
.rollout-form label:not(.ant-checkbox-wrapper) {
  display: grid;
  gap: 8px;
}
.rollout-form {
  gap: var(--related-gap);
}
.rollout-form p {
  margin: 0;
}
.rollout-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: var(--field-gap);
}
.rollout-grid :deep(.ant-input-number) {
  width: 100%;
}
.rollout-actions {
  display: flex;
  justify-content: flex-end;
  gap: var(--field-gap);
}
</style>
