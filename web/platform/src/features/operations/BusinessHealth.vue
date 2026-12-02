<script setup lang="ts">
import { onScopeDispose, shallowRef, watch } from 'vue';
import { RouterLink } from 'vue-router';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { formatTime } from '@starbeacon/shared/types.ts';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';
import { session } from '../../session';

interface WorkHealth {
  waiting: number;
  running: number;
  succeeded: number;
  failed: number;
  uncertain: number;
  oldest_waiting_at: string | null;
}
interface Health {
  observed_at: string;
  window_start: string;
  enabled_models: number;
  models: WorkHealth;
  notifications: WorkHealth;
  connector_ready: number;
  connector_issue: number;
}
const pending = shallowRef(false);
const error = shallowRef('');
const result = shallowRef<Health>();
let controller: AbortController | undefined;

async function load() {
  controller?.abort();
  const request = new AbortController();
  controller = request;
  pending.value = true;
  error.value = '';
  try {
    const value = await session.api.request<Health>('/platform/business-health', { signal: request.signal });
    if (!value?.models || !value.notifications) throw new Error('业务健康回执不完整。');
    if (!request.signal.aborted) result.value = value;
  } catch (e) {
    if (!request.signal.aborted) error.value = e instanceof Error ? e.message : '业务健康读取失败';
  } finally {
    if (controller === request) pending.value = false;
  }
}
watch(
  () => session.current.value?.tenant_id,
  () => {
    result.value = undefined;
    void load();
  },
  { immediate: true },
);
onScopeDispose(() => controller?.abort());
</script>

<template>
  <section class="panel">
    <div class="panel-header">
      <h2>业务链路</h2>
      <span v-if="result" class="page-description">观测时间 {{ formatTime(result.observed_at) }}</span>
      <a-button size="small" :loading="pending" @click="load">刷新业务状态</a-button>
    </div>
    <StatePanel :loading="pending" :error="error" @retry="load">
      <div v-if="result" class="panel-body business-grid">
        <section>
          <h3><RouterLink class="record-link" to="/ai/models">模型作业</RouterLink></h3>
          <p v-if="result.enabled_models === 0">模型未配置或未启用</p>
          <p>
            启用模型 {{ formatNumber(result.enabled_models) }} · 排队 {{ formatNumber(result.models.waiting) }} · 运行
            {{ formatNumber(result.models.running) }}
          </p>
          <p>
            近 24 小时完成 {{ formatNumber(result.models.succeeded) }} · 失败 {{ formatNumber(result.models.failed) }} ·
            结果未知 {{ formatNumber(result.models.uncertain) }}
          </p>
          <p v-if="result.models.oldest_waiting_at">最早排队 {{ formatTime(result.models.oldest_waiting_at) }}</p>
        </section>
        <section>
          <h3><RouterLink class="record-link" to="/response/devices">联动设备</RouterLink></h3>
          <p v-if="result.connector_ready + result.connector_issue === 0">当前无设备观测</p>
          <p v-else>
            正常 {{ formatNumber(result.connector_ready) }} · 需关注 {{ formatNumber(result.connector_issue) }}
          </p>
        </section>
        <section>
          <h3><RouterLink class="record-link" to="/notifications/deliveries">通知投递</RouterLink></h3>
          <p>
            待发送 {{ formatNumber(result.notifications.waiting) }} · 发送中
            {{ formatNumber(result.notifications.running) }}
          </p>
          <p>
            近 24 小时渠道受理及传输写入 {{ formatNumber(result.notifications.succeeded) }} · 失败
            {{ formatNumber(result.notifications.failed) }} · 结果未知
            {{ formatNumber(result.notifications.uncertain) }}
          </p>
          <p v-if="result.notifications.oldest_waiting_at">
            最早排队 {{ formatTime(result.notifications.oldest_waiting_at) }}
          </p>
        </section>
      </div>
    </StatePanel>
  </section>
</template>

<style scoped>
.business-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: var(--related-gap);
}
.business-grid h3 {
  margin-block: 0 var(--related-gap);
}
.business-grid p {
  margin-block: 0;
}
.business-grid p + p {
  margin-top: var(--related-gap);
}
</style>
