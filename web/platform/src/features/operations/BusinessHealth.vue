<script setup lang="ts">
import { computed, onScopeDispose, shallowRef, watch } from 'vue';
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
const groups = computed(() => {
  const value = result.value;
  if (!value) return [];
  const { models, notifications } = value;
  return [
    {
      title: '模型作业',
      to: '/ai/models',
      note: value.enabled_models ? '' : '模型未配置或未启用',
      oldest: models.oldest_waiting_at,
      items: [
        { label: '启用模型', count: value.enabled_models },
        { label: '排队', count: models.waiting },
        { label: '运行', count: models.running },
        { label: '24 小时完成', count: models.succeeded },
        { label: '失败', count: models.failed, tone: 'danger' },
        { label: '结果未知', count: models.uncertain, tone: 'warning' },
      ],
    },
    {
      title: '通知投递',
      to: '/notifications/deliveries',
      note: '',
      oldest: notifications.oldest_waiting_at,
      items: [
        { label: '待发送', count: notifications.waiting },
        { label: '发送中', count: notifications.running },
        { label: '24 小时送达渠道', count: notifications.succeeded },
        { label: '失败', count: notifications.failed, tone: 'danger' },
        { label: '结果未知', count: notifications.uncertain, tone: 'warning' },
      ],
    },
    {
      title: '联动设备',
      to: '/response/devices',
      note: value.connector_ready + value.connector_issue ? '' : '当前无设备观测',
      oldest: null,
      items: [
        { label: '正常', count: value.connector_ready },
        { label: '需关注', count: value.connector_issue, tone: 'warning' },
      ],
    },
  ];
});
</script>

<template>
  <section class="panel">
    <div class="panel-header">
      <div class="heading-with-help">
        <h2>业务链路</h2>
        <span v-if="result" class="page-description">观测时间 {{ formatTime(result.observed_at) }}</span>
      </div>
      <a-button type="link" size="small" :loading="pending" @click="load">刷新业务状态</a-button>
    </div>
    <StatePanel :loading="pending" :error="error" @retry="load">
      <div v-if="result" class="panel-body business-grid">
        <section v-for="group in groups" :key="group.title">
          <h3>
            <RouterLink class="record-link" :to="group.to">{{ group.title }}</RouterLink>
          </h3>
          <p v-if="group.note" class="muted">{{ group.note }}</p>
          <dl v-else>
            <div v-for="item in group.items" :key="item.label">
              <dt>{{ item.label }}</dt>
              <dd :data-tone="item.count ? item.tone : undefined">{{ formatNumber(item.count) }}</dd>
            </div>
          </dl>
          <p v-if="group.oldest" class="muted">最早排队 {{ formatTime(group.oldest) }}</p>
        </section>
      </div>
    </StatePanel>
  </section>
</template>

<style scoped>
.business-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: var(--section-gap);
}
.business-grid > section {
  min-width: 0;
  padding: var(--section-gap);
  border: 1px solid var(--line);
  border-radius: 8px;
}
.business-grid h3,
.business-grid p {
  margin: 0 0 var(--related-gap);
}
.business-grid p:last-child {
  margin: var(--related-gap) 0 0;
}
.business-grid dl {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: var(--related-gap);
  margin: 0;
}
.business-grid dt {
  color: var(--muted);
  font-size: 12px;
}
.business-grid dd {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}
.business-grid dd[data-tone='danger'] {
  color: var(--danger);
}
.business-grid dd[data-tone='warning'] {
  color: var(--warning);
}
</style>
