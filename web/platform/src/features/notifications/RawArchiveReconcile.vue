<script setup lang="ts">
import { computed, onScopeDispose, shallowRef, watch } from 'vue';
import { Modal as AModal, Popconfirm as APopconfirm, Segmented as ASegmented } from 'ant-design-vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import { tablePagination } from '@starbeacon/shared/pagination.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';
import { session } from '../../session';
import { receiptNames } from './notifications';

interface Hour {
  hour: string;
  stored: number;
  sent: number;
  frames: number;
  resent: number;
}
interface Resend {
  id: string;
  reason: 'gap' | 'manual';
  start: string;
  end: string;
  state: 'queued' | 'running' | 'completed' | 'cancelled';
  code?: string;
  events: number;
  created_at: string;
  finished_at: string | null;
}

// 逐小时对照平台保存与已发送的数量，缺少的部分可以从平台保存的原文补发。
const props = defineProps<{ channel: { channel_id: string; channel_name: string } }>();
const emit = defineEmits<{ close: [] }>();
const message = useFeedback();
const pending = shallowRef(true),
  busy = shallowRef(false),
  error = shallowRef(''),
  actionError = shallowRef(''),
  range = shallowRef(24),
  hours = shallowRef<Hour[]>([]),
  resends = shallowRef<Resend[]>([]),
  chosen = shallowRef<string[]>([]);
const base = computed(() => `/notifications/raw-archives/${encodeURIComponent(props.channel.channel_id)}`);
let controller: AbortController | undefined, timer: ReturnType<typeof setTimeout> | undefined;
async function load(quiet = false) {
  controller?.abort();
  clearTimeout(timer);
  const call = new AbortController();
  controller = call;
  if (!quiet) pending.value = true;
  try {
    const value = await session.api.request<{ items: Hour[]; resends: Resend[] }>(
      `${base.value}/hours?hours=${range.value}`,
      { signal: call.signal },
    );
    if (call.signal.aborted) return;
    hours.value = value.items;
    resends.value = value.resends;
    error.value = '';
    if (active.value) timer = setTimeout(() => void load(true), 4000);
  } catch (cause) {
    if (!call.signal.aborted) error.value = cause instanceof Error ? cause.message : '对账数据读取失败';
  } finally {
    if (controller === call) pending.value = false;
  }
}
watch(range, () => {
  chosen.value = [];
  void load();
});
void load();
onScopeDispose(() => {
  controller?.abort();
  clearTimeout(timer);
});
const active = computed(() => resends.value.find(item => item.state === 'queued' || item.state === 'running'));
const hour = 3600e3;
// 当前小时仍在接收，数量还会变化。
const current = (item: Hour) => Date.parse(item.hour) + hour > Date.now();
const missing = (item: Hour) => (item.resent >= item.stored ? 0 : Math.max(0, item.stored - item.sent - item.resent));
function state(item: Hour) {
  if (!item.stored && !item.sent) return { label: '没有数据', tone: 'neutral' as const };
  if (missing(item))
    return current(item) ? { label: '接收中', tone: 'info' as const } : { label: '有缺口', tone: 'warning' as const };
  return { label: '一致', tone: 'success' as const };
}
const gaps = computed(() => hours.value.filter(item => missing(item) && !current(item)));
const columns = [
  { title: '小时', key: 'hour', width: 170 },
  { title: '平台保存', key: 'stored', width: 110, align: 'right' as const },
  { title: '已发送', key: 'sent', width: 110, align: 'right' as const },
  { title: '补发', key: 'resent', width: 100, align: 'right' as const },
  { title: '分帧', key: 'frames', width: 100, align: 'right' as const },
  { title: '核对', key: 'state', width: 100 },
];
const selection = computed(() => ({
  selectedRowKeys: chosen.value,
  onChange: (keys: (string | number)[]) => (chosen.value = keys.map(String)),
  getCheckboxProps: (item: Hour) => ({ disabled: !item.stored }),
}));
// 补发按一个连续时间段执行，中间没有选中的小时也会包含在内。
const span = computed(() => {
  const times = chosen.value.map(value => Date.parse(value)).sort((a, b) => a - b);
  if (!times.length) return;
  return {
    start: new Date(times[0]!).toISOString(),
    end: new Date(times.at(-1)! + hour).toISOString(),
    count: hours.value
      .filter(item => Date.parse(item.hour) >= times[0]! && Date.parse(item.hour) <= times.at(-1)!)
      .reduce((sum, item) => sum + item.stored, 0),
  };
});
async function act(run: () => Promise<unknown>, done: string) {
  if (busy.value) return;
  busy.value = true;
  actionError.value = '';
  try {
    await run();
    message.success(done);
    chosen.value = [];
    await load(true);
  } catch (cause) {
    actionError.value = cause instanceof Error ? cause.message : '操作没有完成，请重试';
  } finally {
    busy.value = false;
  }
}
const resend = () =>
  span.value &&
  act(
    () =>
      session.api.request(`${base.value}/resends`, {
        method: 'POST',
        body: { start: span.value!.start, end: span.value!.end },
      }),
    '已开始补发',
  );
const cancel = (item: Resend) =>
  act(
    () => session.api.request(`${base.value}/resends/${encodeURIComponent(item.id)}/cancel`, { method: 'POST' }),
    '补发已取消',
  );
const states = { queued: '等待中', running: '进行中', completed: '已完成', cancelled: '已取消' } as const;
const tones = { queued: 'info', running: 'info', completed: 'success', cancelled: 'neutral' } as const;
const detail = (item: Resend) => (item.code ? (receiptNames[item.code] ?? '稍后重试') : '');
</script>

<template>
  <a-modal
    :open="true"
    :title="`核对与补发 · ${channel.channel_name}`"
    :width="860"
    :footer="null"
    @cancel="emit('close')"
  >
    <div class="reconcile-bar">
      <ASegmented
        v-model:value="range"
        :options="[
          { label: '24 小时', value: 24 },
          { label: '3 天', value: 72 },
          { label: '7 天', value: 168 },
        ]"
      />
      <a-button size="small" :disabled="!gaps.length" @click="chosen = gaps.map(item => item.hour)"
        >选中有缺口的 {{ gaps.length }} 小时</a-button
      >
      <a-popconfirm
        v-if="span"
        :title="`从 ${formatTime(span.start)} 到 ${formatTime(span.end)} 重新发送约 ${formatNumber(span.count)} 条？接收端可能收到重复内容，按 event_id 去重。`"
        ok-text="开始补发"
        cancel-text="取消"
        @confirm="resend"
        ><a-button type="primary" size="small" :loading="busy" :disabled="!!active"
          >补发选中的时间</a-button
        ></a-popconfirm
      >
    </div>
    <a-alert v-if="actionError" type="error" show-icon :message="actionError" class="section-gap" />
    <StatePanel
      :loading="pending && !hours.length"
      :error="error"
      :empty="!hours.length"
      description="没有可以核对的数据。"
      @retry="load()"
    >
      <ListTable
        :columns="columns"
        :data-source="hours"
        row-key="hour"
        size="small"
        :row-selection="selection"
        :pagination="tablePagination()"
        :scroll="{ x: 740 }"
      >
        <template #bodyCell="{ column, record }">
          <span v-if="column.key === 'hour'">{{ formatTime(record.hour) }}</span>
          <StatusTag
            v-else-if="column.key === 'state'"
            :value="state(record as Hour).label"
            :tone="state(record as Hour).tone"
          />
          <template v-else>{{ formatNumber(record[column.key as 'stored']) }}</template>
        </template>
      </ListTable>
    </StatePanel>
    <section v-if="resends.length" class="reconcile-history">
      <h3>补发记录</h3>
      <ul>
        <li v-for="item in resends" :key="item.id">
          <StatusTag :value="states[item.state]" :tone="tones[item.state]" />
          <span
            >{{ item.reason === 'gap' ? '缓冲溢出后自动补发' : '人工补发' }} · {{ formatTime(item.start) }} 至
            {{ formatTime(item.end) }} · 已发送 {{ formatNumber(item.events) }} 条</span
          >
          <span v-if="detail(item)" class="muted">{{ detail(item) }}</span>
          <a-button
            v-if="item.state === 'queued' || item.state === 'running'"
            type="link"
            size="small"
            :disabled="busy"
            @click="cancel(item)"
            >取消</a-button
          >
        </li>
      </ul>
    </section>
    <p class="muted reconcile-note">
      每小时结束后，平台会向接收端发送一条核对消息（<code>raw.archive.checkpoint.v1</code>），写明这一小时应收到的事件数。接收端按
      <code>received_at</code> 归入小时，对不同的 <code>event_id</code> 计数后比较。
    </p>
  </a-modal>
</template>

<style scoped>
.reconcile-bar {
  display: flex;
  flex-wrap: wrap;
  gap: var(--field-gap);
  align-items: center;
  margin-bottom: var(--related-gap);
}
.reconcile-history h3 {
  margin: var(--section-gap) 0 var(--related-gap);
  font-size: 14px;
}
.reconcile-history ul {
  display: grid;
  gap: 6px;
  max-height: 180px;
  margin: 0;
  padding: 0;
  overflow: auto;
  list-style: none;
}
.reconcile-history li {
  display: flex;
  flex-wrap: wrap;
  gap: 4px var(--field-gap);
  align-items: center;
  font-size: 13px;
}
.reconcile-note {
  margin: var(--section-gap) 0 0;
  font-size: 12px;
}
</style>
