<script setup lang="ts">
import { computed, onScopeDispose, shallowRef, watch } from 'vue';
import { Select as ASelect } from 'ant-design-vue';
import type { ApiClient } from '@starbeacon/shared/api.ts';
import { packetCapture, validPacketPage } from '@starbeacon/shared/packetArchives.ts';
import { formatTime, type ReplaySample } from '@starbeacon/shared/types.ts';
import { formatBytes, formatNumber } from '@starbeacon/shared/utils/format.ts';

// 按捕获时间或样本名称选择取证对象，不需要抄写编号。
const props = defineProps<{ api: ApiClient; kind: 'archive' | 'sample'; label: string }>();
const model = defineModel<string>({ required: true });
const rows = shallowRef<{ value: string; label: string }[]>([]),
  pending = shallowRef(false);
let controller: AbortController | undefined;
const clock = (value: string) => formatTime(value).slice(11, 16);
async function archives(signal: AbortSignal) {
  const page = await props.api.request<unknown>('/packet-archives?limit=100', { signal });
  if (!validPacketPage(page, false, 100)) return [];
  return page.items.flatMap(row => {
    const capture = packetCapture(row);
    if (row.state !== 'ready' || !capture.packets) return [];
    const time = formatTime(capture.started_at).slice(5, 16) + '–' + clock(capture.ended_at);
    const label = [time, capture.interface, formatNumber(capture.packets) + ' 包', formatBytes(row.raw_bytes)];
    return [{ value: row.id, label: label.join(' · ') }];
  });
}
async function samples(signal: AbortSignal) {
  const page = await props.api.request<{ items: ReplaySample[] }>('/replay/samples', { signal });
  return page.items.map(row => ({ value: row.id, label: `${row.name} · ${formatBytes(row.size)}` }));
}
watch(
  () => props.kind,
  async kind => {
    controller?.abort();
    const current = new AbortController();
    controller = current;
    rows.value = [];
    pending.value = true;
    try {
      const found = kind === 'archive' ? await archives(current.signal) : await samples(current.signal);
      if (!current.signal.aborted) rows.value = found;
    } catch {
      // 列表读取失败时仍可用从归档带入的编号。
    } finally {
      if (controller === current) pending.value = false;
    }
  },
  { immediate: true },
);
onScopeDispose(() => controller?.abort());
const options = computed(() =>
  model.value && !rows.value.some(row => row.value === model.value)
    ? [{ value: model.value, label: model.value }, ...rows.value]
    : rows.value,
);
</script>

<template>
  <ASelect
    :value="model || undefined"
    :aria-label="label"
    :options="options"
    :loading="pending"
    show-search
    option-filter-prop="label"
    :placeholder="kind === 'archive' ? '按捕获时间选择，可输入筛选' : '选择已上传的样本'"
    :not-found-content="pending ? '正在读取' : '没有可用的记录'"
    @update:value="value => (model = typeof value === 'string' ? value : '')"
  />
</template>
