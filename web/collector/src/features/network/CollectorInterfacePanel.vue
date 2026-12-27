<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref, shallowRef } from 'vue';
import type { CaptureConfig, NetworkInterface } from '@starbeacon/shared/types.ts';
import { mirrorInterfaces, validHostTrend, type HostTrend } from '@starbeacon/shared/hostMetrics.ts';
import { useAutoRefresh } from '@starbeacon/shared/composables/useAutoRefresh.ts';
import InterfaceTable from './InterfaceTable.vue';
import InterfaceConfigDialog from './InterfaceConfigDialog.vue';
const emit = defineEmits<{ changed: [] }>();
const configuring = shallowRef('');
const props = defineProps<{
  interfaces: NetworkInterface[];
  capture?: CaptureConfig | null;
  load?: (signal: AbortSignal) => Promise<unknown>; // 未提供时只显示网卡，不显示速率
}>();
const trend = shallowRef<HostTrend>(),
  failed = ref(false);
const mirrors = computed(() => mirrorInterfaces(props.capture));
let controller: AbortController | undefined;
async function refresh() {
  if (!props.load) return;
  controller?.abort();
  const current = new AbortController();
  controller = current;
  try {
    const result = await props.load(current.signal);
    if (current.signal.aborted) return;
    if (!validHostTrend(result)) throw new Error('网卡速率未能完整返回');
    trend.value = result;
    failed.value = false;
  } catch {
    // 速率读取失败时清空，避免把旧速率当作当前流量。
    if (!current.signal.aborted) {
      trend.value = undefined;
      failed.value = true;
    }
  }
}
useAutoRefresh(refresh, { seconds: () => 5 });
onMounted(refresh);
onScopeDispose(() => controller?.abort());
</script>
<template>
  <section class="panel">
    <div class="panel-header interface-header">
      <h2>网卡列表</h2>
      <span v-if="load" class="page-description">{{
        failed ? '暂时无法读取网卡速率，正在重试' : '速率每 5 秒更新，峰值取最近 10 分钟'
      }}</span>
    </div>
    <InterfaceTable
      :items="interfaces"
      :samples="trend?.items ?? []"
      :mirrors="mirrors"
      @configure="configuring = $event"
    />
    <InterfaceConfigDialog
      v-if="configuring"
      :key="configuring"
      :name="configuring"
      @close="configuring = ''"
      @saved="emit('changed')"
    />
  </section>
</template>
<style scoped>
.interface-header {
  display: flex;
  align-items: baseline;
  gap: var(--section-gap);
}
</style>
