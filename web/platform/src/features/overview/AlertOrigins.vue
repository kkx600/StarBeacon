<script setup lang="ts">
import { computed, onScopeDispose, shallowRef, watch } from 'vue';
import { useRouter } from 'vue-router';
import { countryName } from '../../addressInfo';
import IPAddress from '../../components/IPAddress.vue';
import RankList from './RankList.vue';
import { session } from '../../session';
import { readOrigins, type AlertOrigins } from './origins';

const props = defineProps<{ window: { start: string; end: string } }>();
const router = useRouter();
const data = shallowRef<AlertOrigins>(),
  error = shallowRef('');
watch(
  () => [props.window.start, props.window.end],
  async (_value, _old, onCleanup) => {
    const current = new AbortController();
    onCleanup(() => current.abort());
    try {
      const value = await session.api.request<unknown>('/overview/origins', {
        method: 'POST',
        body: { start: props.window.start, end: props.window.end },
        signal: current.signal,
      });
      if (current.signal.aborted) return;
      data.value = readOrigins(value);
      error.value = '';
    } catch (cause) {
      if (!current.signal.aborted) error.value = cause instanceof Error ? cause.message : '来源统计读取失败';
    }
  },
  { immediate: true },
);
onScopeDispose(() => (data.value = undefined));
const regions = computed(
  () =>
    data.value?.regions.slice(0, 8).map(row => ({
      key: row.province || countryName(row.code, row.country) || '未知地区',
      label: row.province || countryName(row.code, row.country) || '未知地区',
      count: row.count,
    })) ?? [],
);
const addresses = (rows?: readonly { address: string; count: number }[]) =>
  rows?.slice(0, 8).map(row => ({ key: row.address, label: '查看 ' + row.address + ' 的告警', count: row.count })) ??
  [];
function investigate(field: 'source_ip' | 'destination_ip', address: string) {
  void router.push({ path: '/alerts/list', query: { ...props.window, [field]: address } });
}
</script>

<template>
  <div class="alert-origins">
    <section
      v-for="panel in [
        { title: '告警来源', field: 'source_ip' as const, rows: addresses(data?.sources) },
        { title: '告警目标', field: 'destination_ip' as const, rows: addresses(data?.targets) },
      ]"
      :key="panel.title"
      class="panel"
    >
      <div class="panel-header">
        <h2>{{ panel.title }}</h2>
      </div>
      <RankList
        :rows="panel.rows"
        :empty="error || '该时间范围内没有告警'"
        selectable
        @select="investigate(panel.field, $event.key)"
      >
        <template #label="{ row }"><IPAddress :ip="row.key" inline /></template>
      </RankList>
    </section>
    <section class="panel">
      <div class="panel-header">
        <h2>涉及地区</h2>
        <span class="muted">外部地址</span>
      </div>
      <RankList :rows="regions" :empty="error || '没有外部地址参与的告警'" />
    </section>
  </div>
</template>

<style scoped>
.alert-origins {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: var(--section-gap);
  margin-bottom: var(--section-gap);
}
.alert-origins .panel {
  margin: 0;
}
</style>
