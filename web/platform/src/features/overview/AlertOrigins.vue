<script setup lang="ts">
import { computed, onScopeDispose, shallowRef, watch } from 'vue';
import { useRouter } from 'vue-router';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';
import { countryName } from '../../addressInfo';
import IPAddress from '../../components/IPAddress.vue';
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
      name: row.province || countryName(row.code, row.country) || '未知地区',
      count: row.count,
    })) ?? [],
);
const share = (count: number, top?: number) => `${(100 * count) / Math.max(1, top ?? 0)}%`;
function investigate(field: 'source_ip' | 'destination_ip', address: string) {
  void router.push({ path: '/alerts/list', query: { ...props.window, [field]: address } });
}
</script>

<template>
  <div class="alert-origins">
    <section
      v-for="panel in [
        { title: '告警来源', field: 'source_ip' as const, rows: data?.sources ?? [] },
        { title: '告警目标', field: 'destination_ip' as const, rows: data?.targets ?? [] },
      ]"
      :key="panel.title"
      class="panel"
    >
      <div class="panel-header">
        <h2>{{ panel.title }}</h2>
      </div>
      <ol v-if="panel.rows.length">
        <li
          v-for="row in panel.rows.slice(0, 8)"
          :key="row.address"
          :style="{ '--share': share(row.count, panel.rows[0]?.count) }"
        >
          <button
            type="button"
            :title="'查看 ' + row.address + ' 的告警'"
            @click="investigate(panel.field, row.address)"
          >
            <IPAddress :ip="row.address" inline />
          </button>
          <strong>{{ formatNumber(row.count) }}</strong>
        </li>
      </ol>
      <p v-else class="muted origins-empty">{{ error || '该时间范围内没有告警' }}</p>
    </section>
    <section class="panel">
      <div class="panel-header">
        <h2>涉及地区</h2>
        <span class="muted">外部地址</span>
      </div>
      <ol v-if="regions.length">
        <li v-for="row in regions" :key="row.name" :style="{ '--share': share(row.count, regions[0]?.count) }">
          <span>{{ row.name }}</span><strong>{{ formatNumber(row.count) }}</strong>
        </li>
      </ol>
      <p v-else class="muted origins-empty">{{ error || '没有外部地址参与的告警' }}</p>
    </section>
  </div>
</template>

<style scoped>
.alert-origins {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
  margin-bottom: var(--section-gap);
}
.alert-origins .panel {
  min-width: 0;
  margin: 0;
}
.alert-origins ol {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 6px;
  margin: 0;
  padding: 0 var(--panel-inset) var(--panel-inset);
  list-style: none;
}
.alert-origins li {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: var(--section-gap);
  padding-bottom: 5px;
  background: linear-gradient(var(--primary), var(--primary)) left bottom / var(--share) 2px no-repeat;
}
.alert-origins button {
  min-width: 0;
  overflow: hidden;
  padding: 0;
  border: 0;
  background: none;
  color: var(--text);
  text-align: left;
  cursor: pointer;
}
.alert-origins button:hover,
.alert-origins button:focus-visible {
  color: var(--link);
}
.origins-empty {
  min-height: 116px;
  display: grid;
  place-items: center;
  margin: 0;
}
</style>
