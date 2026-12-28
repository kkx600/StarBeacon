<script setup lang="ts">
import { computed } from 'vue';
import { protocolGroupName } from '@starbeacon/shared/protocolNames.ts';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';
import type { ProtocolCount } from './traffic';

const props = defineProps<{ items: readonly ProtocolCount[]; selected?: string; unit?: string }>();
const emit = defineEmits<{ select: [protocol: string] }>();
const limit = 9;
const total = computed(() => props.items.reduce((sum, item) => sum + item.count, 0));
const share = (count: number) => {
  const value = (100 * count) / Math.max(1, total.value);
  return value > 0 && value < 0.1 ? '<0.1%' : `${value.toFixed(1)}%`;
};
const known = computed(() => props.items.filter(item => item.protocol).sort((a, b) => b.count - a.count));
const others = computed(() => known.value.slice(limit).reduce((sum, item) => sum + item.count, 0));
const missing = computed(() => props.items.find(item => !item.protocol)?.count ?? 0);
</script>

<template>
  <section v-if="total" class="panel protocol-distribution" aria-label="应用协议分布">
    <h2>应用协议分布</h2>
    <button
      v-for="item in known.slice(0, limit)"
      :key="item.protocol"
      type="button"
      :aria-pressed="selected === item.protocol"
      :title="`按 ${protocolGroupName(item.protocol)} 筛选`"
      @click="emit('select', selected === item.protocol ? '' : item.protocol)"
    >
      <strong>{{ protocolGroupName(item.protocol) }}</strong><span
        >{{ formatNumber(item.count) }}{{ unit }} · {{ share(item.count) }}</span
      >
    </button>
    <span v-if="others" class="protocol-rest">其他 {{ formatNumber(others) }}{{ unit }} · {{ share(others) }}</span>
    <span v-if="missing" class="protocol-rest" title="包含只握手没有数据的连接、中途接入的连接和厂商私有协议。"
      >无应用协议 {{ formatNumber(missing) }}{{ unit }} · {{ share(missing) }}</span
    >
  </section>
</template>

<style scoped>
.protocol-distribution {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--related-gap);
  padding: var(--section-gap) var(--panel-inset);
}
.protocol-distribution h2 {
  margin: 0 var(--related-gap) 0 0;
  font-size: 14px;
}
.protocol-distribution button {
  display: inline-flex;
  align-items: baseline;
  gap: 6px;
  padding: 3px 10px;
  border: 1px solid var(--line);
  border-radius: 6px;
  background: var(--surface);
  color: var(--text);
  cursor: pointer;
}
.protocol-distribution button:hover,
.protocol-distribution button:focus-visible {
  border-color: var(--control-hover);
}
.protocol-distribution button[aria-pressed='true'] {
  border-color: var(--primary);
  background: var(--selection-surface);
  color: var(--selection-text);
}
.protocol-distribution span {
  color: var(--muted);
  font-size: 12px;
}
.protocol-rest {
  padding: 0 4px;
}
</style>
