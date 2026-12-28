<script setup lang="ts">
import { computed, watch } from 'vue';
import { addressInfo, addressNote, requestAddress } from '../addressInfo';

const props = defineProps<{ ip?: string | null; port?: number; inline?: boolean }>();
watch(
  () => props.ip,
  ip => ip && requestAddress(ip),
  { immediate: true },
);
const text = computed(() => {
  if (!props.ip) return '无数据';
  if (!props.port) return props.ip;
  return `${props.ip.includes(':') ? `[${props.ip}]` : props.ip}:${props.port}`;
});
const note = computed(() => (props.ip ? addressNote(addressInfo(props.ip)) : ''));
const title = computed(() => [text.value, note.value].filter(Boolean).join('\n'));
</script>

<template>
  <span class="ip-address" :data-inline="inline || undefined" :title="title"
    ><span class="technical">{{ text }}</span
    ><small v-if="note">{{ note }}</small></span
  >
</template>

<style scoped>
.ip-address {
  display: flex;
  min-width: 0;
  flex-direction: column;
  line-height: 1.4;
}
.ip-address > * {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.ip-address small {
  color: var(--muted);
  font-size: 12px;
}
.ip-address[data-inline] .technical {
  flex: none;
}
.ip-address[data-inline] {
  display: inline-flex;
  max-width: 100%;
  flex-direction: row;
  align-items: baseline;
  gap: 6px;
}
</style>
