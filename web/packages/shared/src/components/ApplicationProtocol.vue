<script setup lang="ts">
import { computed } from 'vue';
import { applicationReasons, protocolName, type ApplicationState } from '../protocolNames';

const props = defineProps<{ protocol?: string; port?: number; state?: ApplicationState }>();
const name = computed(() => protocolName(props.protocol, props.port));
const reason = computed(() => (props.state ? applicationReasons[props.state.state] : undefined));
const title = computed(() => {
  if (name.value) return name.value;
  const guess = props.state?.service ? `按目的端口推测为 ${props.state.service}。` : '';
  return (reason.value?.note ?? '没有应用协议信息。') + guess;
});
</script>

<template>
  <span v-if="name" class="application-protocol" :title="title">{{ name }}</span>
  <span v-else class="application-missing" :title="title"
    >{{ reason?.label ?? '—' }}<small v-if="state?.service">可能是 {{ state.service }}</small></span
  >
</template>

<style scoped>
.application-protocol {
  font-weight: 600;
}
.application-missing {
  color: var(--muted);
}
.application-missing small {
  margin-inline-start: 6px;
  font-size: 11px;
}
</style>
