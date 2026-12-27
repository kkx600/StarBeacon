<script setup lang="ts">
import type { AlertEntry } from '../features/alerts/useAlerts';
import AlertsWorkspace from '../features/alerts/AlertsWorkspace.vue';
defineProps<{ window?: AlertEntry; advanced?: boolean }>();
</script>
<template>
  <AlertsWorkspace :key="Object.values(window ?? {}).join('|')" :window="window" :advanced="advanced" />
</template>
