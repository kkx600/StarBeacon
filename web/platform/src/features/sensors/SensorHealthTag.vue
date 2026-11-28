<script setup lang="ts">
import { computed } from 'vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { sensorHealthLabels, type SensorHealthSummary } from '@starbeacon/shared/sensorHealth.ts';
import { statusTerms } from '@starbeacon/shared/terms.ts';

const props = defineProps<{ summary?: SensorHealthSummary }>();
const label = computed(() => sensorHealthLabels[props.summary?.state ?? 'no_data']);
</script>

<template>
  <StatusTag :tone="statusTerms[label]" :value="label" />
</template>
