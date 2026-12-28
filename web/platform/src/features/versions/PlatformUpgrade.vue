<script setup lang="ts">
import { shallowRef } from 'vue';
import UpgradePanel from '@starbeacon/shared/components/UpgradePanel.vue';
import { session } from '../../session';

const panel = shallowRef<InstanceType<typeof UpgradePanel>>();
defineExpose({ refresh: () => panel.value?.refresh() });
</script>
<template>
  <UpgradePanel ref="panel" :api="session.api" path="/upgrade/platform" product="平台" />
</template>
