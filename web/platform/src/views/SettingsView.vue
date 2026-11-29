<script setup lang="ts">
import { computed } from 'vue';
import { useRoute } from 'vue-router';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import { decisionAutomationSettings } from '../navigation';
import { session } from '../session';
import AutomationSettings from '../features/settings/AutomationSettings.vue';
import SettingsWorkspace from '../features/settings/SettingsWorkspace.vue';
const route = useRoute();
const policyOnly = computed(
  () =>
    session.current.value?.role === 'viewer' &&
    session.current.value.decision_policy_access &&
    decisionAutomationSettings(route),
);
</script>
<template>
  <template v-if="policyOnly">
    <PageHeader title="系统设置" />
    <AutomationSettings />
  </template>
  <SettingsWorkspace v-else-if="session.current.value?.role === 'admin'" />
</template>
