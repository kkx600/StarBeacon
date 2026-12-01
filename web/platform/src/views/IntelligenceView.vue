<script setup lang="ts">
import { computed } from 'vue';
import IntelligenceWorkspace from '../features/intelligence/IntelligenceWorkspace.vue';
import { session } from '../session';

const identity = computed(() => {
  const user = session.current.value;
  return user ? [user.tenant_id, user.id, user.role, user.csrf_token].join(':') : '';
});
</script>

<template><IntelligenceWorkspace :key="identity" /></template>
