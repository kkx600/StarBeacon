<script setup lang="ts">
import { useRoute, useRouter } from 'vue-router';
import { safeReturnPath } from '@starbeacon/shared/utils/history.ts';
import LoginForm from '@starbeacon/shared/components/LoginForm.vue';
import { session } from '../session';
const router = useRouter(),
  route = useRoute();
async function submit(username: string, password: string) {
  if (await session.login(username, password))
    await router.replace(safeReturnPath(route.query.redirect, '/overview/status'));
}
</script>
<template>
  <LoginForm
    title="登录采集器"
    product="流量采集与检测"
    tagline="镜像采集 · 规则检测 · 证据留存"
    :pending="session.pending.value"
    :error="session.error.value"
    @submit="submit"
  />
</template>
