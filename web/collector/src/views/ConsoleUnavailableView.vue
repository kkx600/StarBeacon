<script setup lang="ts">
import { useRoute, useRouter } from 'vue-router';
import { Result as AResult } from 'ant-design-vue';
import { safeReturnPath } from '@starbeacon/shared/utils/history.ts';
import { consoleSensor, returnToPlatform } from '../console';
import { session } from '../session';
const route = useRoute(),
  router = useRouter();
</script>
<template>
  <main class="console-unavailable">
    <AResult status="warning" title="无法打开采集器" :sub-title="session.error.value || '采集器没有响应，请稍后重试。'">
      <template #extra>
        <a-button type="primary" @click="router.replace(safeReturnPath(route.query.redirect, '/overview/status'))"
          >重试</a-button
        >
        <a-button @click="returnToPlatform()">返回探针管理</a-button>
      </template>
      <p class="muted">探针 {{ consoleSensor }}</p>
    </AResult>
  </main>
</template>
<style scoped>
.console-unavailable {
  display: grid;
  place-content: center;
  min-height: 100vh;
  text-align: center;
}
</style>
