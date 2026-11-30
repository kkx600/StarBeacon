<script setup lang="ts">
import { RouterLink } from 'vue-router';
import TaskWorkspace from '../features/sensors/TaskWorkspace.vue';
import { usePageTitle } from '@starbeacon/shared/utils/usePageTitle.ts';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
const title = usePageTitle('响应动作');
</script>
<template>
  <PageHeader :title="title" description="核对限时封禁、主机隔离及原租约的回读和解除，追溯执行目标与独立设备回执。">
    <RouterLink to="/response/gateway-blocks">连接阻断</RouterLink>
  </PageHeader>
  <TaskWorkspace response-only />
</template>
