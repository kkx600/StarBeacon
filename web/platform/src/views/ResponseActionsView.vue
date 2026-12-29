<script setup lang="ts">
import ScreenTabs from '../components/ScreenTabs.vue';
import TaskWorkspace from '../features/sensors/TaskWorkspace.vue';
import { usePageTitle } from '@starbeacon/shared/utils/usePageTitle.ts';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
const title = usePageTitle('响应动作');
</script>
<template>
  <ScreenTabs workspace="actions" label="响应动作功能" />
  <PageHeader :title="title" description="查看限时封禁、主机隔离及其解除的执行情况，以及设备返回的结果。" />
  <TaskWorkspace response-only />
</template>
