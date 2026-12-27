<script setup lang="ts">
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import ScreenWorkspace from '../features/overview/ScreenWorkspace.vue';
import { session } from '../session';
</script>
<template>
  <StatePanel
    v-if="session.current.value?.access?.asset_group_id"
    empty
    title="当前账号不能查看态势大屏"
    description="大屏汇总整个租户的数据，当前账号只授权了一个资产组。请在态势总览查看授权范围。"
    action="返回态势总览"
    @action="$router.push('/overview/dashboard')"
  />
  <ScreenWorkspace v-else />
</template>
