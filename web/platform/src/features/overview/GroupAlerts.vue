<script setup lang="ts">
import type { CoverageWindow } from './coverage';
import GroupStatistic from './GroupStatistic.vue';

defineProps<{ window: CoverageWindow }>();
const statuses = ['complete', 'observed'] as const;
const metrics = [
  { key: 'total', title: '告警总数', statuses },
  { key: 'critical', title: '严重', statuses },
  { key: 'high', title: '高危', statuses },
  { key: 'medium', title: '中危', statuses },
  { key: 'low', title: '低危', statuses },
] as const;
</script>

<template>
  <GroupStatistic
    :window="window"
    title="集团告警汇总"
    heading="子公司告警统计"
    subject="告警汇总"
    endpoint="/overview/group-alerts"
    :metrics="metrics"
    >只统计授权生效之后的告警。子公司的探针数据没有送齐，或授权只覆盖部分期间时，数量标为“已观测”。告警内容由子公司保管，这里只显示数量。</GroupStatistic
  >
</template>
