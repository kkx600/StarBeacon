<script setup lang="ts">
import type { CoverageWindow } from './coverage';
import GroupStatistic from './GroupStatistic.vue';

defineProps<{ window: CoverageWindow }>();
const metrics = [
  { key: 'overdue', title: '逾期调查任务', statuses: ['complete'] },
  { key: 'open', title: '期末采集异常', statuses: ['observed'] },
  { key: 'unverified', title: '历史状态待核实', statuses: ['observed'] },
] as const;
</script>

<template>
  <GroupStatistic
    :window="window"
    title="集团运营汇总"
    heading="子公司运营统计"
    subject="运营汇总"
    endpoint="/overview/group-operations"
    :metrics="metrics"
    >逾期任务按期末的状态统计。采集异常和待核实的历史状态来自已有采样，没有数据时显示未知。案件、任务和探针证据由子公司保管。</GroupStatistic
  >
</template>
