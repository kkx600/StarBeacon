<script setup lang="ts">
import type { HostHealth } from '@starbeacon/shared/types.ts';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import SyslogSources from '@starbeacon/shared/components/SyslogSources.vue';
defineProps<{ health: HostHealth | null }>();
</script>
<template>
  <section class="panel">
    <StatePanel
      :empty="!health?.syslog_sources?.length"
      description="尚未配置 Syslog 来源。请配置采集器来源文件并受控重启后核对监听状态。"
      ><SyslogSources :items="health?.syslog_sources ?? []" local
    /></StatePanel>
  </section>
</template>
