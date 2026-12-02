<script setup lang="ts">
import { onMounted, onScopeDispose, shallowRef } from 'vue';
import { useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import { session } from '../../session';

const props = defineProps<{ id: string; disabled?: boolean; autoStart?: boolean }>();
const message = useFeedback();
const busy = shallowRef(false);
let current: AbortController | undefined;
onScopeDispose(() => current?.abort());
onMounted(() => {
  if (props.autoStart) void download();
});

async function download() {
  if (!props.id || props.disabled || busy.value) return;
  const id = props.id;
  const controller = new AbortController();
  current = controller;
  busy.value = true;
  try {
    const blob = await session.api.download(`/analysis/jobs/${encodeURIComponent(id)}/report`, controller.signal);
    if (controller.signal.aborted) return;
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `starbeacon-${id}.pdf`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (error) {
    if (!controller.signal.aborted) message.error(error instanceof Error ? error.message : '报告导出失败');
  } finally {
    current = undefined;
    busy.value = false;
  }
}
</script>

<template>
  <a-button type="link" size="small" :loading="busy" :disabled="disabled || !id" @click="download">下载 PDF</a-button>
</template>
