<script setup lang="ts">
import { onScopeDispose, shallowRef, watch } from 'vue';
import { Modal } from 'ant-design-vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { session } from '../../session';

// 显示附件交给模型的实际内容，便于发送前核对。
const props = defineProps<{ id: string; name: string }>();
const emit = defineEmits<{ close: [] }>();
interface Content {
  kind: string;
  media_type: string;
  text?: string;
  image?: string;
  truncated?: boolean;
}
const content = shallowRef<Content>(),
  pending = shallowRef(false),
  error = shallowRef('');
let controller: AbortController | undefined;
async function read() {
  controller?.abort();
  if (!props.id) return;
  const request = new AbortController();
  controller = request;
  content.value = undefined;
  pending.value = true;
  error.value = '';
  try {
    const result = await session.api.request<Content>('/analysis/attachments/' + encodeURIComponent(props.id), {
      signal: request.signal,
    });
    if (!request.signal.aborted) content.value = result;
  } catch (cause) {
    if (!request.signal.aborted) error.value = cause instanceof Error ? cause.message : '附件读取失败';
  } finally {
    if (controller === request) pending.value = false;
  }
}
watch(() => props.id, read, { immediate: true });
onScopeDispose(() => controller?.abort());
</script>

<template>
  <Modal :open="!!id" :title="name" :width="760" :footer="null" @cancel="emit('close')">
    <StatePanel :loading="pending" :error="error" @retry="read">
      <template v-if="content">
        <img
          v-if="content.image"
          class="attachment-image"
          :src="`data:${content.media_type};base64,${content.image}`"
          :alt="name"
        />
        <template v-else>
          <p v-if="content.truncated" class="muted">文件过长，只保留了开头部分。</p>
          <pre class="raw-data attachment-text">{{ content.text }}</pre>
        </template>
      </template>
    </StatePanel>
  </Modal>
</template>

<style scoped>
.attachment-image {
  display: block;
  max-width: 100%;
  margin: 0 auto;
}
.attachment-text {
  max-height: 60vh;
  margin: 0;
}
</style>
