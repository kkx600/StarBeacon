<script setup lang="ts">
import { onScopeDispose, shallowRef } from 'vue';
import { Progress as AProgress } from 'ant-design-vue';
import { InboxOutlined } from '@ant-design/icons-vue';
import type { ApiClient } from '../api';
import { maxUpgradePackageBytes, validUpgradePackage, type UpgradePackage } from '../upgrades';

const props = defineProps<{ api: Pick<ApiClient, 'upload'>; path: string; product: string; disabled?: boolean }>();
const emit = defineEmits<{ uploaded: [value: UpgradePackage] }>();
const progress = shallowRef<number>();
const error = shallowRef('');
const over = shallowRef(false);
let active: AbortController | undefined;

async function send(file: File | undefined) {
  over.value = false;
  if (!file || props.disabled || progress.value !== undefined) return;
  error.value = '';
  if (!file.name.toLowerCase().endsWith('.zip')) {
    error.value = '请选择发布页提供的 ZIP 文件，不需要解压。';
    return;
  }
  if (file.size > maxUpgradePackageBytes) {
    error.value = '文件超过 512 MB，请确认选择的是升级包。';
    return;
  }
  const current = new AbortController();
  active = current;
  progress.value = 0;
  try {
    const result = await props.api.upload<unknown>(props.path, file, value => (progress.value = value), current.signal);
    if (!validUpgradePackage(result)) throw new Error('升级包信息没有完整返回，请刷新后核对。');
    emit('uploaded', result);
  } catch (cause) {
    if (!current.signal.aborted) error.value = cause instanceof Error ? cause.message : '上传失败，请重试。';
  } finally {
    if (active === current) progress.value = undefined;
  }
}
function choose(event: Event) {
  const input = event.target as HTMLInputElement;
  void send(input.files?.[0]);
  input.value = '';
}
onScopeDispose(() => active?.abort());
</script>

<template>
  <div>
    <label
      class="package-drop"
      :data-over="over || undefined"
      :data-disabled="disabled || progress !== undefined || undefined"
      @dragover.prevent="over = true"
      @dragleave="over = false"
      @drop.prevent="send($event.dataTransfer?.files[0])"
    >
      <input
        type="file"
        accept=".zip,application/zip"
        :aria-label="'选择' + product + '升级包'"
        :disabled="disabled || progress !== undefined"
        @change="choose"
      />
      <InboxOutlined aria-hidden="true" />
      <template v-if="progress === undefined">
        <strong>选择或拖入{{ product }}升级包</strong>
        <span>全量包和增量包都可以，上传后自动核对签名</span>
      </template>
      <template v-else>
        <strong>{{ progress < 100 ? '正在上传' : '正在核对签名和内容' }}</strong>
        <a-progress :percent="progress" size="small" class="package-progress" />
      </template>
    </label>
    <a-alert v-if="error" type="error" show-icon :message="error" class="package-error" />
  </div>
</template>

<style scoped>
.package-drop {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 6px;
  padding: 24px;
  border: 1px dashed var(--line);
  border-radius: 8px;
  color: var(--muted);
  cursor: pointer;
}
.package-drop:hover,
.package-drop:focus-within,
.package-drop[data-over] {
  border-color: var(--primary);
  background: var(--progress-surface);
}
.package-drop[data-disabled] {
  cursor: default;
}
.package-drop > :deep(.anticon) {
  color: var(--link);
  font-size: 28px;
}
.package-drop strong {
  color: var(--text);
  font-weight: 600;
}
.package-drop input {
  position: absolute;
  opacity: 0;
  pointer-events: none;
}
.package-progress {
  width: min(360px, 100%);
}
.package-error {
  margin-top: var(--related-gap);
}
</style>
