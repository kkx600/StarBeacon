<script setup lang="ts">
import { computed, onMounted, onScopeDispose, reactive, shallowRef } from 'vue';
import { Modal as AModal, Select as ASelect } from 'ant-design-vue';
import type { ApiClient } from '../api';
import type { PacketRecord } from '../packetArchives';
import type { ReplaySample } from '../types';
import { formatTime } from '../types';
import { formatBytes, formatNumber } from '../utils/format';

const props = defineProps<{ api: ApiClient }>();
const emit = defineEmits<{
  close: [];
  created: [sample: ReplaySample, extracted: { packets: number; limited: boolean }];
}>();
const archives = shallowRef<PacketRecord[]>([]),
  pending = shallowRef(true),
  saving = shallowRef(false),
  error = shallowRef('');
const form = reactive({ archive_id: undefined as string | undefined, filter: '' });
const controller = new AbortController();
// 平台确认后本机不再保留原包，只列出仍可读取的归档。
const options = computed(() =>
  archives.value
    .filter(row => row.state === 'ready' && row.capture)
    .map(row => ({
      value: row.id,
      label: `${formatTime(row.capture!.first_packet_at)} 至 ${formatTime(row.capture!.last_packet_at)} · ${row.capture!.interface} · ${formatNumber(row.capture!.packets)} 包 · ${formatBytes(row.capture!.packet_bytes)}`,
    })),
);
onMounted(async () => {
  try {
    const result = await props.api.request<{ items: PacketRecord[] }>('/packet-archives', {
      signal: controller.signal,
    });
    if (controller.signal.aborted) return;
    archives.value = result.items;
    form.archive_id = options.value[0]?.value;
  } catch (cause) {
    if (!controller.signal.aborted) error.value = cause instanceof Error ? cause.message : '归档目录读取失败';
  } finally {
    pending.value = false;
  }
});
onScopeDispose(() => controller.abort());
async function submit() {
  if (saving.value || !form.archive_id) return;
  saving.value = true;
  error.value = '';
  try {
    const result = await props.api.request<{
      sample: ReplaySample;
      extracted: { packets: number; limited: boolean };
    }>('/replay/samples/archive', {
      method: 'POST',
      body: { archive_id: form.archive_id, filter: form.filter.trim() },
      signal: controller.signal,
    });
    if (!controller.signal.aborted) emit('created', result.sample, result.extracted);
  } catch (cause) {
    if (!controller.signal.aborted) error.value = cause instanceof Error ? cause.message : '归档取包失败';
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <a-modal
    title="从本机归档选用"
    open
    :width="640"
    ok-text="生成样本"
    cancel-text="取消"
    :confirm-loading="saving"
    :ok-button-props="{ disabled: !form.archive_id }"
    :closable="!saving"
    :mask-closable="!saving"
    :keyboard="!saving"
    @ok="submit"
    @cancel="emit('close')"
  >
    <a-alert v-if="error" type="error" show-icon :message="error" class="section-gap" />
    <a-form layout="vertical">
      <a-form-item label="归档" html-for="replay-archive" required>
        <a-select
          id="replay-archive"
          :value="form.archive_id || undefined"
          @update:value="value => (form.archive_id = String(value ?? ''))"
          :options="options"
          :loading="pending"
          :disabled="saving"
          :placeholder="pending ? '正在读取归档目录' : '本机没有可读取的归档'"
        />
        <p class="page-description">本机只保留等待平台确认的归档。更早的归档请在平台下载后导入。</p>
      </a-form-item>
      <a-form-item label="过滤条件" html-for="replay-archive-filter">
        <a-input
          id="replay-archive-filter"
          v-model:value="form.filter"
          :disabled="saving"
          :maxlength="2048"
          placeholder="例如 host 192.0.2.1 and port 80"
          allow-clear
        />
        <p class="page-description">使用 BPF 语法，留空取全部数据包。样本最多 100 MiB 或 100 万包，超出部分不写入。</p>
      </a-form-item>
    </a-form>
  </a-modal>
</template>
