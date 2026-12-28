<script setup lang="ts">
import { computed, shallowRef, watch } from 'vue';
import { Drawer as ADrawer, Radio } from 'ant-design-vue';
import type { ApiClient } from '@starbeacon/shared/api.ts';
import { hexRows } from '@starbeacon/shared/evidence.ts';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { formatBytes } from '@starbeacon/shared/utils/format.ts';
import {
  decodeBytes,
  readPacketFile,
  type PacketConversation,
  type PacketStream,
  type PacketTarget,
} from './packetView';

const props = defineProps<{ api: ApiClient; target: PacketTarget; stream: PacketStream | null }>();
const emit = defineEmits<{ close: []; filter: [value: string]; select: [number: number] }>();
const ARadioGroup = Radio.Group,
  ARadioButton = Radio.Button;
const data = shallowRef<PacketConversation | null>(null),
  pending = shallowRef(false),
  error = shallowRef(''),
  mode = shallowRef<'text' | 'hex'>('text'),
  side = shallowRef<'all' | 'client' | 'server'>('all'),
  attempt = shallowRef(0);

watch(
  [() => props.stream, attempt],
  async ([stream], _old, onCleanup) => {
    data.value = null;
    error.value = '';
    if (!stream) return;
    const controller = new AbortController();
    onCleanup(() => controller.abort());
    pending.value = true;
    const query = new URLSearchParams({ protocol: stream.protocol, filter: stream.filter });
    if (stream.sub_stream !== undefined) query.set('sub_stream', String(stream.sub_stream));
    try {
      const value = await readPacketFile<PacketConversation>(
        props.api,
        props.target,
        `stream?${query}`,
        controller.signal,
      );
      if (!controller.signal.aborted) data.value = value;
    } catch (e) {
      if (!controller.signal.aborted) error.value = e instanceof Error ? e.message : '数据流读取失败，请重试';
    } finally {
      if (!controller.signal.aborted) pending.value = false;
    }
  },
  { immediate: true },
);

// 连续的同向内容合并为一段，换行保留，不可显示的字节以“·”代替。
const parts = computed(() => {
  const merged: { number: number; server: boolean; bytes: Uint8Array }[] = [];
  for (const segment of data.value?.segments ?? []) {
    if (side.value !== 'all' && segment.server !== (side.value === 'server')) continue;
    const bytes = decodeBytes(segment.bytes),
      last = merged.at(-1);
    if (last?.server === segment.server) {
      const joined = new Uint8Array(last.bytes.length + bytes.length);
      joined.set(last.bytes);
      joined.set(bytes, last.bytes.length);
      last.bytes = joined;
    } else merged.push({ number: segment.number, server: segment.server, bytes });
  }
  return merged.map(part => ({ ...part, text: mode.value === 'hex' ? hex(part.bytes) : readable(part.bytes) }));
});
function readable(bytes: Uint8Array) {
  return new TextDecoder()
    .decode(bytes)
    .replaceAll('\r\n', '\n')
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f\ufffd]/g, '·');
}
function hex(bytes: Uint8Array) {
  const rows: string[] = [];
  for (let at = 0; at < bytes.length; at += 4096) rows.push(hexRows(bytes, at, 4096));
  return rows.join('\n');
}
</script>

<template>
  <a-drawer
    :open="!!stream"
    :title="`${stream?.protocol ?? ''} 数据流`"
    width="min(1040px, 92vw)"
    @close="emit('close')"
  >
    <template #extra>
      <a-button @click="stream && emit('filter', stream.filter)">只看这条流的数据包</a-button>
    </template>
    <StatePanel
      v-if="pending || error || !data"
      :loading="pending"
      :error="error"
      :empty="!data"
      description="这条流没有应用数据"
      @retry="attempt++"
    />
    <template v-else>
      <div class="stream-bar">
        <span
          ><b class="stream-client">客户端</b> {{ data.client.address }}:{{ data.client.port }} ·
          {{ formatBytes(data.client.bytes) }}</span
        >
        <span
          ><b class="stream-server">服务端</b> {{ data.server.address }}:{{ data.server.port }} ·
          {{ formatBytes(data.server.bytes) }}</span
        >
        <a-radio-group button-style="solid" v-model:value="side" size="small" aria-label="显示方向"
          ><a-radio-button value="all">双向</a-radio-button><a-radio-button value="client">客户端</a-radio-button
          ><a-radio-button value="server">服务端</a-radio-button></a-radio-group
        >
        <a-radio-group button-style="solid" v-model:value="mode" size="small" aria-label="内容格式"
          ><a-radio-button value="text">文本</a-radio-button
          ><a-radio-button value="hex">HEX</a-radio-button></a-radio-group
        >
      </div>
      <a-alert
        v-if="data.truncated"
        type="info"
        show-icon
        class="section-gap"
        message="内容较长，这里只显示开头部分。完整内容请下载会话后查看。"
      />
      <p v-if="!parts.length" class="muted">这个方向没有应用数据</p>
      <pre
        v-for="(part, index) in parts"
        :key="index"
        class="stream-part"
        :data-server="part.server || undefined"
        :data-mode="mode"
        :title="`从第 ${part.number} 号包开始，双击转到该包`"
        @dblclick="emit('select', part.number)"
        >{{ part.text }}</pre>
    </template>
  </a-drawer>
</template>

<style scoped>
.stream-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 20px;
  align-items: center;
  margin-bottom: var(--section-gap);
}
.stream-client {
  color: var(--danger);
}
.stream-server {
  color: var(--primary);
}
.stream-part {
  padding: 8px 12px;
  margin: 0 0 8px;
  overflow-x: auto;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
  line-height: 1.7;
  color: var(--record-text);
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  background: var(--danger-surface);
  border-left: 3px solid var(--danger);
  border-radius: 4px;
}
.stream-part[data-mode='hex'] {
  white-space: pre;
}
.stream-part[data-server] {
  background: var(--info-surface);
  border-left-color: var(--primary);
}
</style>
