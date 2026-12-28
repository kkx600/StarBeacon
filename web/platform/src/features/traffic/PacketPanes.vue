<script setup lang="ts">
import { computed, ref, shallowRef, watch } from 'vue';
import type { ApiClient } from '@starbeacon/shared/api.ts';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';
import PacketBytes from './PacketBytes.vue';
import PacketFields from './PacketFields.vue';
import PacketList from './PacketList.vue';
import PacketStreamView from './PacketStream.vue';
import {
  decodeBytes,
  fieldAt,
  fieldByPath,
  joinFilter,
  readPacketFile,
  sourceName,
  type PacketFrame,
  type PacketPage,
  type PacketStream,
  type PacketTarget,
} from './packetView';

// 包列表、协议树与字节三栏，供逐包查看页面以及告警、流量记录详情共用。
const props = withDefaults(
  defineProps<{
    api: ApiClient;
    target: PacketTarget;
    filter?: string;
    relative?: boolean;
    initial?: number;
    upper?: number;
  }>(),
  { filter: '', relative: false, initial: 0, upper: 48 },
);
const emit = defineEmits<{ apply: [filter: string]; loaded: [page: PacketPage]; failed: [message: string] }>();
const selected = shallowRef(props.initial),
  frame = shallowRef<PacketFrame | null>(null),
  frameError = shallowRef(''),
  framePending = shallowRef(false),
  attempt = shallowRef(0),
  path = shallowRef(''),
  source = shallowRef(0),
  expanded = shallowRef<ReadonlySet<string>>(new Set()),
  stream = shallowRef<PacketStream | null>(null);
const list = ref<InstanceType<typeof PacketList>>();
function apply(filter: string) {
  stream.value = null;
  emit('apply', filter);
}
// 密钥变化后服务端重新载入原包，列表和当前数据包随之更新。
function reload() {
  void list.value?.reload();
  attempt.value++;
}
defineExpose({ reload });
const identity = computed(() => [props.target.kind, props.target.id, props.target.digest].join('/'));
watch([identity, () => props.filter], () => {
  selected.value = 0;
  frame.value = null;
  stream.value = null;
});
watch(
  [identity, selected, attempt],
  async ([, number], _old, onCleanup) => {
    frameError.value = '';
    path.value = '';
    if (!number) return;
    const controller = new AbortController();
    onCleanup(() => controller.abort());
    framePending.value = true;
    try {
      const value = await readPacketFile<PacketFrame>(props.api, props.target, `frames/${number}`, controller.signal);
      if (controller.signal.aborted) return;
      frame.value = value;
      // 有重组或解密内容时停在原始帧，字段指向其他来源时再切换。
      source.value = 0;
    } catch (e) {
      if (!controller.signal.aborted) {
        frame.value = null;
        frameError.value = e instanceof Error ? e.message : '数据包读取失败，请重试';
      }
    } finally {
      if (!controller.signal.aborted) framePending.value = false;
    }
  },
  { immediate: true },
);

const field = computed(() => (frame.value && path.value ? fieldByPath(frame.value.fields, path.value) : undefined));
const sources = computed(() =>
  (frame.value?.sources ?? []).map(item => ({
    name: sourceName(item.name),
    bytes: decodeBytes(item.bytes),
    truncated: item.truncated,
  })),
);
const marked = computed(() =>
  field.value?.length && (field.value.source ?? 0) === source.value
    ? { offset: field.value.offset ?? 0, length: field.value.length }
    : {},
);
function selectField(next: string) {
  path.value = next;
  const target = frame.value && fieldByPath(frame.value.fields, next);
  if (target?.length) source.value = target.source ?? 0;
}
function toggle(key: string) {
  const next = new Set(expanded.value);
  if (!next.delete(key)) next.add(key);
  expanded.value = next;
}
function selectByte(offset: number) {
  const found = frame.value && fieldAt(frame.value.fields, source.value, offset);
  if (!found) return;
  expanded.value = new Set([...expanded.value, ...found.parents]);
  path.value = found.path;
}
const streams = computed(() => {
  const seen = new Set<string>();
  return (frame.value?.streams ?? []).filter(item => !seen.has(item.protocol) && seen.add(item.protocol));
});
const top = shallowRef(props.upper),
  left = shallowRef(50);
function drag(event: PointerEvent, axis: 'x' | 'y') {
  const handle = event.currentTarget as HTMLElement,
    area = handle.parentElement!.getBoundingClientRect();
  handle.setPointerCapture(event.pointerId);
  const move = (e: PointerEvent) => {
    const share =
      axis === 'y' ? ((e.clientY - area.top) / area.height) * 100 : ((e.clientX - area.left) / area.width) * 100;
    (axis === 'y' ? top : left).value = Math.max(20, Math.min(80, share));
  };
  handle.addEventListener('pointermove', move);
  handle.addEventListener('lostpointercapture', () => handle.removeEventListener('pointermove', move), { once: true });
}
</script>

<template>
  <div class="packet-panes">
    <div class="viewer-panes">
      <section class="viewer-pane" :style="{ height: `${top}%` }">
        <PacketList
          ref="list"
          :api="api"
          :target="target"
          :filter="filter"
          :selected="selected"
          :relative="relative"
          @select="number => (selected = number)"
          @loaded="value => emit('loaded', value)"
          @failed="message => emit('failed', message)"
        />
      </section>
      <div class="viewer-splitter" data-axis="y" title="拖动调整高度" @pointerdown="drag($event, 'y')" />
      <section class="viewer-lower">
        <StatePanel
          v-if="!frame"
          :loading="framePending"
          :error="frameError"
          empty
          description="选择一个数据包查看协议内容"
          @retry="attempt++"
        />
        <template v-else>
          <div class="viewer-pane" :style="{ width: `${left}%` }">
            <PacketFields
              :fields="frame.fields"
              :expanded="expanded"
              :selected="path"
              @select="selectField"
              @toggle="toggle"
              @frame="number => (selected = number)"
            />
          </div>
          <div class="viewer-splitter" data-axis="x" title="拖动调整宽度" @pointerdown="drag($event, 'x')" />
          <div class="viewer-pane viewer-content">
            <div v-if="sources.length > 1" class="viewer-sources" role="tablist" aria-label="字节来源">
              <button
                v-for="(item, index) in sources"
                :key="index"
                type="button"
                role="tab"
                :aria-selected="index === source"
                @click="source = index"
              >
                {{ item.name }} · {{ formatNumber(item.bytes.length) }} B{{ item.truncated ? '（部分）' : '' }}
              </button>
            </div>
            <PacketBytes v-if="sources[source]" :bytes="sources[source]!.bytes" v-bind="marked" @select="selectByte" />
          </div>
        </template>
      </section>
    </div>
    <footer class="viewer-status">
      <template v-if="field">
        <code>{{ field.filter || field.name || field.label }}</code>
        <span v-if="field.length" class="muted">偏移 {{ field.offset ?? 0 }} · {{ field.length }} 字节</span>
        <template v-if="field.filter">
          <a-button size="small" @click="apply(field.filter)">用作过滤条件</a-button>
          <a-button v-if="filter" size="small" @click="apply(joinFilter(filter, field.filter, '&&'))">并且</a-button>
          <a-button size="small" @click="apply(joinFilter(filter, `!(${field.filter})`, '&&'))">排除</a-button>
        </template>
      </template>
      <span v-else class="muted">选择字段后可用作过滤条件</span>
      <span class="viewer-streams">
        <a-button v-for="item in streams" :key="item.protocol" size="small" @click="stream = item"
          >追踪 {{ item.protocol }} 流</a-button
        >
      </span>
    </footer>
  </div>
  <PacketStreamView
    :api="api"
    :target="target"
    :stream="stream"
    @close="stream = null"
    @filter="apply"
    @select="
      number => {
        stream = null;
        selected = number;
      }
    "
  />
</template>

<style scoped>
.packet-panes {
  display: flex;
  flex: 1;
  flex-direction: column;
  min-width: 0;
  min-height: 0;
}
.viewer-panes {
  display: flex;
  flex: 1;
  flex-direction: column;
  min-height: 0;
}
.viewer-pane {
  flex: 0 0 auto;
  min-width: 0;
  min-height: 0;
  overflow: hidden;
}
.viewer-lower {
  display: flex;
  flex: 1;
  min-height: 0;
}
.viewer-lower > .viewer-content {
  display: flex;
  flex: 1;
  flex-direction: column;
}
.viewer-content > .packet-bytes {
  flex: 1;
  min-height: 0;
}
.viewer-splitter {
  flex: 0 0 5px;
  background: var(--line);
  touch-action: none;
}
.viewer-splitter[data-axis='y'] {
  cursor: row-resize;
}
.viewer-splitter[data-axis='x'] {
  cursor: col-resize;
}
.viewer-splitter:hover {
  background: var(--primary);
}
.viewer-sources {
  display: flex;
  flex: 0 0 auto;
  gap: 4px;
  padding: 6px 12px 0;
  overflow-x: auto;
  background: var(--table-header);
  border-bottom: 1px solid var(--line);
}
.viewer-sources button {
  padding: 4px 10px 6px;
  color: var(--muted);
  white-space: nowrap;
  background: none;
  border: 0;
  border-bottom: 2px solid transparent;
  cursor: pointer;
}
.viewer-sources button[aria-selected='true'] {
  font-weight: 600;
  color: var(--primary);
  border-bottom-color: var(--primary);
}
.viewer-status {
  display: flex;
  gap: 8px;
  align-items: center;
  min-height: 40px;
  padding: 6px 12px;
  background: var(--table-header);
  border-top: 1px solid var(--line);
}
.viewer-status code {
  max-width: 46%;
  color: var(--text);
}
.viewer-streams {
  display: flex;
  gap: 8px;
  margin-left: auto;
}
</style>
