<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, shallowRef, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { LockOutlined, UnlockOutlined } from '@ant-design/icons-vue';
import { AutoComplete as AAutoComplete } from 'ant-design-vue';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { formatBytes, formatNumber } from '@starbeacon/shared/utils/format.ts';
import { session } from '../../session';
import PacketBytes from './PacketBytes.vue';
import PacketFields from './PacketFields.vue';
import PacketList from './PacketList.vue';
import PacketStreamView from './PacketStream.vue';
import TlsKeysDrawer from './TlsKeysDrawer.vue';
import {
  commonFilters,
  decryptedFilter,
  decodeBytes,
  fieldAt,
  fieldByPath,
  joinFilter,
  readPacketFile,
  sourceName,
  type PacketFileKind,
  type PacketFrame,
  type PacketPage,
  type PacketStream,
} from './packetView';

const route = useRoute(),
  router = useRouter();
const text = (value: unknown) => (typeof value === 'string' ? value : '');
const kind = computed<PacketFileKind>(() => (route.query.sample ? 'sample' : 'archive'));
const id = computed(() => text(route.query.archive) || text(route.query.sample));
const filter = computed(() => text(route.query.filter));
const draft = ref(filter.value);
const page = shallowRef<PacketPage | null>(null),
  filterError = shallowRef(''),
  selected = shallowRef(Number(route.query.packet) || 0),
  relative = shallowRef(false),
  frame = shallowRef<PacketFrame | null>(null),
  frameError = shallowRef(''),
  framePending = shallowRef(false),
  attempt = shallowRef(0),
  path = shallowRef(''),
  source = shallowRef(0),
  expanded = shallowRef<ReadonlySet<string>>(new Set()),
  stream = shallowRef<PacketStream | null>(null),
  keysOpen = shallowRef(false);
const list = ref<InstanceType<typeof PacketList>>();
// 密钥变化后服务端重新载入原包，列表和当前数据包随之更新。
function keysChanged() {
  void list.value?.reload();
  attempt.value++;
}

function apply(value = draft.value) {
  draft.value = value.trim();
  stream.value = null;
  void router.replace({ query: { ...route.query, filter: draft.value || undefined, packet: undefined } });
}
watch(filter, value => (draft.value = value));
watch([kind, id, filter], () => {
  page.value = null;
  filterError.value = '';
  selected.value = 0;
  frame.value = null;
});
watch(
  [kind, id, selected, attempt],
  async ([, , number], _old, onCleanup) => {
    frameError.value = '';
    path.value = '';
    if (!number) return;
    const controller = new AbortController();
    onCleanup(() => controller.abort());
    framePending.value = true;
    try {
      const value = await readPacketFile<PacketFrame>(
        session.api,
        kind.value,
        id.value,
        `frames/${number}`,
        controller.signal,
      );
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
const suggestions = computed(() => {
  const value = draft.value.trim().toLowerCase();
  return commonFilters.filter(
    item => !value || value === filter.value || item.value.includes(value) || item.label.toLowerCase().includes(value),
  );
});

// 查看器占满剩余高度，三个区域各自滚动。
const root = ref<HTMLElement>(),
  height = shallowRef(0),
  upper = shallowRef(48),
  left = shallowRef(50);
function measure() {
  if (root.value) height.value = Math.max(480, window.innerHeight - root.value.getBoundingClientRect().top - 16);
}
let observer: ResizeObserver | undefined;
onMounted(() => {
  measure();
  window.addEventListener('resize', measure);
  observer = new ResizeObserver(measure);
  if (root.value?.parentElement) observer.observe(root.value.parentElement);
});
onBeforeUnmount(() => {
  window.removeEventListener('resize', measure);
  observer?.disconnect();
});
function drag(event: PointerEvent, axis: 'x' | 'y') {
  const handle = event.currentTarget as HTMLElement,
    area = handle.parentElement!.getBoundingClientRect();
  handle.setPointerCapture(event.pointerId);
  const move = (e: PointerEvent) => {
    const share =
      axis === 'y' ? ((e.clientY - area.top) / area.height) * 100 : ((e.clientX - area.left) / area.width) * 100;
    (axis === 'y' ? upper : left).value = Math.max(20, Math.min(80, share));
  };
  handle.addEventListener('pointermove', move);
  handle.addEventListener('lostpointercapture', () => handle.removeEventListener('pointermove', move), { once: true });
}
function failed(message: string) {
  if (message.startsWith('过滤表达式')) filterError.value = message;
}
</script>

<template>
  <PageHeader
    title="逐包查看"
    description="与 Wireshark 使用同一解析引擎和显示过滤器语法。点协议树中的字段可定位字节，点字节可反查字段。"
    notice="翻页与选包不修改原包。平台保留最近打开的几份原包，5 分钟不使用后自动关闭。"
  >
    <span v-if="page" class="muted"
      >{{ filter ? `匹配 ${formatNumber(page.matched)} / ` : '' }}{{ formatNumber(page.total) }} 包 ·
      {{ formatBytes(page.bytes) }}</span
    >
    <a-button v-if="page?.tls_keys" @click="apply(decryptedFilter)">只看已解密</a-button>
    <a-button @click="keysOpen = true"
      ><LockOutlined v-if="!page?.tls_keys" /><UnlockOutlined v-else />TLS 解密{{
        page?.tls_keys ? `（${formatNumber(page.tls_keys)} 条密钥）` : ''
      }}</a-button
    >
    <a-button @click="router.push('/traffic/archives')">返回归档</a-button>
  </PageHeader>
  <StatePanel v-if="!id" empty title="没有选择原包" description="请从原包归档、全流量回溯或告警详情中打开。" />
  <div v-else ref="root" class="packet-viewer" :style="{ height: `${height}px` }">
    <form class="viewer-filter" @submit.prevent="apply()">
      <a-auto-complete
        v-model:value="draft"
        :options="suggestions"
        :status="filterError ? 'error' : undefined"
        class="viewer-expression"
        aria-label="显示过滤器"
        placeholder="显示过滤器，例如 http.request、ip.addr == 192.0.2.1、tcp.port == 443"
        :default-active-first-option="false"
        allow-clear
        @select="(value: unknown) => apply(String(value))"
      >
        <template #option="{ value, label }"
          ><div class="viewer-suggestion">
            <span>{{ label }}</span><code>{{ value }}</code>
          </div></template
        >
      </a-auto-complete>
      <a-button type="primary" html-type="submit">应用</a-button>
      <a-button :disabled="!filter && !draft" @click="apply('')">清除</a-button>
      <a-button @click="relative = !relative">{{ relative ? '显示捕获时间' : '显示相对时间' }}</a-button>
    </form>
    <p v-if="filterError" class="viewer-error" role="alert">{{ filterError }}</p>
    <div class="viewer-panes">
      <section class="viewer-pane" :style="{ height: `${upper}%` }">
        <PacketList
          ref="list"
          :id="id"
          :api="session.api"
          :kind="kind"
          :filter="filter"
          :selected="selected"
          :relative="relative"
          @select="number => (selected = number)"
          @loaded="value => (page = value)"
          @failed="failed"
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
  <TlsKeysDrawer :api="session.api" :open="keysOpen" @close="keysOpen = false" @changed="keysChanged" />
  <PacketStreamView
    :id="id"
    :api="session.api"
    :kind="kind"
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
.packet-viewer {
  display: flex;
  flex-direction: column;
  min-width: 0;
  overflow: hidden;
  background: var(--surface);
  border: 1px solid var(--line);
  border-radius: 8px;
}
.viewer-filter {
  display: flex;
  gap: 8px;
  padding: 10px 12px;
  border-bottom: 1px solid var(--line);
}
.viewer-expression {
  flex: 1;
  min-width: 0;
}
.viewer-suggestion {
  display: flex;
  gap: 16px;
  justify-content: space-between;
}
.viewer-suggestion code,
.viewer-status code {
  overflow: hidden;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
  color: var(--muted);
  white-space: nowrap;
  text-overflow: ellipsis;
}
.viewer-error {
  padding: 6px 12px;
  margin: 0;
  color: var(--danger);
  background: var(--danger-surface);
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
