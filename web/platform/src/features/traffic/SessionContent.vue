<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, shallowRef, watch } from 'vue';
import { Checkbox, Radio } from 'ant-design-vue';
import type { ApiClient } from '@starbeacon/shared/api.ts';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { markedHex, markedText, type ByteFragment, type ByteMark } from '@starbeacon/shared/evidence.ts';
import { formatBytes, formatNumber } from '@starbeacon/shared/utils/format.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import type { LocatedCondition, RuleReading } from '../alerts/ruleMatch';
import { binaryKind, bodyNotes, readableBody, readableStrings } from './httpBody';
import { readPacketFile, type PacketTarget, type SessionConversation } from './packetView';
import { closest, hitMarks, locateSession, sessionParts, type SessionPart } from './sessionParts';

// 从原包还原一条会话的双向内容。规则命中的部分标红，并滚动到所在的报文。
const props = defineProps<{
  api: ApiClient;
  target: PacketTarget;
  at?: string;
  rule?: RuleReading;
  flow?: { source: string; destination: string };
  path?: string;
}>();
const emit = defineEmits<{ located: [conditions: LocatedCondition[] | undefined]; failed: [message: string] }>();
const ACheckbox = Checkbox,
  ARadioGroup = Radio.Group,
  ARadioButton = Radio.Button;
const data = shallowRef<SessionConversation | null>(null),
  pending = shallowRef(true),
  error = shallowRef(''),
  attempt = shallowRef(0),
  side = shallowRef<'all' | 'client' | 'server'>('all'),
  mode = shallowRef<'text' | 'hex'>('text'),
  formatted = shallowRef(true),
  images = shallowRef<Readonly<Record<number, string>>>({}),
  opened = shallowRef<Readonly<Record<number, number>>>({});
const body = ref<HTMLElement>();
// 大段内容分次展开，一次全部写入页面会使浏览器停顿。
const textStep = 64 * 1024,
  partLimit = 16 * 1024,
  hexStep = 16 * 1024,
  binaryPreview = 512,
  visibleParts = 40;

watch(
  [() => [props.target.kind, props.target.id, props.target.digest].join('/'), attempt],
  async (_value, _old, onCleanup) => {
    const controller = new AbortController();
    onCleanup(() => controller.abort());
    data.value = null;
    error.value = '';
    pending.value = true;
    opened.value = {};
    clearImages();
    // 连续切换记录时不为一闪而过的记录启动解析。
    await new Promise(resolve => setTimeout(resolve, 250));
    if (controller.signal.aborted) return;
    try {
      const value = await readPacketFile<SessionConversation>(
        props.api,
        props.target,
        'conversation',
        controller.signal,
      );
      if (controller.signal.aborted) return;
      if (!Array.isArray(value?.segments) || !Array.isArray(value.protocols))
        throw new Error('会话还原结果不完整，请重试');
      data.value = value;
    } catch (e) {
      if (controller.signal.aborted) return;
      error.value = e instanceof Error ? e.message : '会话还原失败，请重试';
      emit('failed', error.value);
    } finally {
      if (!controller.signal.aborted) pending.value = false;
    }
  },
  { immediate: true },
);

const parts = computed(() => (data.value ? sessionParts(data.value) : []));
const sealed = computed(() => !!data.value?.protocols.some(name => name.startsWith('TLS') || name === 'QUIC'));
const seconds = computed(() =>
  props.at && data.value?.started_at ? (Date.parse(props.at) - Date.parse(data.value.started_at)) / 1000 : 0,
);
const located = computed(() =>
  locateSession(props.rule, parts.value, seconds.value, props.flow ?? { source: '', destination: '' }, props.path),
);
const nearest = computed(() => {
  if (located.value) return located.value.part;
  const closer = closest(seconds.value, props.path);
  let best = 0;
  parts.value.forEach((part, index) => {
    if (closer(part, parts.value[best]!)) best = index;
  });
  return best;
});
// 长连接可能有几百次交互，只显示所需位置前后的部分。
const windowed = computed(() => {
  const start = Math.max(
    0,
    Math.min(nearest.value - Math.floor(visibleParts / 2), Math.max(0, parts.value.length - visibleParts)),
  );
  return parts.value.slice(start, start + visibleParts).map((part, index) => ({ part, index: start + index }));
});
const shown = computed(() =>
  windowed.value.filter(({ part }) => side.value === 'all' || part.server === (side.value === 'server')),
);
const marks = computed<ByteMark[]>(() => hitMarks(located.value?.conditions ?? []));

// 说明不属于任何报文的内容从何而来。
function fragmentNote(index: number) {
  const { server } = parts.value[index]!,
    before = parts.value
      .slice(0, index)
      .filter(part => part.server === server)
      .at(-1)?.http;
  if (!before) return '抓取开始时这条报文已经在传输，没有抓到头部，以下为原始内容';
  if (before.body === 'partial' || before.body === 'missing') return '上一条报文没有抓全，这是它的后续内容';
  return '跟在上一条报文之后，但不符合 HTTP 格式，可能是协议升级后的数据、隧道或伪装成 HTTP 的流量';
}
const visible = (text: string) => text.replaceAll('\r\n', '\n').replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '·');
function render({ part, index }: { part: SessionPart; index: number }) {
  const own = index === located.value?.part ? marks.value : [],
    more = opened.value[index] ?? 0,
    lastMark = Math.max(0, ...own.map(mark => mark.offset + mark.length)),
    head = Math.min(part.http?.head ?? 0, part.bytes.length),
    size = part.bytes.length - head;
  const block = {
    head: [] as ByteFragment[],
    body: [] as ByteFragment[],
    hex: [] as ByteFragment[],
    title: '',
    warning: '',
    binary: '',
    image: '',
    strings: [] as string[],
    hidden: 0,
  };
  if (mode.value === 'hex') {
    const limit = Math.max(2048 + more * hexStep, Math.ceil(lastMark / 16) * 16);
    return {
      ...block,
      hex: markedHex(part.bytes, 0, limit, own),
      hidden: Math.max(0, part.bytes.length - limit),
    };
  }
  const slice = (start: number, end: number, charset?: string) =>
    markedText(
      part.bytes.subarray(start, end),
      own
        .filter(mark => mark.offset < end && mark.offset + mark.length > start)
        .map(mark => {
          const from = Math.max(mark.offset, start);
          return { ...mark, offset: from - start, length: mark.offset + mark.length - from };
        }),
      charset,
    ).map(item => ({ ...item, text: visible(item.text) }));
  if (part.http) {
    block.head = slice(0, head);
    const last = block.head.at(-1);
    if (last) last.text = last.text.trimEnd();
    Object.assign(block, bodyNotes(part.http, new TextDecoder().decode(part.bytes.subarray(0, 64)), size));
  } else if (data.value?.protocol === 'HTTP') block.warning = fragmentNote(index);
  if (!size) return block;
  if (part.textEnd > head) {
    const end = Math.min(part.bytes.length, head + Math.max(partLimit + more * textStep, lastMark - head));
    // 整理后的文字与原始位置不再对应，正文中有命中时保持原样。
    const tidy =
      part.http && formatted.value && lastMark <= head
        ? readableBody(new TextDecoder(part.charset).decode(part.bytes.subarray(head)), part.http.type)
        : undefined;
    if (tidy === undefined) block.body = slice(head, end, part.charset);
    else {
      const limit = partLimit + more * textStep;
      block.body = [{ text: visible(tidy.slice(0, limit)) }];
      block.hidden = Math.max(0, tidy.length - limit);
      return block;
    }
    block.hidden = part.bytes.length - end;
    return block;
  }
  const bytes = part.bytes.subarray(head),
    kind = binaryKind(bytes),
    limit = Math.max(binaryPreview + more * hexStep, Math.ceil((lastMark - head) / 16) * 16);
  block.binary = kind.label;
  if (kind.image && part.http?.body === 'complete') block.image = kind.image;
  if (!kind.sealed && !kind.image) block.strings = readableStrings(bytes);
  block.hex = markedHex(part.bytes, head, limit, own);
  block.hidden = Math.max(0, size - limit);
  return block;
}
const blocks = computed(() => shown.value.map(item => ({ ...item, ...render(item) })));
// 图片来自被检测的流量，由使用者决定是否显示。
function showImage(index: number, type: string) {
  const part = parts.value[index]!;
  const url = URL.createObjectURL(new Blob([part.bytes.slice(part.http?.head ?? 0)], { type }));
  images.value = { ...images.value, [index]: url };
}
function clearImages() {
  for (const url of Object.values(images.value)) URL.revokeObjectURL(url);
  images.value = {};
}
onBeforeUnmount(clearImages);
const stamp = (part: SessionPart) =>
  part.time && data.value?.started_at
    ? formatTime(new Date(Date.parse(data.value.started_at) + Number(part.time) * 1000).toISOString(), {
        fraction: 'milliseconds',
      })
    : '';
function open(index: number) {
  opened.value = { ...opened.value, [index]: (opened.value[index] ?? 0) + 1 };
}
async function reveal() {
  side.value = 'all';
  await nextTick();
  const target = body.value?.querySelector('mark') ?? body.value?.querySelector(`[data-part="${nearest.value}"]`);
  target?.scrollIntoView?.({ block: 'center' });
}
// 只滚动会话区域，不带动外层页面。
async function align() {
  await nextTick();
  const box = body.value,
    target =
      box?.querySelector<HTMLElement>('mark') ?? box?.querySelector<HTMLElement>(`[data-part="${nearest.value}"]`);
  if (box && target) box.scrollTop += target.getBoundingClientRect().top - box.getBoundingClientRect().top - 60;
}
watch(
  [located, data],
  () => {
    if (!data.value) return;
    emit('located', located.value?.conditions);
    void align();
  },
  { immediate: true },
);
// 命中所在的数据包，切换到协议解析时直接选中。
const packet = computed(() => parts.value[nearest.value]?.number ?? 0);
defineExpose({ align, packet, reveal });
</script>

<template>
  <div class="session-content">
    <StatePanel
      v-if="pending || error || !parts.length"
      :loading="pending"
      :error="error"
      empty
      :description="
        pending
          ? '正在从原包还原会话'
          : sealed
            ? '会话已加密，没有可以直接阅读的内容。导入会话密钥后可以解密，也可以在“协议解析”中查看握手信息'
            : '这条会话没有应用数据，只有连接建立或关闭的报文'
      "
      @retry="attempt++"
    />
    <template v-else-if="data">
      <div class="session-bar">
        <span class="session-summary"
          ><strong>{{ data.protocols.join('、') || data.protocol }}</strong
          ><span class="muted"
            >{{ data.origin?.kind === 'event' ? '由告警携带的内容还原' : '由原包还原' }} ·
            {{ formatNumber(data.packets) }} 个数据包<template v-if="parts.length > windowed.length">
              · 显示 {{ formatNumber(parts.length) }} 段中的 {{ windowed.length }} 段</template
            ></span
          ></span
        >
        <a-checkbox v-if="mode === 'text' && data.protocol === 'HTTP'" v-model:checked="formatted"
          >整理正文格式</a-checkbox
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
      <p v-if="sealed && ['TCP', 'UDP'].includes(data.protocol)" class="session-note muted">
        会话已加密，以下为密文。导入会话密钥后显示解密内容。
      </p>
      <div ref="body" class="session-body" tabindex="0" aria-label="会话内容">
        <section
          v-for="block in blocks"
          :key="block.index"
          class="session-part"
          :data-part="block.index"
          :data-server="block.part.server || undefined"
        >
          <header>
            <strong>{{ block.part.server ? '服务端 → 客户端' : '客户端 → 服务端' }}</strong>
            <span class="muted">{{ stamp(block.part) }} · {{ formatBytes(block.part.bytes.length) }}</span>
            <span v-if="block.part.http?.request" class="session-request muted" :title="block.part.http.request"
              >响应 {{ block.part.http.request }}</span
            >
          </header>
          <pre
            v-if="block.head.length"
          ><template v-for="(item, at) in block.head" :key="at"><mark v-if="item.kind">{{ item.text }}</mark><template v-else>{{ item.text }}</template></template></pre>
          <p v-if="block.title" class="session-title muted">
            {{ block.title }}<template v-if="block.binary"> · {{ block.binary }}</template>
          </p>
          <p v-else-if="block.binary" class="session-title muted">{{ block.binary }}</p>
          <p v-if="block.warning" class="session-warning">{{ block.warning }}</p>
          <pre
            v-if="block.body.length"
          ><template v-for="(item, at) in block.body" :key="at"><mark v-if="item.kind">{{ item.text }}</mark><template v-else>{{ item.text }}</template></template></pre>
          <img v-if="images[block.index]" :src="images[block.index]" alt="响应正文中的图片" />
          <a-button
            v-else-if="block.image"
            size="small"
            class="session-image"
            @click="showImage(block.index, block.image)"
            >显示图片</a-button
          >
          <template v-if="block.strings.length">
            <p class="muted">其中的可读内容</p>
            <pre class="session-strings">{{ block.strings.join('\n') }}</pre>
          </template>
          <template v-if="block.hex.length">
            <p v-if="block.strings.length" class="muted">十六进制</p>
            <pre
              class="session-hex"
            ><template v-for="(item, at) in block.hex" :key="at"><mark v-if="item.kind">{{ item.text }}</mark><template v-else>{{ item.text }}</template></template></pre>
          </template>
          <a-button v-if="block.hidden" type="link" size="small" @click="open(block.index)"
            >继续显示，剩余 {{ formatBytes(block.hidden) }}</a-button
          >
        </section>
      </div>
      <p v-if="data.truncated || data.origin?.limited" class="muted">
        会话较长，这里只还原了告警时刻附近的内容。完整内容可在逐包查看中打开整份原包。
      </p>
    </template>
  </div>
</template>

<style scoped>
.session-content {
  min-width: 0;
}
.session-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  margin-bottom: var(--related-gap);
}
.session-summary {
  display: flex;
  flex: 1;
  flex-wrap: wrap;
  gap: 2px 10px;
  align-items: baseline;
  min-width: 240px;
}
.session-body {
  max-height: min(560px, 60vh);
  overflow: auto;
  border: 1px solid var(--line);
  border-radius: 8px;
}
.session-part {
  padding: 8px 14px 10px;
  border-left: 3px solid var(--violet);
}
.session-part + .session-part {
  border-top: 1px solid var(--line);
}
.session-part[data-server] {
  background: var(--table-header);
  border-left-color: var(--primary);
}
.session-part header {
  display: flex;
  gap: 10px;
  align-items: baseline;
  margin-bottom: 4px;
  font-size: 12px;
}
.session-part pre {
  margin: 0;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
  line-height: 1.7;
  color: var(--record-text);
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
.session-part .session-hex {
  overflow-x: auto;
  white-space: pre;
}
.session-part p {
  margin: 6px 0 4px;
  font-size: 12px;
}
.session-part header strong {
  flex: none;
}
.session-part header .session-request {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-align: right;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.session-part .session-title {
  padding-top: 6px;
  border-top: 1px dashed var(--line);
}
.session-part .session-warning {
  color: var(--warning);
}
.session-part .session-strings {
  max-height: 180px;
  overflow: auto;
}
.session-part img {
  display: block;
  max-width: 100%;
  max-height: 320px;
}
.session-part mark {
  padding: 1px 2px;
  font-weight: 600;
  color: var(--surface);
  background: var(--hit-surface);
  border-radius: 2px;
}
.session-content > p {
  margin: var(--related-gap) 0 0;
  font-size: 12px;
}
.session-content > .session-note {
  margin: 0 0 var(--related-gap);
}
</style>
