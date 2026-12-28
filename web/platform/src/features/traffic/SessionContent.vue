<script setup lang="ts">
import { computed, nextTick, ref, shallowRef, watch } from 'vue';
import { Radio } from 'ant-design-vue';
import type { ApiClient } from '@starbeacon/shared/api.ts';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { markedHex, markedText, type ByteMark } from '@starbeacon/shared/evidence.ts';
import { formatBytes, formatNumber } from '@starbeacon/shared/utils/format.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import type { LocatedCondition, RuleReading } from '../alerts/ruleMatch';
import { readPacketFile, type PacketTarget, type SessionConversation } from './packetView';
import { hitMarks, locateSession, sessionParts, type SessionPart } from './sessionParts';

// 从原包还原一条会话的双向内容。规则命中的部分标红，并滚动到所在的报文。
const props = defineProps<{
  api: ApiClient;
  target: PacketTarget;
  at?: string;
  rule?: RuleReading;
  flow?: { source: string; destination: string };
}>();
const emit = defineEmits<{ located: [conditions: LocatedCondition[] | undefined]; failed: [message: string] }>();
const ARadioGroup = Radio.Group,
  ARadioButton = Radio.Button;
const data = shallowRef<SessionConversation | null>(null),
  pending = shallowRef(true),
  error = shallowRef(''),
  attempt = shallowRef(0),
  side = shallowRef<'all' | 'client' | 'server'>('all'),
  mode = shallowRef<'text' | 'hex'>('text'),
  opened = shallowRef<ReadonlySet<number>>(new Set());
const body = ref<HTMLElement>();
const partLimit = 16 * 1024,
  binaryPreview = 256,
  visibleParts = 40;

watch(
  [() => [props.target.kind, props.target.id, props.target.digest].join('/'), attempt],
  async (_value, _old, onCleanup) => {
    const controller = new AbortController();
    onCleanup(() => controller.abort());
    data.value = null;
    error.value = '';
    pending.value = true;
    opened.value = new Set();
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
  locateSession(props.rule, parts.value, seconds.value, props.flow ?? { source: '', destination: '' }),
);
const nearest = computed(() => {
  if (located.value) return located.value.part;
  let best = 0;
  parts.value.forEach((part, index) => {
    const distance = (item: SessionPart) => Math.abs(Number(item.time ?? 0) - seconds.value);
    if (distance(part) < distance(parts.value[best]!)) best = index;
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

function render({ part, index }: { part: SessionPart; index: number }) {
  const own = index === located.value?.part ? marks.value : [],
    all = opened.value.has(index),
    lastMark = Math.max(0, ...own.map(mark => mark.offset + mark.length));
  if (mode.value === 'hex') {
    const limit = all ? part.bytes.length : Math.max(2048, Math.ceil(lastMark / 16) * 16);
    return {
      text: [],
      binary: markedHex(part.bytes, 0, limit, own),
      hidden: Math.max(0, part.bytes.length - limit),
    };
  }
  const textEnd = Math.min(part.textEnd, all ? part.textEnd : Math.max(partLimit, lastMark));
  const text = markedText(
    part.bytes.subarray(0, textEnd),
    own.filter(mark => mark.offset < textEnd),
  ).map(item => ({
    ...item,
    // 控制字符换成可见占位。
    text: item.text.replaceAll('\r\n', '\n').replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '·'),
  }));
  const binaryBytes = part.bytes.length - part.textEnd,
    binaryLimit = all ? binaryBytes : Math.max(binaryPreview, lastMark - part.textEnd);
  return {
    text,
    binary: binaryBytes ? markedHex(part.bytes, part.textEnd, binaryLimit, own) : [],
    hidden: part.textEnd - textEnd + Math.max(0, binaryBytes - binaryLimit),
  };
}
const blocks = computed(() => shown.value.map(item => ({ ...item, ...render(item) })));
const stamp = (part: SessionPart) =>
  part.time && data.value?.started_at
    ? formatTime(new Date(Date.parse(data.value.started_at) + Number(part.time) * 1000).toISOString(), {
        fraction: 'milliseconds',
      })
    : '';
function open(index: number) {
  opened.value = new Set([...opened.value, index]);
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
          </header>
          <pre
            v-if="block.text.length"
          ><template v-for="(item, at) in block.text" :key="at"><mark v-if="item.kind">{{ item.text }}</mark><template v-else>{{ item.text }}</template></template></pre>
          <template v-if="block.binary.length">
            <p v-if="mode === 'text'" class="muted">
              {{ block.text.length ? '正文为二进制内容' : '二进制内容' }}，共
              {{ formatBytes(block.part.bytes.length - block.part.textEnd) }}
            </p>
            <pre
              class="session-hex"
            ><template v-for="(item, at) in block.binary" :key="at"><mark v-if="item.kind">{{ item.text }}</mark><template v-else>{{ item.text }}</template></template></pre>
          </template>
          <a-button v-if="block.hidden" type="link" size="small" @click="open(block.index)"
            >显示其余 {{ formatBytes(block.hidden) }}</a-button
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
