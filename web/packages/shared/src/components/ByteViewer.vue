<script setup lang="ts">
import { formatNumber } from '../utils/format';
import { useFeedback } from '../composables/useFeedback';
import { computed, nextTick, ref, shallowRef, useId, watch } from 'vue';
import { Radio, Pagination as APagination } from 'ant-design-vue';
import {
  byteNeedle,
  decodeUTF8,
  eveBytes,
  findBytes,
  hexRows,
  markedHex,
  markedText,
  readableText,
  type ByteMark,
  type ByteRange,
  type ByteSearch,
} from '../evidence';
const message = useFeedback();
const ARadioGroup = Radio.Group,
  ARadioButton = Radio.Button;
const props = withDefaults(
  defineProps<{
    original: string;
    source?: 'eve' | 'frame' | 'syslog';
    // 告警同时带有载荷和数据包时选择显示哪一份。
    kind?: 'payload' | 'packet';
    // 规则命中的字节范围。
    highlights?: readonly ByteRange[];
    title?: string;
  }>(),
  { source: 'eve', kind: 'payload', highlights: () => [], title: '字节证据' },
);
const pageBytes = 256;
const mode = shallowRef<'hex' | 'utf8'>('hex'),
  page = shallowRef(1),
  content = ref<HTMLElement>();
const searchKind = shallowRef<'hex' | 'utf8'>('utf8'),
  query = shallowRef(''),
  searchError = shallowRef(''),
  search = shallowRef<ByteSearch>(),
  matchIndex = shallowRef(0),
  matchLength = shallowRef(0),
  searchId = useId();
const evidence = computed(() => eveBytes(props.original, props.kind)),
  bytes = computed(() => (evidence.value.state === 'available' ? evidence.value.bytes : new Uint8Array())),
  text = computed(() => decodeUTF8(bytes.value));
const rendered = computed(() =>
  mode.value === 'hex' ? hexRows(bytes.value, (page.value - 1) * pageBytes, pageBytes) : text.value.text,
);
const activeOffset = computed(() => search.value?.offsets[matchIndex.value]);
const marks = computed<ByteMark[]>(() => [
  ...props.highlights.map(range => ({ ...range, kind: 'rule' as const })),
  ...(activeOffset.value === undefined
    ? []
    : [{ offset: activeOffset.value, length: matchLength.value, kind: 'search' as const }]),
]);
const fragments = computed(() =>
  mode.value === 'hex'
    ? markedHex(bytes.value, (page.value - 1) * pageBytes, pageBytes, marks.value)
    : markedText(bytes.value, marks.value),
);
function resetSearch() {
  search.value = undefined;
  searchError.value = '';
  matchIndex.value = 0;
  matchLength.value = 0;
}
function show(offset: number) {
  page.value = Math.floor(offset / pageBytes) + 1;
}
// 载荷以可读文本为主时直接显示文本，并翻到第一处命中。
function restore() {
  mode.value =
    evidence.value.state === 'available' && evidence.value.kind === 'payload' && readableText(bytes.value)
      ? 'utf8'
      : 'hex';
  show(props.highlights[0]?.offset ?? 0);
}
watch([query, searchKind], resetSearch);
watch(
  () => [props.original, props.kind],
  () => {
    query.value = '';
    resetSearch();
    restore();
  },
  { immediate: true },
);
watch(
  () => props.highlights,
  ranges => show(ranges[0]?.offset ?? 0),
);
// 由外部定位到指定字节，例如点击一项命中条件。
async function reveal(offset: number) {
  if (mode.value === 'hex') show(offset);
  await nextTick();
  const target = [...(content.value?.querySelectorAll<HTMLElement>('mark') ?? [])];
  const first = props.highlights.findIndex(range => range.offset === offset);
  (target[mode.value === 'hex' ? 0 : Math.max(0, first)] ?? content.value)?.scrollIntoView({ block: 'nearest' });
}
defineExpose({ reveal });
function locate(index: number) {
  matchIndex.value = index;
  const offset = activeOffset.value;
  if (offset !== undefined) {
    mode.value = 'hex';
    show(offset);
  }
}
function submitSearch() {
  resetSearch();
  try {
    const needle = byteNeedle(query.value, searchKind.value);
    matchLength.value = needle.length;
    search.value = findBytes(bytes.value, needle);
    locate(0);
  } catch (error) {
    searchError.value = error instanceof Error ? error.message : '字节查找失败，请核对输入内容';
  }
}
async function copy() {
  try {
    await navigator.clipboard.writeText(rendered.value);
    message.success('已复制当前内容');
  } catch {
    message.error('复制失败，请选择内容后手动复制');
  }
}
const notes = {
  syslog: '接收器保存的消息原文，不含 TCP/TLS 分帧和网络包头。',
  frame: '已核验原包的实际捕获字节，单包不证明完整会话或握手。',
  eve: '检测引擎随告警导出的副本，完整会话需查看原包。',
};
</script>
<template>
  <section :aria-label="title || '字节证据'" class="byte-viewer">
    <div class="byte-toolbar">
      <h2 v-if="title">{{ title }}</h2>
      <span v-if="evidence.state === 'available'" class="page-description" :title="notes[source]">
        {{ source === 'syslog' ? 'Syslog 原始消息字节' : evidence.kind === 'packet' ? '数据包字节' : '应用载荷字节' }} ·
        {{ formatNumber(bytes.length) }} B
      </span>
      <a-radio-group
        button-style="solid"
        v-if="evidence.state === 'available'"
        v-model:value="mode"
        size="small"
        aria-label="字节展示方式"
        ><a-radio-button value="hex">HEX</a-radio-button
        ><a-radio-button value="utf8">文本</a-radio-button></a-radio-group
      ><a-button v-if="evidence.state === 'available' && (mode === 'hex' || text.valid)" size="small" @click="copy"
        >复制当前内容</a-button
      >
    </div>
    <template v-if="evidence.state === 'available'">
      <a-alert
        v-if="mode === 'utf8' && !text.valid"
        type="warning"
        message="字节包含无效 UTF-8 序列，请使用 HEX 查看"
        show-icon
      />
      <pre
        v-else
        ref="content"
        class="byte-content technical"
        :data-mode="mode"
      ><template v-for="(fragment, index) in fragments" :key="index"><mark v-if="fragment.kind" :data-kind="fragment.kind" :aria-label="fragment.kind === 'rule' ? '规则命中字节' : '当前匹配字节'">{{fragment.text}}</mark><template v-else>{{fragment.text}}</template></template></pre>
      <a-pagination
        v-if="mode === 'hex' && bytes.length > pageBytes"
        v-model:current="page"
        :total="bytes.length"
        :page-size="pageBytes"
        :show-size-changer="false"
        size="small"
        :show-total="(total: number) => `${formatNumber(total)} B · 每页 ${pageBytes} B`"
      />
      <form class="byte-search" aria-label="字节查找" @submit.prevent="submitSearch">
        <a-radio-group button-style="solid" v-model:value="searchKind" size="small" aria-label="字节查找方式"
          ><a-radio-button value="utf8">文本</a-radio-button
          ><a-radio-button value="hex">HEX</a-radio-button></a-radio-group
        >
        <label :for="searchId">查找内容</label
        ><a-input
          :id="searchId"
          v-model:value="query"
          size="small"
          :maxlength="4096"
          :placeholder="searchKind === 'hex' ? '例如 47 45 54 或 47:45:54' : '区分大小写的文本'"
          :aria-invalid="Boolean(searchError)"
          :aria-describedby="searchError ? `${searchId}-error` : undefined"
          allow-clear
          class="byte-search-input"
        />
        <a-button html-type="submit" size="small">查找</a-button>
      </form>
      <p v-if="searchError" :id="`${searchId}-error`" class="byte-error" role="alert">{{ searchError }}</p>
      <div v-if="search" class="byte-matches" role="status" aria-live="polite">
        <template v-if="search.offsets.length"
          ><span
            >{{ search.limited ? '前 ' : '' }}{{ formatNumber(search.offsets.length) }} 处匹配 · 第
            {{ matchIndex + 1 }} 处 · 字节偏移 0x{{ activeOffset!.toString(16).padStart(8, '0') }}（{{
              activeOffset
            }}
            B）</span
          ><a-button size="small" :disabled="matchIndex === 0" @click="locate(matchIndex - 1)">上一处</a-button
          ><a-button size="small" :disabled="matchIndex === search.offsets.length - 1" @click="locate(matchIndex + 1)"
            >下一处</a-button
          ><a-button size="small" @click="locate(matchIndex)">定位当前</a-button></template
        >
        <span v-else>未找到匹配内容</span>
        <span v-if="search.limited" class="page-description">匹配过多，仅保留前 1,000 处；请缩小查找范围。</span>
      </div>
    </template>
    <a-empty v-else-if="evidence.state === 'missing'" :description="evidence.message" :image="false" />
    <a-alert v-else type="warning" :message="evidence.message" show-icon />
  </section>
</template>
<style scoped>
.byte-viewer {
  min-width: 0;
  margin-top: var(--section-gap);
}
.byte-toolbar {
  display: flex;
  align-items: center;
  gap: var(--related-gap);
  flex-wrap: wrap;
  margin-bottom: var(--related-gap);
}
.byte-toolbar h2 {
  margin: 0;
}
.byte-toolbar .page-description {
  margin-right: auto;
}
.byte-content {
  overflow: auto;
  white-space: pre;
  background: var(--table-header);
  padding: var(--section-gap);
  border: 1px solid var(--line);
  border-radius: 6px;
  margin: 0 0 var(--related-gap);
  font-size: 12px;
  line-height: 1.7;
  tab-size: 2;
}
.byte-content[data-mode='utf8'] {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
.byte-search,
.byte-matches {
  display: flex;
  align-items: center;
  gap: var(--related-gap);
  flex-wrap: wrap;
  margin-bottom: var(--related-gap);
}
.byte-search-input {
  flex: 1 1 200px;
  min-width: 160px;
}
.byte-error {
  color: var(--danger);
  margin: 0 0 var(--related-gap);
}
.byte-matches {
  font-size: 12px;
}
.byte-content mark {
  border-radius: 2px;
  background: var(--hit-surface);
  color: var(--surface);
}
.byte-content mark[data-kind='search'] {
  background: var(--primary);
  color: var(--surface);
}
</style>
