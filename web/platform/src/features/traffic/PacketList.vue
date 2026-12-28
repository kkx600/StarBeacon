<script setup lang="ts">
import { computed, nextTick, ref, shallowRef, triggerRef, watch } from 'vue';
import type { ApiClient } from '@starbeacon/shared/api.ts';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';
import { readPacketFile, type PacketPage, type PacketRow, type PacketTarget } from './packetView';
import { useVirtualRows } from './useVirtualRows';

const props = defineProps<{
  api: ApiClient;
  target: PacketTarget;
  filter: string;
  selected: number;
  relative: boolean;
}>();
const emit = defineEmits<{ select: [number: number]; loaded: [page: PacketPage]; failed: [message: string] }>();

const chunk = 200,
  rowHeight = 26;
const chunks = shallowRef(new Map<number, PacketRow[]>()),
  matched = shallowRef(0),
  total = shallowRef(0),
  startedAt = shallowRef<number>(),
  pending = shallowRef(true),
  slow = shallowRef(false),
  error = shallowRef('');
const body = ref<HTMLElement>();
const { first, count, scroll, reveal, restart } = useVirtualRows(body, () => matched.value, rowHeight);
let controller = new AbortController();
const requested = new Set<number>();

async function load(index: number) {
  if (requested.has(index)) return;
  requested.add(index);
  const { signal } = controller;
  const query = new URLSearchParams({ skip: String(index * chunk), limit: String(chunk) });
  if (props.filter) query.set('filter', props.filter);
  try {
    const page = await readPacketFile<PacketPage>(props.api, props.target, `frames?${query}`, signal);
    if (signal.aborted) return;
    chunks.value.set(index, page.items);
    triggerRef(chunks);
    if (index) return;
    matched.value = page.matched;
    total.value = page.total;
    startedAt.value = page.started_at ? microseconds(page.started_at) : undefined;
    emit('loaded', page);
    // 没有过滤条件时序号即位置，指定的数据包可以在后面的页。
    const known = props.filter
      ? page.items.some(row => row.number === props.selected)
      : props.selected > 0 && props.selected <= page.matched;
    if (page.items.length && !known) emit('select', page.items[0]!.number);
  } catch (e) {
    if (signal.aborted) return;
    requested.delete(index);
    const message = e instanceof Error ? e.message : '数据包读取失败，请重试';
    if (index) return;
    error.value = message;
    emit('failed', message);
  }
}
async function restartQuery() {
  controller.abort();
  controller = new AbortController();
  requested.clear();
  chunks.value = new Map();
  matched.value = 0;
  error.value = '';
  pending.value = true;
  slow.value = false;
  const active = controller;
  const timer = setTimeout(() => {
    if (active === controller) slow.value = true;
  }, 1500);
  await load(0);
  clearTimeout(timer);
  if (active !== controller) return;
  pending.value = false;
  restart();
  if (props.filter || props.selected <= 1) return;
  await nextTick();
  reveal(props.selected - 1);
}
watch(() => [props.target.kind, props.target.id, props.target.digest, props.filter], restartQuery, { immediate: true });

const rows = computed(() =>
  Array.from({ length: Math.max(0, count.value) }, (_, index) => {
    const position = first.value + index;
    return { position, row: chunks.value.get(Math.floor(position / chunk))?.[position % chunk] };
  }),
);
watch([first, count, matched], () => {
  if (!matched.value) return;
  const from = Math.floor(first.value / chunk),
    to = Math.floor(Math.max(first.value, first.value + count.value - 1) / chunk);
  for (let index = from; index <= to; index++) void load(index);
});

// 浏览器的时间只精确到毫秒，微秒部分从原文读取。
function microseconds(stamp: string) {
  const fraction = /\.(\d+)/.exec(stamp)?.[1] ?? '';
  return Math.floor(Date.parse(stamp) / 1000) * 1e6 + Number(fraction.slice(0, 6).padEnd(6, '0'));
}
// 捕获时间按本地时区显示到微秒，便于与告警时间对照。
function clock(row: PacketRow) {
  const offset = Number(row.time);
  if (props.relative || startedAt.value === undefined || !Number.isFinite(offset)) return row.time;
  const micros = startedAt.value + Math.round(offset * 1e6),
    date = new Date(Math.floor(micros / 1000));
  const two = (value: number) => String(value).padStart(2, '0');
  return `${two(date.getHours())}:${two(date.getMinutes())}:${two(date.getSeconds())}.${String(micros % 1e6).padStart(6, '0')}`;
}
function position(number: number) {
  for (const [index, items] of chunks.value) {
    const at = items.findIndex(row => row.number === number);
    if (at >= 0) return index * chunk + at;
  }
  return -1;
}
function move(step: number) {
  const next = Math.max(0, Math.min(matched.value - 1, position(props.selected) + step)),
    row = chunks.value.get(Math.floor(next / chunk))?.[next % chunk];
  reveal(next);
  if (row) emit('select', row.number);
}
function key(event: KeyboardEvent) {
  const page = Math.max(1, Math.floor((body.value?.clientHeight ?? 0) / rowHeight) - 1);
  const step = { ArrowDown: 1, ArrowUp: -1, PageDown: page, PageUp: -page, Home: -matched.value, End: matched.value }[
    event.key
  ];
  if (!step) return;
  event.preventDefault();
  move(step);
}
defineExpose({ reload: restartQuery });
</script>

<template>
  <div class="packet-list">
    <StatePanel
      v-if="pending || error || !matched"
      :loading="pending"
      :error="error"
      :empty="!matched"
      :description="
        pending
          ? slow
            ? '正在载入原包，首次打开较大的文件需要几秒到几十秒'
            : '正在读取'
          : filter
            ? '没有符合过滤条件的数据包'
            : '这份原包没有数据包'
      "
      @retry="restartQuery"
    />
    <div
      v-else
      ref="body"
      class="packet-scroll"
      tabindex="0"
      role="grid"
      aria-label="数据包列表"
      :aria-rowcount="matched"
      @scroll.passive="scroll"
      @keydown="key"
    >
      <div class="packet-row packet-head" role="row">
        <span role="columnheader">序号</span><span role="columnheader">{{ relative ? '相对时间' : '时间' }}</span
        ><span role="columnheader">来源</span><span role="columnheader">目的</span><span role="columnheader">协议</span
        ><span role="columnheader">长度</span><span role="columnheader">说明</span>
      </div>
      <div class="packet-rows" :style="{ height: `${matched * rowHeight}px` }">
        <div :style="{ transform: `translateY(${first * rowHeight}px)` }">
          <div
            v-for="{ position: at, row } in rows"
            :key="at"
            class="packet-row"
            role="row"
            :aria-selected="row?.number === selected"
            :data-problem="row?.problem || undefined"
            @click="row && emit('select', row.number)"
          >
            <template v-if="row">
              <span role="gridcell">{{ formatNumber(row.number) }}</span><span role="gridcell">{{ clock(row) }}</span
              ><span role="gridcell" :title="row.source">{{ row.source }}</span
              ><span role="gridcell" :title="row.destination">{{ row.destination }}</span
              ><span role="gridcell" class="packet-protocol">{{ row.protocol }}</span
              ><span role="gridcell">{{ row.length }}</span
              ><span role="gridcell" :title="row.info">{{ row.info }}</span>
            </template>
            <span v-else class="muted">读取中</span>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.packet-list {
  display: flex;
  min-height: 0;
  height: 100%;
}
.packet-list > * {
  flex: 1;
}
.packet-scroll {
  min-width: 0;
  overflow: auto;
  outline: none;
}
.packet-scroll:focus-visible {
  box-shadow: inset 0 0 0 2px var(--primary);
}
.packet-row {
  display: grid;
  grid-template-columns: 76px 128px minmax(120px, 190px) minmax(120px, 190px) 86px 60px minmax(280px, 1fr);
  gap: 12px;
  align-items: center;
  height: 26px;
  padding: 0 12px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
  color: var(--record-text);
  cursor: default;
}
.packet-row > span {
  min-width: 0;
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
}
.packet-head {
  position: sticky;
  z-index: 1;
  top: 0;
  height: 32px;
  font-family: inherit;
  font-weight: 600;
  color: var(--field-label);
  background: var(--table-header);
  border-bottom: 1px solid var(--line);
}
.packet-rows .packet-row:hover {
  background: var(--row-hover);
}
.packet-rows .packet-row[data-problem] {
  background: var(--danger-surface);
}
.packet-rows .packet-row[aria-selected='true'] {
  color: var(--surface);
  background: var(--primary);
}
.packet-protocol {
  font-weight: 600;
}
</style>
