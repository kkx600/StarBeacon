<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { useVirtualRows } from './useVirtualRows';

const props = defineProps<{ bytes: Uint8Array; offset?: number; length?: number }>();
const emit = defineEmits<{ select: [offset: number] }>();
const rowHeight = 20,
  width = 16;
const body = ref<HTMLElement>();
const { first, count, scroll, reveal, restart, ready } = useVirtualRows(
  body,
  () => Math.ceil(props.bytes.length / width),
  rowHeight,
);
const marked = (at: number) =>
  props.offset !== undefined && !!props.length && at >= props.offset && at < props.offset + props.length;
const rows = computed(() =>
  Array.from({ length: Math.max(0, count.value) }, (_, index) => {
    const start = (first.value + index) * width;
    return {
      start,
      cells: Array.from(props.bytes.subarray(start, start + width), (value, column) => ({
        at: start + column,
        hex: value.toString(16).padStart(2, '0'),
        text: value >= 32 && value <= 126 ? String.fromCharCode(value) : '·',
        marked: marked(start + column),
        // 相邻的高亮字节连成一段。
        joined: marked(start + column) && column < width - 1 && marked(start + column + 1),
      })),
    };
  }),
);
watch(() => props.bytes, restart);
watch([() => props.offset, () => props.bytes, ready], () => {
  if (props.offset !== undefined && props.length) reveal(Math.floor(props.offset / width));
});
function pick(event: MouseEvent) {
  const at = (event.target as HTMLElement).dataset.at;
  if (at !== undefined) emit('select', Number(at));
}
</script>

<template>
  <div ref="body" class="packet-bytes" tabindex="0" aria-label="数据包字节" @scroll.passive="scroll" @click="pick">
    <div :style="{ height: `${Math.ceil(bytes.length / width) * rowHeight}px` }">
      <div :style="{ transform: `translateY(${first * rowHeight}px)` }">
        <div v-for="row in rows" :key="row.start" class="byte-row">
          <span class="byte-offset">{{ row.start.toString(16).padStart(6, '0') }}</span>
          <span class="byte-hex"
            ><span
              v-for="cell in row.cells"
              :key="cell.at"
              :data-at="cell.at"
              :data-marked="cell.marked || undefined"
              :data-joined="cell.joined || undefined"
              >{{ cell.hex }}</span
            ></span
          >
          <span class="byte-text"
            ><span
              v-for="cell in row.cells"
              :key="cell.at"
              :data-at="cell.at"
              :data-marked="cell.marked || undefined"
              >{{ cell.text }}</span
            ></span
          >
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.packet-bytes {
  height: 100%;
  padding: 4px 12px;
  overflow: auto;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
  line-height: 20px;
  color: var(--record-text);
  white-space: pre;
  outline: none;
}
.byte-row {
  display: flex;
  gap: 16px;
  height: 20px;
}
.byte-offset {
  color: var(--muted);
  user-select: none;
}
.byte-hex {
  display: flex;
  flex: 0 0 auto;
  width: calc(16 * (2ch + 7px) + 8px);
}
.byte-hex > span {
  width: calc(2ch + 7px);
  text-align: center;
  cursor: pointer;
}
.byte-hex > span:nth-child(8) {
  margin-right: 8px;
}
.byte-text > span {
  cursor: pointer;
}
.packet-bytes span[data-marked] {
  color: var(--text);
  background: var(--mark-surface);
}
.byte-hex > span[data-joined]:nth-child(8) {
  margin-right: 0;
  padding-right: 8px;
  box-sizing: content-box;
}
</style>
