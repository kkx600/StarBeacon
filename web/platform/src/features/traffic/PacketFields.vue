<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue';
import { CaretDownOutlined, CaretRightOutlined } from '@ant-design/icons-vue';
import { visibleFields, type PacketField } from './packetView';

const props = defineProps<{ fields: PacketField[]; expanded: ReadonlySet<string>; selected: string }>();
const emit = defineEmits<{ select: [path: string]; toggle: [key: string]; frame: [number: number] }>();
const list = ref<HTMLElement>();
const rows = computed(() => visibleFields(props.fields, props.expanded));

watch(
  () => props.selected,
  async path => {
    await nextTick();
    if (path) list.value?.querySelector(`[data-path="${path}"]`)?.scrollIntoView?.({ block: 'nearest' });
  },
);
function key(event: KeyboardEvent) {
  const at = rows.value.findIndex(row => row.path === props.selected),
    row = rows.value[at];
  if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
    const next = rows.value[at + (event.key === 'ArrowDown' ? 1 : -1)];
    if (next) emit('select', next.path);
  } else if (row?.field.children && (event.key === 'ArrowRight') !== props.expanded.has(row.key)) {
    if (event.key !== 'ArrowRight' && event.key !== 'ArrowLeft') return;
    emit('toggle', row.key);
  } else return;
  event.preventDefault();
}
</script>

<template>
  <div ref="list" class="packet-fields" role="tree" aria-label="协议树" tabindex="0" @keydown="key">
    <div
      v-for="row in rows"
      :key="row.path"
      class="packet-field"
      role="treeitem"
      :data-path="row.path"
      :data-top="row.depth === 0 || undefined"
      :data-severity="row.field.severity"
      :aria-level="row.depth + 1"
      :aria-selected="row.path === selected"
      :aria-expanded="row.field.children ? expanded.has(row.key) : undefined"
      :style="{ paddingLeft: `${8 + row.depth * 16}px` }"
      @click="emit('select', row.path)"
      @dblclick="row.field.children && emit('toggle', row.key)"
    >
      <button
        v-if="row.field.children"
        type="button"
        tabindex="-1"
        class="field-toggle"
        :aria-label="expanded.has(row.key) ? '收起' : '展开'"
        @click.stop="emit('toggle', row.key)"
      >
        <CaretDownOutlined v-if="expanded.has(row.key)" /><CaretRightOutlined v-else />
      </button>
      <span v-else class="field-toggle" />
      <span class="field-label">{{ row.field.label }}</span>
      <a-button v-if="row.field.frame" type="link" size="small" @click.stop="emit('frame', row.field.frame)"
        >转到该包</a-button
      >
    </div>
  </div>
</template>

<style scoped>
.packet-fields {
  height: 100%;
  overflow: auto;
  padding: 4px 0;
  outline: none;
}
.packet-field {
  display: flex;
  align-items: flex-start;
  min-height: 24px;
  padding-right: 8px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
  line-height: 24px;
  color: var(--record-text);
  cursor: default;
}
.packet-field[data-top] {
  font-weight: 600;
  background: var(--table-header);
}
.packet-field[data-severity='Warning'],
.packet-field[data-severity='Error'] {
  background: var(--danger-surface);
}
.packet-field:hover {
  background: var(--row-hover);
}
.packet-field[aria-selected='true'] {
  color: var(--selection-text);
  background: var(--selection-surface);
}
.field-toggle {
  flex: 0 0 18px;
  height: 24px;
  padding: 0;
  font-size: 10px;
  color: var(--muted);
  background: none;
  border: 0;
  cursor: pointer;
}
.field-label {
  min-width: 0;
  overflow-wrap: anywhere;
}
</style>
