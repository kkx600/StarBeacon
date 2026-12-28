<script setup lang="ts" generic="Row extends object, Column extends ListColumn<Row>">
import { computed, h, inject, onBeforeUnmount, onMounted, ref, shallowRef } from 'vue';
import { Checkbox as ACheckbox, Popover as APopover, Table as ATable, type TableProps } from 'ant-design-vue';
import { SettingOutlined } from '@ant-design/icons-vue';
import {
  collapsedColumns,
  columnID,
  columnTitle,
  fitColumns,
  isIdentifier,
  totalWidth,
  type ListColumn,
} from '../tableColumns';
import { sensorDirectory } from '../sensorDirectory';

defineOptions({ inheritAttrs: false });
const props = withDefaults(
  defineProps<{
    columns: Column[];
    dataSource: Row[];
    rowKey?: TableProps<Row>['rowKey'];
    rowSelection?: TableProps<Row>['rowSelection'];
    scroll?: TableProps<Row>['scroll'];
    pagination?: TableProps<Row>['pagination'];
    loading?: TableProps<Row>['loading'];
  }>(),
  { rowKey: 'id', pagination: false },
);
// 组件库的插槽类型未携带传入表格的行与列类型。
type TableCell = { column: Column; record: Row; text: unknown; index: number };
defineSlots<{ bodyCell?: (cell: TableCell) => unknown; emptyText?: () => unknown }>();

// 探针列显示名称，编号留在悬停提示里。
const sensors = inject(sensorDirectory, undefined);
const sensorColumn = (column: Column) => 'dataIndex' in column && column.dataIndex === 'sensor_id';
onMounted(() => {
  if (props.columns.some(sensorColumn)) void sensors?.load();
});
function named(column: Column): Column {
  const names = sensors?.names.value;
  if (!names?.size || !sensorColumn(column)) return column;
  return {
    ...column,
    title: /^探针(编号|标识)$/.test(columnTitle(column)) ? '探针' : column.title,
    className: undefined,
    customRender: ({ text }: { text: unknown }) =>
      h('span', { title: String(text) }, names.get(String(text)) ?? String(text)),
  };
}

const shell = ref<HTMLElement>();
const available = ref(0);
let observer: ResizeObserver | undefined;
onMounted(() => {
  observer = new ResizeObserver(() => (available.value = shell.value?.clientWidth ?? 0));
  if (shell.value) {
    available.value = shell.value.clientWidth;
    observer.observe(shell.value);
  }
});
onBeforeUnmount(() => observer?.disconnect());

// 列选择按列标题组合保存在浏览器，同一种列表在不同页面共用。
const storageKey = computed(() => 'starbeacon.columns.' + props.columns.map(columnTitle).join('|'));
const choices = shallowRef<Record<string, boolean>>({});
try {
  choices.value = JSON.parse(localStorage.getItem(storageKey.value) ?? '{}') as Record<string, boolean>;
} catch {
  choices.value = {};
}
function choose(value: Record<string, boolean>) {
  choices.value = value;
  try {
    if (Object.keys(value).length) localStorage.setItem(storageKey.value, JSON.stringify(value));
    else localStorage.removeItem(storageKey.value);
  } catch {
    // 浏览器禁用存储时仅本次有效。
  }
}
const selectionWidth = computed(() => (props.rowSelection ? 40 : 0));
const collapsed = computed(() => collapsedColumns(props.columns, available.value - selectionWidth.value));
const shown = (column: Column) => choices.value[columnID(column)] ?? !collapsed.value.has(columnID(column));
const visible = computed(() =>
  props.columns
    .filter(shown)
    .map(named)
    .map(column =>
      isIdentifier(column)
        ? { ...column, className: [column.className, 'cell-identifier'].filter(Boolean).join(' ') }
        : column,
    ),
);
const configurable = computed(() => props.columns.filter(column => columnTitle(column) && !column.fixed));
// 最后一列右对齐时，为右上角的列设置按钮让出位置。
const columnsInset = computed(() => configurable.value.length > 3 && visible.value.at(-1)?.align === 'right');
const customized = computed(() => Object.keys(choices.value).length > 0);

// 略微超宽时压缩列宽，仍放不下才横向滚动。
const layout = computed(() => {
  const columns = visible.value;
  if (!available.value || !props.scroll?.x) return { columns, scroll: props.scroll, fixed: false };
  const needed = totalWidth(columns),
    room = available.value - selectionWidth.value;
  if (needed > room * 1.12)
    return { columns, scroll: { ...props.scroll, x: needed + selectionWidth.value }, fixed: false };
  return {
    columns: needed > room ? fitColumns(columns, room) : columns,
    scroll: { ...props.scroll, x: '100%' },
    fixed: true,
  };
});
</script>

<template>
  <div ref="shell" class="list-table-shell" :data-columns-inset="columnsInset || undefined">
    <ATable
      v-bind="{ ...props, ...$attrs }"
      :columns="layout.columns"
      :scroll="layout.scroll"
      :table-layout="layout.fixed ? 'fixed' : undefined"
      size="small"
      class="list-table"
    >
      <template v-if="$slots.bodyCell" #bodyCell="cell">
        <slot name="bodyCell" v-bind="cell as unknown as TableCell" />
      </template>
      <template v-if="$slots.emptyText" #emptyText><slot name="emptyText" /></template>
    </ATable>
    <APopover v-if="available && configurable.length > 3" trigger="click" placement="bottomRight">
      <button type="button" class="list-table-columns" title="选择显示的列" aria-label="选择显示的列">
        <SettingOutlined />
      </button>
      <template #content>
        <div class="list-table-options">
          <ACheckbox
            v-for="column in configurable"
            :key="columnID(column)"
            :checked="shown(column)"
            :disabled="shown(column) && visible.length < 3"
            @change="choose({ ...choices, [columnID(column)]: !shown(column) })"
            >{{ columnTitle(column) }}</ACheckbox
          >
          <a-button size="small" :disabled="!customized" @click="choose({})">恢复默认</a-button>
        </div>
      </template>
    </APopover>
  </div>
</template>

<style scoped>
.list-table-shell {
  position: relative;
  min-width: 0;
}
.list-table-shell[data-columns-inset] :deep(:is(th, td).ant-table-cell:last-child) {
  padding-inline-end: 40px !important;
}
.list-table-columns {
  position: absolute;
  top: 6px;
  right: 6px;
  z-index: 4;
  display: grid;
  width: 24px;
  height: 24px;
  padding: 0;
  place-items: center;
  border: 0;
  border-radius: 4px;
  background: transparent;
  color: var(--muted);
  cursor: pointer;
}
.list-table-columns:hover,
.list-table-columns:focus-visible {
  background: var(--nav-selected);
  color: var(--link);
}
.list-table-options {
  display: grid;
  max-height: 60vh;
  grid-template-columns: repeat(2, minmax(110px, auto));
  gap: var(--related-gap) var(--panel-inset);
  overflow-y: auto;
}
.list-table-options :deep(.ant-checkbox-wrapper) {
  margin-inline-start: 0;
}
</style>
