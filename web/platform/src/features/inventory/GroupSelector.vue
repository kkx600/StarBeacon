<script setup lang="ts">
import { computed, shallowRef, watch } from 'vue';
import { Select as ASelect } from 'ant-design-vue';
import { session } from '../../session';
import { inventoryObjectNames, type InventoryPage, type InventoryRecord } from './inventory';
const model = defineModel<string>({ required: true });
const props = withDefaults(
  defineProps<{
    disabled: boolean;
    inputId?: string;
    kind?: 'groups' | 'organizations' | 'businesses';
    includeInactive?: boolean;
    includeDynamic?: boolean;
    organizationId?: string;
  }>(),
  { kind: 'groups' },
);
const label = computed(() => inventoryObjectNames[props.kind]);
const keyword = shallowRef(''),
  records = shallowRef<InventoryRecord[]>([]),
  selected = shallowRef<InventoryRecord | null>(null),
  pending = shallowRef(true),
  listError = shallowRef(''),
  selectedError = shallowRef(''),
  tick = shallowRef(0);
const error = computed(() => [listError.value, selectedError.value].filter(Boolean).join('；'));
const options = computed(() =>
  Array.from(
    new Map(
      [...(selected.value ? [selected.value] : []), ...records.value]
        .filter(
          record =>
            (!props.organizationId || record.data.organization_id === props.organizationId) &&
            (props.includeDynamic || !record.data.rule),
        )
        .map(record => [
          record.id,
          { value: record.id, label: record.data.name, disabled: !props.includeInactive && !record.data.active },
        ]),
    ).values(),
  ),
);
function validRecord(record: InventoryRecord, kind: typeof props.kind) {
  return (
    record?.kind === kind &&
    typeof record.id === 'string' &&
    record.id !== '' &&
    typeof record.data?.name === 'string' &&
    typeof record.data.active === 'boolean'
  );
}
watch(
  () => ({ keyword: keyword.value, tick: tick.value, kind: props.kind }),
  async (value, _previous, onCleanup) => {
    const controller = new AbortController(),
      timer = setTimeout(async () => {
        pending.value = true;
        listError.value = '';
        try {
          const result = await session.api.request<InventoryPage>(
            `/inventory/${value.kind}?${new URLSearchParams({ keyword: value.keyword, limit: '100' })}`,
            { signal: controller.signal },
          );
          if (!Array.isArray(result?.items) || !result.items.every(record => validRecord(record, value.kind))) {
            throw new Error(`${label.value}目录返回格式无效`);
          }
          if (!controller.signal.aborted) records.value = result.items;
        } catch (e) {
          if (!controller.signal.aborted) listError.value = e instanceof Error ? e.message : `${label.value}读取失败`;
        } finally {
          if (!controller.signal.aborted) pending.value = false;
        }
      }, 250);
    onCleanup(() => {
      clearTimeout(timer);
      controller.abort();
    });
  },
  { immediate: true },
);
watch(
  () => ({ id: model.value, kind: props.kind }),
  async ({ id, kind }, _previous, onCleanup) => {
    selected.value = null;
    selectedError.value = '';
    if (!id) return;
    const controller = new AbortController();
    onCleanup(() => controller.abort());
    try {
      const record = await session.api.request<InventoryRecord>(`/inventory/${kind}/${encodeURIComponent(id)}`, {
        signal: controller.signal,
      });
      if (!validRecord(record, kind) || record.id !== id) throw new Error(`关联${label.value}返回格式无效`);
      if (!controller.signal.aborted) selected.value = record;
    } catch (e) {
      if (!controller.signal.aborted)
        selectedError.value = e instanceof Error ? e.message : `关联${label.value}无法读取`;
    }
  },
  { immediate: true },
);
</script>
<template>
  <a-select
    :id="inputId"
    :aria-label="label"
    :value="model || undefined"
    :options="options"
    :disabled="disabled"
    :loading="pending"
    show-search
    allow-clear
    :filter-option="false"
    :placeholder="`输入名称查找${label}`"
    @search="keyword = $event"
    @change="value => (model = String(value ?? ''))"
  />
  <div v-if="error" class="group-error" role="alert">
    {{ error }} <button type="button" class="link-button" @click="tick++">重试</button>
  </div>
  <span v-if="records.length === 100" class="page-description">最多显示 100 个匹配项，请缩小查找范围。</span>
</template>
<style scoped>
.group-error {
  color: var(--danger);
  font-size: 12px;
  line-height: 1.6;
  margin-top: var(--label-gap);
}
</style>
