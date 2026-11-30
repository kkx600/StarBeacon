<script setup lang="ts">
import { computed, ref, shallowRef, watch } from 'vue';
import { Select as ASelect } from 'ant-design-vue';
import { session } from '../../session';
import type { InventoryPage } from '../inventory/inventory';

const props = defineProps<{ id: string; disabled?: boolean }>();
const model = defineModel<string[]>({ default: () => [] });
const keyword = ref(''),
  loading = ref(false),
  failed = ref(false);
const assets = shallowRef(new Map<string, string>());
const options = computed(() => {
  const map = new Map(assets.value);
  for (const selected of model.value) if (!map.has(selected)) map.set(selected, selected);
  return Array.from(map, ([value, label]) => ({ value, label }));
});
watch(
  keyword,
  (value, _, onCleanup) => {
    const controller = new AbortController();
    loading.value = true;
    failed.value = false;
    async function search() {
      try {
        const query = new URLSearchParams({ limit: '50', keyword: value.trim() });
        const page = await session.api.request<InventoryPage>('/inventory/assets?' + query, {
          signal: controller.signal,
        });
        if (!controller.signal.aborted) {
          const labels = new Map<string, string>();
          for (const selected of model.value)
            if (assets.value.has(selected)) labels.set(selected, assets.value.get(selected)!);
          for (const asset of page.items)
            if (asset.data.active) labels.set(asset.id, asset.data.name + ' · ' + asset.id);
          assets.value = labels;
        }
      } catch {
        if (!controller.signal.aborted) failed.value = true;
      } finally {
        if (!controller.signal.aborted) loading.value = false;
      }
    }
    const timer = value ? setTimeout(search, 240) : undefined;
    if (!value) void search();
    onCleanup(() => {
      clearTimeout(timer);
      controller.abort();
    });
  },
  { immediate: true },
);
</script>

<template>
  <a-select
    :id="props.id"
    v-model:value="model"
    mode="multiple"
    show-search
    :filter-option="false"
    :loading="loading"
    :disabled="disabled"
    :options="options"
    :max-tag-count="3"
    placeholder="按资产名称搜索"
    :not-found-content="failed ? '资产目录读取失败' : '无匹配资产'"
    @search="keyword = $event"
  />
</template>
