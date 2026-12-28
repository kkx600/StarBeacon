<script setup lang="ts">
import { computed, onMounted, onUpdated, provide, ref } from 'vue';
import { filterGrid } from './filterGrid';
import { DownOutlined, UpOutlined } from '@ant-design/icons-vue';

const props = withDefaults(
  defineProps<{ label?: string; wide?: boolean; columns?: 1 | 2 | 3 | 4; embedded?: boolean }>(),
  { label: '检索条件' },
);
// 条件较多时只显示第一行，其余收在“更多”里。调用方把常用条件排在前面即可。
const grid = ref<HTMLElement>();
const expanded = ref(false),
  extra = ref(0),
  chosen = ref(0),
  inline = ref(false);
const limit = computed(() => (props.columns && props.columns > 2 ? props.columns - 1 : 0));
const collapsed = computed(() => extra.value > 0 && !expanded.value);

provide(filterGrid, true);
const exempt = '.filter-buttons, .filter-mode, .filter-error, .filter-detail, .ant-alert';
function filled(field: Element): boolean {
  const input = [...field.querySelectorAll<HTMLInputElement>('input:not([role="combobox"])')].some(item => item.value);
  const choice = field.querySelector('.ant-select-selection-item')?.textContent?.trim() ?? '';
  return input || (choice !== '' && !/^(全部|不限|所有)/.test(choice));
}
function arrange() {
  if (!grid.value || !props.columns) return;
  const fields = [...grid.value.children].filter(child => !child.matches(exempt));
  // 时间区间占两列。只多出一列时直接显示，收起它省不出空间。
  const spans = fields.map(field => (field.matches('.time-pair') ? 2 : 1));
  const total = spans.reduce((sum, span) => sum + span, 0);
  inline.value = total === props.columns;
  if (!limit.value) return;
  let used = 0;
  const hidden = total > limit.value + 1 ? fields.filter((_field, index) => (used += spans[index]!) > limit.value) : [];
  for (const field of fields) field.toggleAttribute('data-filter-extra', hidden.includes(field));
  extra.value = hidden.length;
  chosen.value = hidden.filter(filled).length;
}
onMounted(arrange);
onUpdated(arrange);
</script>

<template>
  <section class="panel filter-panel" :aria-label="label" :data-embedded="embedded || undefined" @focusout="arrange">
    <div
      ref="grid"
      class="filter-grid"
      :class="{ 'filter-grid-wide': wide }"
      :data-columns="columns"
      :data-inline="inline || undefined"
      :data-collapsed="collapsed || undefined"
    >
      <slot />
      <div v-if="$slots.actions" class="filter-buttons">
        <slot name="actions" />
        <a-button v-if="extra" type="link" class="filter-more" :aria-expanded="expanded" @click="expanded = !expanded"
          >{{ expanded ? '收起' : chosen ? `更多 · 已设 ${chosen}` : '更多'
          }}<component :is="expanded ? UpOutlined : DownOutlined"
        /></a-button>
      </div>
    </div>
    <div v-if="$slots.advanced" class="filter-grid advanced-filters"><slot name="advanced" /></div>
  </section>
</template>
