<script setup lang="ts">
import { computed, onScopeDispose, reactive, shallowRef, watch } from 'vue';
import { Checkbox as ACheckbox, Modal as AModal, Select as ASelect } from 'ant-design-vue';
import ListFilters from '@starbeacon/shared/components/ListFilters.vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import RuleEditorField from '@starbeacon/shared/components/RuleEditorField.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { defaultPageSize } from '@starbeacon/shared/pagination.ts';
import { formatTime, type RulePackage } from '@starbeacon/shared/types.ts';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';
import { session } from '../../session';

interface RuleEntry {
  sid: number;
  revision: number;
  message: string;
  protocol: string;
  classtype?: string;
  severity?: string;
  updated_at?: string;
  text: string;
  hits: number;
  last_hit_at?: string;
}
interface RuleEntryPage {
  items: RuleEntry[];
  total: number;
  rules: number;
  hit_rules: number;
  page: number;
  page_size: number;
  classes: { name: string; count: number }[];
  hits_days: number;
}
const props = defineProps<{ rulePackage: RulePackage; keyword?: string }>();
const emit = defineEmits<{ close: [] }>();
const form = reactive({ keyword: props.keyword ?? '', classtype: '', hit: false });
const query = shallowRef({ ...form, page: 1, page_size: defaultPageSize });
const result = shallowRef<RuleEntryPage>();
const pending = shallowRef(false),
  error = shallowRef(''),
  selected = shallowRef<RuleEntry>();
const classes = computed(() => [
  { value: '', label: '全部类别' },
  ...(result.value?.classes.map(item => ({ value: item.name, label: `${item.name}（${formatNumber(item.count)}）` })) ??
    []),
]);
let controller: AbortController | undefined;
async function refresh() {
  controller?.abort();
  const current = new AbortController();
  controller = current;
  pending.value = true;
  error.value = '';
  const { keyword, classtype, hit, page, page_size } = query.value;
  const search = new URLSearchParams({ page: String(page), page_size: String(page_size) });
  if (keyword.trim()) search.set('keyword', keyword.trim());
  if (classtype) search.set('classtype', classtype);
  if (hit) search.set('hit', 'true');
  try {
    const value = await session.api.request<RuleEntryPage>(
      `/rule-packages/${encodeURIComponent(props.rulePackage.id)}/${props.rulePackage.revision}/rules?${search}`,
      { signal: current.signal },
    );
    if (current.signal.aborted) return;
    result.value = value;
    selected.value = undefined;
  } catch (cause) {
    if (!current.signal.aborted) error.value = cause instanceof Error ? cause.message : '规则读取失败';
  } finally {
    if (controller === current) pending.value = false;
  }
}
function search() {
  query.value = { ...form, page: 1, page_size: query.value.page_size };
}
function reset() {
  Object.assign(form, { keyword: '', classtype: '', hit: false });
  search();
}
watch(query, refresh, { immediate: true });
onScopeDispose(() => controller?.abort());
const columns = [
  { title: '规则编号', dataIndex: 'sid', width: 96, className: 'technical', optional: 0 },
  { title: '规则名称', key: 'message', width: 340, ellipsis: true },
  { title: '协议', key: 'protocol', width: 70 },
  { title: '类别', dataIndex: 'classtype', width: 170, ellipsis: true },
  { title: '近 7 天命中', key: 'hits', width: 100, align: 'right' as const },
  { title: '最近命中', key: 'last', width: 152 },
  { title: '规则更新', dataIndex: 'updated_at', width: 100, optional: 3 },
];
</script>

<template>
  <a-modal
    :title="rulePackage.name + ' · 规则明细'"
    open
    :width="1100"
    :footer="null"
    destroy-on-close
    @cancel="emit('close')"
  >
    <form @submit.prevent="search">
      <ListFilters label="规则筛选" :columns="4" embedded>
        <div class="filter-field">
          <label for="rule-entry-keyword">关键词</label>
          <a-input
            id="rule-entry-keyword"
            v-model:value="form.keyword"
            placeholder="规则名称或编号"
            :maxlength="128"
            allow-clear
          />
        </div>
        <div class="filter-field">
          <label for="rule-entry-class">类别</label>
          <a-select
            id="rule-entry-class"
            v-model:value="form.classtype"
            :options="classes"
            show-search
            option-filter-prop="label"
          />
        </div>
        <div class="filter-field"><a-checkbox v-model:checked="form.hit">只看近 7 天命中过的</a-checkbox></div>
        <template #actions>
          <a-button type="primary" html-type="submit" :loading="pending">查询</a-button>
          <a-button :disabled="pending" @click="reset">重置</a-button>
        </template>
      </ListFilters>
    </form>
    <p v-if="result" class="page-description rule-entry-summary">
      修订 {{ rulePackage.revision }} · 共 {{ formatNumber(result.rules) }} 条规则，近 {{ result.hits_days }} 天命中
      {{ formatNumber(result.hit_rules) }} 条 · 当前条件 {{ formatNumber(result.total) }} 条
    </p>
    <StatePanel
      :loading="pending && !result"
      :error="error"
      :empty="!result?.items.length"
      description="当前条件下没有规则。"
      @retry="refresh"
    >
      <ListTable
        :columns="columns"
        :data-source="result?.items ?? []"
        row-key="sid"
        :loading="pending"
        :scroll="{ x: 1028 }"
      >
        <template #bodyCell="{ column, record }">
          <button
            v-if="column.key === 'message'"
            type="button"
            class="record-link"
            :title="record.message"
            @click="selected = selected?.sid === record.sid ? undefined : record"
          >
            {{ record.message || '未命名规则' }}
          </button>
          <template v-else-if="column.key === 'protocol'">{{ record.protocol.toUpperCase() }}</template>
          <strong v-else-if="column.key === 'hits' && record.hits">{{ formatNumber(record.hits) }}</strong>
          <template v-else-if="column.key === 'hits'">0</template>
          <template v-else-if="column.key === 'last'">{{
            record.last_hit_at ? formatTime(record.last_hit_at) : '—'
          }}</template>
        </template>
      </ListTable>
      <section v-if="selected" class="rule-entry-text" :aria-label="'规则 ' + selected.sid + ' 原文'">
        <h3>规则 {{ selected.sid }} · 修订 {{ selected.revision }}</h3>
        <RuleEditorField :model-value="selected.text" readonly />
      </section>
    </StatePanel>
    <ListPager
      :page="query.page"
      :page-size="query.page_size"
      :total="result?.total ?? 0"
      :disabled="pending"
      @change="(page, page_size) => (query = { ...query, page, page_size })"
    />
  </a-modal>
</template>

<style scoped>
.rule-entry-summary {
  margin: var(--related-gap) 0;
}
.rule-entry-text {
  margin-top: var(--section-gap);
}
.rule-entry-text h3 {
  margin: 0 0 var(--related-gap);
  font-size: 13px;
}
</style>
