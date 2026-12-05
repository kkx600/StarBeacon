<script setup lang="ts">
import { Select as ASelect, Radio } from 'ant-design-vue';
import { reactive, shallowRef, computed, onScopeDispose, watch } from 'vue';
import type { AlertSearchRequest, SearchRequest } from '@starbeacon/shared/types.ts';
import ListFilters from '@starbeacon/shared/components/ListFilters.vue';
import TimeRangeField from '@starbeacon/shared/components/TimeRangeField.vue';
import AdvancedFilter from './AdvancedFilter.vue';
import { session } from '../../session';
import type { SavedDefinition } from '../search/savedSearch';
import { assessmentStatuses, assessmentVerdicts } from './assessment';
const ARadioGroup = Radio.Group,
  ARadioButton = Radio.Button;
const props = defineProps<{
  pending: boolean;
  advanced?: boolean;
  inherited?: boolean;
  applied?: SavedDefinition;
  workflow?: boolean;
}>();
type Filters = Omit<SearchRequest, 'start' | 'end' | 'page' | 'page_size'> & { filter: string };
type WorkflowFilters = Pick<AlertSearchRequest, 'assessment_status' | 'assessment_verdict'>;
const emit = defineEmits<{ search: [filters: Filters & WorkflowFilters, hours: number] }>();
const defaults: Filters = {
  keyword: '',
  source_ip: '',
  destination_ip: '',
  protocol: '',
  method: '',
  path: '',
  severity: '',
  filter: '',
};
const form = reactive({ ...defaults }),
  status = shallowRef(''),
  verdict = shallowRef(''),
  hours = shallowRef(props.inherited ? 0 : 24),
  mode = shallowRef(props.advanced ? 'advanced' : 'visual'),
  validating = shallowRef(false),
  error = shallowRef('');
const busy = computed(() => props.pending || validating.value);
const methodOptions = [
  { label: '全部方法', value: '' },
  ...['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'].map(value => ({ label: value, value })),
];
const severityOptions = [
  { label: '全部级别', value: '' },
  { label: '严重', value: 'critical' },
  { label: '高危', value: 'high' },
  { label: '中危', value: 'medium' },
  { label: '低危', value: 'low' },
  { label: '未知', value: 'unknown' },
];
const statusOptions = [
  { value: '', label: '全部状态' },
  ...Object.entries(assessmentStatuses).map(([value, label]) => ({ value, label })),
  { value: 'expired', label: '已过期' },
];
const verdictOptions = [
  { value: '', label: '全部结论' },
  ...Object.entries(assessmentVerdicts).map(([value, label]) => ({ value, label })),
];
const timeOptions = computed(() => [
  ...(props.inherited
    ? [{ label: props.applied?.window.mode === 'absolute' ? '固定时间范围' : '继承统计窗口', value: 0 }]
    : []),
  { label: '最近 24 小时', value: 24 },
  { label: '最近 7 天', value: 168 },
  { label: '最近 30 天', value: 720 },
]);
let controller: AbortController | undefined;
onScopeDispose(() => controller?.abort());
watch(
  () => props.applied,
  value => {
    if (!value) return;
    controller?.abort();
    validating.value = false;
    error.value = '';
    for (const key of Object.keys(defaults) as (keyof Filters)[]) form[key] = value.terms[key];
    hours.value = value.window.mode === 'absolute' ? 0 : value.window.hours;
    mode.value = value.mode;
    status.value = '';
    verdict.value = '';
  },
  { immediate: true },
);
async function submit() {
  if (busy.value) return;
  error.value = '';
  const filters: Filters & WorkflowFilters =
    mode.value === 'advanced' ? { ...defaults, filter: form.filter } : { ...form, filter: '' };
  if (props.workflow && status.value) filters.assessment_status = status.value;
  if (props.workflow && status.value !== 'expired' && verdict.value) filters.assessment_verdict = verdict.value;
  if (mode.value === 'advanced' && filters.filter?.trim()) {
    controller?.abort();
    const current = new AbortController();
    controller = current;
    validating.value = true;
    try {
      await session.api.request('/search/validate', {
        method: 'POST',
        body: { filter: filters.filter },
        signal: current.signal,
      });
    } catch (e) {
      if (!current.signal.aborted) error.value = e instanceof Error ? e.message : '过滤表达式校验失败';
      return;
    } finally {
      if (!current.signal.aborted) validating.value = false;
    }
    if (current.signal.aborted) return;
  }
  emit('search', filters, hours.value);
}
function reset() {
  if (busy.value) return;
  Object.assign(form, defaults);
  status.value = '';
  verdict.value = '';
  hours.value = 24;
  error.value = '';
  emit('search', { ...defaults }, hours.value);
}
</script>
<template>
  <form name="alert-filters" @submit.prevent="submit">
    <ListFilters :columns="3">
      <div class="filter-mode">
        <a-radio-group v-model:value="mode" :disabled="busy" aria-label="检索模式"
          ><a-radio-button value="visual">条件检索</a-radio-button
          ><a-radio-button value="advanced">高级检索</a-radio-button></a-radio-group
        >
      </div>
      <AdvancedFilter v-if="mode === 'advanced'" v-model="form.filter" :disabled="busy" />
      <template v-else>
        <div class="filter-field">
          <label for="alert-filters_keyword">关键词</label>
          <a-input
            id="alert-filters_keyword"
            v-model:value="form.keyword"
            :disabled="busy"
            placeholder="规则名称"
            allow-clear
            :maxlength="256"
          />
        </div>
        <div class="filter-field">
          <label for="alert-filters_source_ip">源 IP</label>
          <a-input
            id="alert-filters_source_ip"
            v-model:value="form.source_ip"
            :disabled="busy"
            placeholder="完整 IP 地址"
            allow-clear
            :maxlength="64"
          />
        </div>
        <div class="filter-field">
          <label for="alert-filters_destination_ip">目的 IP</label>
          <a-input
            id="alert-filters_destination_ip"
            v-model:value="form.destination_ip"
            :disabled="busy"
            placeholder="完整 IP 地址"
            allow-clear
            :maxlength="64"
          />
        </div>
        <div class="filter-field">
          <label for="alert-filters_protocol">协议</label>
          <a-input
            id="alert-filters_protocol"
            v-model:value="form.protocol"
            :disabled="busy"
            placeholder="http、tcp、udp"
            allow-clear
            :maxlength="32"
          />
        </div>
        <div class="filter-field">
          <label for="alert-filters_method">请求方法</label>
          <a-select id="alert-filters_method" v-model:value="form.method" :disabled="busy" :options="methodOptions" />
        </div>
        <div class="filter-field">
          <label for="alert-filters_path">路径前缀</label>
          <a-input
            id="alert-filters_path"
            v-model:value="form.path"
            :disabled="busy"
            placeholder="/api/"
            allow-clear
            :maxlength="1024"
          />
        </div>
        <div class="filter-field">
          <label for="alert-filters_severity">严重级别</label>
          <a-select
            id="alert-filters_severity"
            v-model:value="form.severity"
            :disabled="busy"
            :options="severityOptions"
          />
        </div>
      </template>
      <template v-if="workflow">
        <div class="filter-field">
          <label for="alert-workflow-status">处理状态</label>
          <a-select id="alert-workflow-status" v-model:value="status" :disabled="busy" :options="statusOptions" />
        </div>
        <div class="filter-field">
          <label for="alert-workflow-verdict">研判结论</label>
          <a-select
            id="alert-workflow-verdict"
            v-model:value="verdict"
            :disabled="busy || status === 'expired'"
            :options="verdictOptions"
          />
        </div>
      </template>
      <TimeRangeField
        id-prefix="alert-filters-hours"
        v-model:preset="hours"
        :preset-options="timeOptions"
        :disabled="busy"
      />
      <a-alert v-if="error" :message="error" type="error" show-icon class="filter-error" />
      <template #actions>
        <a-button type="primary" html-type="submit" :loading="busy">查询</a-button>
        <a-button :disabled="busy" @click="reset">重置</a-button>
      </template>
    </ListFilters>
  </form>
</template>
<style scoped>
.filter-mode,
.filter-error {
  grid-column: 1/-1;
  min-width: 0;
}
</style>
