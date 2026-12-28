<script setup lang="ts">
import { refreshing } from '@starbeacon/shared/refresh.ts';
import RefreshControl from '@starbeacon/shared/components/RefreshControl.vue';
import { usePageTitle } from '@starbeacon/shared/utils/usePageTitle.ts';
const pageTitle = usePageTitle('告警管理');
import { computed, shallowRef, watch } from 'vue';
import type { Alert } from '@starbeacon/shared/types.ts';
import { canInvestigateIncidents, formatTime, hasPlatformCapability } from '@starbeacon/shared/types.ts';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';
import { useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import { Radio } from 'ant-design-vue';
import { useRouter } from 'vue-router';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import AlertFilters from './AlertFilters.vue';
import AlertTable from './AlertTable.vue';
import AlertDetail from './AlertDetail.vue';
import AlertGroups from './AlertGroups.vue';
import AlertBatchAssign from './AlertBatchAssign.vue';
import { useAlerts, type AlertEntry } from './useAlerts';
import { session } from '../../session';
import SavedSearchTools from '../search/SavedSearchTools.vue';
import SearchExportButton from '../search/SearchExportButton.vue';
import type { SavedDefinition, SavedResolution } from '../search/savedSearch';
const props = defineProps<{ window?: AlertEntry; advanced?: boolean }>();
const { result, pending, error, appliedQuery, inherited, range, definition, search, page, refresh, applyQuery } =
  useAlerts(props.window);
const selected = shallowRef<Alert | null>();
// 从其他页面直接打开的告警只查这一条，读取后自动展开详情。
const router = useRouter();
const single = computed(() => !!props.window?.alert && appliedQuery.value.filter?.startsWith('event_id =='));
watch(
  () => result.value.items,
  items => {
    if (single.value && items.length === 1) selected.value = items[0];
  },
);
const position = computed(() => result.value.items.findIndex(item => item.event_id === selected.value?.event_id));
const applied = shallowRef<SavedDefinition | undefined>(
  appliedQuery.value.source_ip || appliedQuery.value.destination_ip ? definition.value : undefined,
);
const RadioGroup = Radio.Group,
  RadioButton = Radio.Button;
const workflow = computed(() => canInvestigateIncidents(session.current.value));
const scoped = computed(() => !!session.current.value?.access?.asset_group_id);
const canExport = computed(
  () => !session.current.value?.access || hasPlatformCapability(session.current.value, 'exports.run'),
);
const view = shallowRef('list'),
  checked = shallowRef<string[]>([]),
  batch = shallowRef<Alert[]>([]);
const filtered = computed(() => !!(appliedQuery.value.assessment_status || appliedQuery.value.assessment_verdict));
const message = useFeedback();
function openBatch() {
  batch.value = result.value.items.filter(row => checked.value.includes(row.event_id) && row.workflow);
}
function assigned() {
  batch.value = [];
  checked.value = [];
  message.success('告警已分派');
  refresh();
}
watch(appliedQuery, () => {
  checked.value = [];
});
function apply(value: SavedResolution) {
  applied.value = value.definition;
  applyQuery(value.query, value.definition.window.mode === 'relative' ? value.definition.window.hours : 0);
}
watch(
  () =>
    [
      session.current.value?.tenant_id,
      session.current.value?.id,
      session.current.value?.role,
      session.current.value?.incident_access,
    ].join('/'),
  () => {
    selected.value = undefined;
    applied.value = undefined;
    view.value = 'list';
    batch.value = [];
  },
);
</script>
<template>
  <PageHeader :title="pageTitle" description="检索原始检测事件，核对证据并跟进研判、分派与调查。">
    <SavedSearchTools
      v-if="!scoped"
      dataset="alerts"
      :current="definition"
      :disabled="pending"
      :save-disabled="filtered"
      @apply="apply"
    />
    <SearchExportButton v-if="canExport" dataset="alerts" :query="appliedQuery" :disabled="pending || !!error" />
    <RefreshControl :loading="pending" @refresh="refresh" />
  </PageHeader>
  <a-alert v-if="single" type="info" show-icon message="正在查看指定的一条告警。" class="section-gap">
    <template #action><a-button size="small" @click="router.push('/alerts/list')">查看全部告警</a-button></template>
  </a-alert>
  <AlertFilters
    :advanced="advanced"
    :key="[session.current.value?.tenant_id, session.current.value?.id, session.current.value?.role].join('/')"
    :pending="pending"
    :inherited="inherited"
    :applied="applied"
    :workflow="workflow"
    @search="search"
  />
  <section v-if="view === 'groups' && workflow" class="panel table-panel alert-workspace">
    <AlertGroups :query="appliedQuery"
      ><template #switch
        ><RadioGroup button-style="solid" v-if="workflow" v-model:value="view" aria-label="告警视图">
          <RadioButton value="list">告警列表</RadioButton>
          <RadioButton value="groups">告警聚合</RadioButton>
        </RadioGroup></template
      ></AlertGroups
    >
  </section>
  <section v-else class="panel table-panel alert-workspace">
    <div class="table-toolbar">
      <div>
        <RadioGroup button-style="solid" v-if="workflow" v-model:value="view" aria-label="告警视图">
          <RadioButton value="list">告警列表</RadioButton>
          <RadioButton value="groups">告警聚合</RadioButton>
        </RadioGroup>
        <span v-if="(!pending || refreshing) && !error"
          >匹配告警 <b>{{ formatNumber(result.total) }}</b> 条</span
        >
        <span class="muted"
          >{{ formatTime(range.start) }} — {{ formatTime(range.end)
          }}{{ result.total > 10000 ? ' · 最多浏览前 10,000 条，可缩小时间范围或增加检索条件' : '' }}</span
        >
      </div>
      <div class="filter-actions">
        <a-button v-if="workflow" :disabled="!checked.length || pending || !!error" @click="openBatch">
          批量分派{{ checked.length ? `（${checked.length}）` : '' }}
        </a-button>
      </div>
    </div>
    <StatePanel
      :loading="pending"
      :error="error"
      :empty="result.items.length === 0"
      description="没有找到告警。可以扩大时间范围或减少条件。"
      @retry="refresh"
      ><AlertTable
        :result="result"
        :assignable="workflow"
        :checked="checked"
        @checked="checked = $event"
        @view="selected = $event"
        @page="page"
    /></StatePanel>
  </section>
  <AlertDetail
    v-if="selected !== undefined"
    :alert="selected"
    :has-previous="position > 0"
    :has-next="position >= 0 && position < result.items.length - 1"
    @step="offset => (selected = result.items[position + offset] ?? selected)"
    @close="selected = null"
    @changed="refresh"
  />
  <AlertBatchAssign v-if="batch.length" :items="batch" @close="batch = []" @assigned="assigned" />
</template>

<style scoped>
@media (min-width: 1024px) {
  :global(body:has(.alert-workspace)),
  :global(.app-shell:has(.alert-workspace)) {
    min-width: 0;
  }
}
</style>
