<script setup lang="ts">
import RefreshControl from '@starbeacon/shared/components/RefreshControl.vue';
import { computed, inject, shallowRef, watch } from 'vue';
import { routeLocationKey } from 'vue-router';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';
import { usePageTitle } from '@starbeacon/shared/utils/usePageTitle.ts';
import { formatTime, hasPlatformCapability } from '@starbeacon/shared/types.ts';
import TrafficFilters from './TrafficFilters.vue';
import TrafficTable from './TrafficTable.vue';
import ProtocolDistribution from './ProtocolDistribution.vue';
import TrafficDetail from './TrafficDetail.vue';
import { useTraffic } from './useTraffic';
import type { TrafficQuery, TrafficRecord } from './traffic';
import { session } from '../../session';
import SavedSearchTools from '../search/SavedSearchTools.vue';
import SearchExportButton from '../search/SearchExportButton.vue';
import type { SavedDefinition, SavedResolution } from '../search/savedSearch';
const title = usePageTitle('协议流量');
// 从应用流量页的协议分布进入时带有协议条件。
const requested = inject(routeLocationKey, undefined)?.query.protocol;
const protocol = typeof requested === 'string' && /^[a-z0-9-]{1,32}$/.test(requested) ? requested : '';
const { result, pending, error, appliedQuery, range, definition, fixed, search, page, refresh, applyQuery } =
    useTraffic(protocol),
  selected = shallowRef<TrafficRecord | null>(),
  applied = shallowRef<SavedDefinition | undefined>(protocol ? definition.value : undefined);
const scoped = computed(() => !!session.current.value?.access?.asset_group_id);
const canExport = computed(
  () => !session.current.value?.access || hasPlatformCapability(session.current.value, 'exports.run'),
);
function apply(value: SavedResolution) {
  applied.value = value.definition;
  applyQuery(
    value.query as TrafficQuery,
    value.definition.window.mode === 'absolute' ? 0 : value.definition.window.hours,
  );
}
// 点击协议后同步筛选表单，再次点击取消。
function chooseProtocol(protocol: string) {
  applyQuery(
    { ...appliedQuery.value, protocol },
    fixed.value ? 0 : definition.value.window.mode === 'relative' ? definition.value.window.hours : 24,
  );
  applied.value = definition.value;
}
watch(
  () => [session.current.value?.tenant_id, session.current.value?.id, session.current.value?.role].join('/'),
  () => {
    selected.value = undefined;
    applied.value = undefined;
  },
);
</script>
<template>
  <PageHeader :title="title" description="检索协议事件与会话摘要。记录数不等于独立会话数或数据包数。">
    <SavedSearchTools
      v-if="!scoped"
      dataset="context"
      :current="definition"
      :disabled="pending"
      @apply="apply"
    /><SearchExportButton
      v-if="canExport"
      dataset="context"
      :query="appliedQuery"
      :disabled="pending || !!error"
    /><RefreshControl :loading="pending" :paused="result.page > 1" @refresh="refresh" />
  </PageHeader>
  <TrafficFilters
    :key="[session.current.value?.tenant_id, session.current.value?.id, session.current.value?.role].join('/')"
    :pending="pending"
    :applied="applied"
    :fixed="fixed"
    @search="search"
  />
  <ProtocolDistribution
    v-if="result.protocols && !error"
    :items="result.protocols"
    :selected="appliedQuery.protocol"
    @select="chooseProtocol"
  />
  <section class="panel">
    <div class="panel-header traffic-header">
      <h2>流量记录</h2>
      <span v-if="range && !error" class="page-description"
        >匹配 {{ formatNumber(result.total) }} 条 · {{ formatTime(range.start) }} 至 {{ formatTime(range.end)
        }}{{ result.total > 10000 ? ' · 最多浏览前 10,000 条' : '' }}</span
      >
    </div>
    <StatePanel
      :loading="pending"
      :error="error"
      :empty="!result.items.length"
      description="当前条件下没有协议记录。请核对探针采集状态、协议日志配置、时间范围和检索条件。"
      @retry="refresh"
      ><TrafficTable :result="result" @view="selected = $event"
    /></StatePanel>
    <ListPager
      :page="result.page"
      :page-size="result.page_size"
      :total="error ? 0 : Math.min(result.total, 10000)"
      :disabled="pending || !!error"
      @change="page"
    />
  </section>
  <TrafficDetail v-if="selected !== undefined" :record="selected" @close="selected = null" />
</template>
<style scoped>
.traffic-header {
  display: flex;
  align-items: baseline;
  gap: var(--section-gap);
}
</style>
