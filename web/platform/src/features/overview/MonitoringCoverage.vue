<script setup lang="ts">
import { computed, onScopeDispose, ref, shallowRef, watch } from 'vue';
import { Input as AInput, Modal as AModal } from 'ant-design-vue';
import PageHelp from '@starbeacon/shared/components/PageHelp.vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { defaultPageSize } from '@starbeacon/shared/pagination.ts';
import { statusTerms } from '@starbeacon/shared/terms.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';
import { session } from '../../session';
import { validCoverage, type Coverage, type CoverageWindow } from './coverage';

const props = defineProps<{ window: CoverageWindow }>();
const organization = ref(''),
  domain = ref(''),
  applied = shallowRef({ organization_id: '', network_domain: '' });
const data = shallowRef<Coverage | null>(null),
  error = ref(''),
  pending = ref(false),
  detail = ref(false);
const labels = { observed: '已确认', unseen: '无数据', unknown: '证据不足' } as const;
let generation = 0,
  controller: AbortController | undefined;
function cancel() {
  ++generation;
  controller?.abort();
}
onScopeDispose(cancel);
async function load(page = 1, limit: number = defaultPageSize, snapshot = '') {
  cancel();
  const current = generation,
    user = session.current.value;
  if (!user) {
    data.value = null;
    return;
  }
  controller = new AbortController();
  const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(30000)]);
  const scope = { tenant_id: user.tenant_id, asset_group_id: user.access?.asset_group_id ?? '', ...applied.value };
  const window = { ...props.window };
  pending.value = true;
  error.value = '';
  try {
    const result = await session.api.request<unknown>('/overview/coverage', {
      method: 'POST',
      body: { ...window, ...applied.value, page, limit, ...(snapshot ? { snapshot } : {}) },
      signal,
    });
    if (current !== generation) return;
    if (!validCoverage(result, scope, window, page, limit) || (snapshot && result.snapshot !== snapshot))
      throw new Error('覆盖率与当前资产范围或时间窗不一致，请重试');
    data.value = result;
  } catch (e) {
    if (current === generation) {
      detail.value = false;
      data.value = null;
      error.value = e instanceof Error ? e.message : '监测覆盖统计未能完整返回';
    }
  } finally {
    if (current === generation) pending.value = false;
  }
}
function refresh() {
  detail.value = false;
  data.value = null;
  void load();
}
function filter() {
  applied.value = { organization_id: organization.value.trim(), network_domain: domain.value.trim() };
  refresh();
}
watch(
  () => [
    props.window,
    session.current.value?.id,
    session.current.value?.tenant_id,
    session.current.value?.role,
    session.current.value?.access,
  ],
  (next, prev) => {
    if (prev && next.slice(1).some((v, i) => v !== prev[i + 1])) {
      organization.value = domain.value = '';
      applied.value = { organization_id: '', network_domain: '' };
    }
    refresh();
  },
  { immediate: true, flush: 'sync' },
);
const rate = computed(() => {
  const v = data.value;
  if (!v?.total) return '无数据';
  if (v.unknown) return '证据不足';
  const percent = (v.observed * 100) / v.total;
  if (percent > 0 && percent < 0.01) return '<0.01%';
  if (v.observed < v.total && percent > 99.99) return '>99.99%';
  return new Intl.NumberFormat('zh-CN', { style: 'percent', maximumFractionDigits: 2 }).format(v.observed / v.total);
});
function pageChange(page: number, limit: number) {
  if (data.value) void load(page, limit, data.value.snapshot);
}
const columns = [
  { title: '编号', dataIndex: 'id', ellipsis: true },
  { title: '资产名称', dataIndex: 'name', ellipsis: true },
  { title: '网络域', dataIndex: 'network_domain', ellipsis: true },
  { title: '观测结果', key: 'state', width: 100 },
  { title: '镜像流记录时间', key: 'mirror_at', width: 176, ellipsis: true },
  { title: '主计量窗口截至', key: 'meter_at', width: 176, ellipsis: true },
];
</script>
<template>
  <section class="panel section-gap coverage-panel" aria-label="资产监测覆盖率">
    <div class="panel-header">
      <h2>
        资产监测覆盖率
        <PageHelp title="资产监测覆盖率"
          ><p>分母是窗口结束时授权范围内的在用登记资产。镜像流记录或主计量窗口核实任一端的资产身份，即计入一次。</p>
          <p>
            整个窗口都有完整计量且身份明确时，才能确认未观测数量。窗口缺失、地址有歧义和旧计量记录可能导致证据不足。数据截至时间取各资产可核实时间的最早值。
          </p></PageHelp
        >
      </h2>
      <a-button type="link" :disabled="!data?.total || pending" @click="detail = true">查看资产明细</a-button>
    </div>
    <div class="panel-body">
      <form class="filter-actions" @submit.prevent="filter">
        <a-input
          v-model:value="organization"
          aria-label="组织编号"
          placeholder="组织编号"
          allow-clear
          :maxlength="64"
        />
        <a-input v-model:value="domain" aria-label="网络域" placeholder="网络域" allow-clear :maxlength="128" />
        <a-button html-type="submit">查询覆盖率</a-button>
      </form>
      <StatePanel
        :loading="pending && !data"
        :error="error"
        :empty="!!data && !data.total"
        description="所选范围和时间窗内没有在用登记资产。"
        @retry="refresh"
      >
        <template v-if="data">
          <dl class="coverage-values">
            <div>
              <dt>监测覆盖率</dt>
              <dd>{{ rate }}</dd>
            </div>
            <div>
              <dt>已观测 / 在用资产</dt>
              <dd>{{ formatNumber(data.observed) }} / {{ formatNumber(data.total) }}</dd>
            </div>
            <div>
              <dt>完整窗口内未观测</dt>
              <dd>{{ formatNumber(data.unseen) }}</dd>
            </div>
            <div>
              <dt>证据不足</dt>
              <dd>{{ formatNumber(data.unknown) }}</dd>
            </div>
          </dl>
          <p class="muted">数据截至 {{ data.watermark ? formatTime(data.watermark) : '—' }}</p>
        </template>
      </StatePanel>
    </div>
    <a-modal v-model:open="detail" title="监测覆盖资产明细" :width="940" :footer="null">
      <template v-if="data">
        <p class="muted">
          {{ formatTime(data.window.start) }} — {{ formatTime(data.window.end) }} ·
          {{ data.scope.organization_id || '全部授权组织' }} · {{ data.scope.network_domain || '全部授权网络域'
          }}<template v-if="data.scope.asset_group_id"> · 授权资产组 {{ data.scope.asset_group_id }}</template>
        </p>
        <ListTable :columns="columns" :data-source="data.items" :loading="pending">
          <template #bodyCell="{ column, record }">
            <StatusTag
              v-if="column.key === 'state'"
              :value="labels[record.state as keyof typeof labels]"
              :tone="statusTerms[labels[record.state as keyof typeof labels]]"
            />
            <template v-else-if="column.key === 'mirror_at' || column.key === 'meter_at'">{{
              record[column.key] ? formatTime(record[column.key]) : '—'
            }}</template>
          </template>
        </ListTable>
        <ListPager
          :page="data.page"
          :page-size="data.limit"
          :total="data.total"
          :disabled="pending"
          @change="pageChange"
        />
      </template>
    </a-modal>
  </section>
</template>
<style scoped>
.coverage-panel .filter-actions {
  justify-content: flex-start;
  margin: var(--related-gap) 0;
}
.coverage-panel .filter-actions :deep(.ant-input-affix-wrapper) {
  width: 180px;
}
.coverage-panel :deep(.state-panel) {
  min-height: 110px;
}
.coverage-panel h2 {
  display: flex;
  align-items: center;
  gap: var(--related-gap);
}
.coverage-values {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: var(--related-gap);
  margin: var(--panel-inset) 0;
}
.coverage-values dt {
  color: var(--muted);
}
.coverage-values dd {
  margin: var(--related-gap) 0 0;
  font-size: 20px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}
</style>
