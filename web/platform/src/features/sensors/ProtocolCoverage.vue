<script setup lang="ts">
import { computed, onMounted, onScopeDispose, reactive, shallowRef, watch } from 'vue';
import { Checkbox as ACheckbox, Modal as AModal, Select as ASelect } from 'ant-design-vue';
import ListFilters from '@starbeacon/shared/components/ListFilters.vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { defaultPageSize, pageOf } from '@starbeacon/shared/pagination.ts';
import { protocolErrors, protocolStatus } from '@starbeacon/shared/protocols.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { session } from '../../session';
import {
  countText,
  enabledCount,
  inconsistent,
  sensorEnabled,
  validProtocolCoverage,
  type CoverageRow,
  type ProtocolCoverage,
  type StatusCounts,
} from './protocolCoverage';

const props = defineProps<{ groups: { value: string; label: string }[] }>();
const filters = reactive({ group: '', site: '', version: '', keyword: '', gaps: false });
const applied = shallowRef({ group: '', site: '', version: '' });
const data = shallowRef<ProtocolCoverage | null>(null);
const pending = shallowRef(false);
const error = shallowRef('');
const page = shallowRef(1);
const pageSize = shallowRef(defaultPageSize);
const selected = shallowRef<CoverageRow | 'unobserved' | null>(null);
const members = shallowRef<ProtocolCoverage | null>(null);
const memberError = shallowRef('');
let controller: AbortController | undefined;
let memberController: AbortController | undefined;

function address(protocol = '') {
  const query = new URLSearchParams();
  for (const [name, value] of Object.entries({
    group_id: applied.value.group,
    site: applied.value.site,
    engine_version: applied.value.version,
    protocol,
  }))
    if (value) query.set(name, value);
  return `/protocol-coverage${query.size ? `?${query}` : ''}`;
}
async function read(target: string, signal: AbortSignal) {
  const value = await session.api.request<unknown>(target, { signal });
  if (!validProtocolCoverage(value)) throw new Error('协议能力汇总没有完整返回，请重试');
  return value;
}
async function refresh() {
  controller?.abort();
  const active = new AbortController();
  controller = active;
  pending.value = true;
  error.value = '';
  try {
    const value = await read(address(), active.signal);
    if (!active.signal.aborted) data.value = value;
  } catch (e) {
    if (!active.signal.aborted) error.value = e instanceof Error ? e.message : '协议能力汇总读取失败';
  } finally {
    if (!active.signal.aborted) pending.value = false;
  }
}
function search() {
  applied.value = { group: filters.group, site: filters.site.trim(), version: filters.version };
  void refresh();
}
function reset() {
  Object.assign(filters, { group: '', site: '', version: '', keyword: '', gaps: false });
  search();
}
async function open(row: CoverageRow) {
  memberController?.abort();
  const active = new AbortController();
  memberController = active;
  selected.value = row;
  members.value = null;
  memberError.value = '';
  try {
    const value = await read(address(row.protocol), active.signal);
    if (!active.signal.aborted) members.value = value;
  } catch (e) {
    if (!active.signal.aborted) memberError.value = e instanceof Error ? e.message : '探针明细读取失败';
  }
}
function close() {
  memberController?.abort();
  selected.value = null;
}

const versions = computed(() => [
  { value: '', label: '全部版本' },
  ...(data.value?.versions ?? []).map(row => ({ value: row.version, label: `${row.version}（${row.sensors} 台）` })),
]);
const rows = computed(() => {
  const term = filters.keyword.trim().toLowerCase();
  return (data.value?.protocols ?? []).filter(
    row =>
      `${row.protocol} ${row.name}`.toLowerCase().includes(term) &&
      (!filters.gaps || inconsistent(row, data.value!.observed)),
  );
});
watch(rows, () => (page.value = 1));
// 没有启用的探针排在前面，便于直接处理。
const listed = computed(() =>
  selected.value === 'unobserved'
    ? (data.value?.unobserved ?? [])
    : [...(members.value?.members ?? [])].sort((a, b) => Number(sensorEnabled(a)) - Number(sensorEnabled(b))),
);
const tone = (counts: StatusCounts) => {
  const enabled = enabledCount(counts);
  return enabled === 0 ? 'neutral' : enabled === data.value?.observed ? 'success' : 'warning';
};
const columns = [
  { title: '协议', key: 'name', width: 180 },
  { title: '识别', key: 'recognition', width: 170 },
  { title: '事务日志', key: 'transactions', width: 170 },
  { title: '已用样本验证', key: 'verified', width: 130 },
  { title: '操作', key: 'actions', width: 100, fixed: 'right' as const },
];
const memberColumns = computed(() => [
  { title: '探针', key: 'sensor', width: 190 },
  { title: '站点', dataIndex: 'site', width: 130, ellipsis: true },
  ...(selected.value === 'unobserved'
    ? [{ title: '原因', key: 'code' }]
    : [
        { title: '引擎版本', dataIndex: 'engine_version', width: 100 },
        { title: '识别', key: 'recognition', width: 130 },
        { title: '事务日志', key: 'transactions', width: 130 },
        { title: '样本验证', key: 'verified', width: 100 },
      ]),
]);
const reason = (code?: string) =>
  code === 'not_reported'
    ? '还没有上报协议能力，请确认探针在线并已升级。'
    : (protocolErrors[code ?? ''] ?? '协议能力尚未核实。');
defineExpose({ refresh });
onMounted(refresh);
onScopeDispose(() => {
  controller?.abort();
  memberController?.abort();
});
</script>

<template>
  <a-form :model="filters" layout="horizontal" @finish="search">
    <ListFilters label="协议能力汇总筛选" :columns="4">
      <a-form-item label="探针分组" html-for="coverage-group">
        <ASelect
          id="coverage-group"
          v-model:value="filters.group"
          :options="props.groups"
          show-search
          option-filter-prop="label"
        />
      </a-form-item>
      <a-form-item label="站点" html-for="coverage-site">
        <a-input
          id="coverage-site"
          v-model:value="filters.site"
          :maxlength="128"
          placeholder="完整站点名称"
          allow-clear
        />
      </a-form-item>
      <a-form-item label="引擎版本" html-for="coverage-version">
        <ASelect id="coverage-version" v-model:value="filters.version" :options="versions" />
      </a-form-item>
      <a-form-item label="协议" html-for="coverage-keyword">
        <a-input
          id="coverage-keyword"
          v-model:value="filters.keyword"
          :maxlength="64"
          placeholder="名称或标识"
          allow-clear
        />
      </a-form-item>
      <template #actions>
        <a-button type="primary" html-type="submit" :loading="pending">查询</a-button>
        <a-button :disabled="pending" @click="reset">重置</a-button>
      </template>
    </ListFilters>
  </a-form>
  <section class="panel table-panel">
    <div v-if="data" class="table-toolbar">
      <p class="coverage-summary">
        {{ data.sensors }} 台启用的探针，{{ data.observed }} 台已核实
        <a-button v-if="data.unobserved.length" type="link" size="small" @click="selected = 'unobserved'"
          >{{ data.sensors - data.observed }} 台尚未核实</a-button
        >
        <span class="muted">统计时间 {{ formatTime(data.observed_at) }}</span>
      </p>
      <a-checkbox v-model:checked="filters.gaps">只看各探针不一致的协议</a-checkbox>
    </div>
    <StatePanel
      :loading="pending && !data"
      :error="error"
      :empty="!!data && !rows.length"
      :description="data?.observed ? '没有符合条件的协议。' : '还没有探针上报协议能力。探针启动检测引擎后会自动上报。'"
      @retry="refresh"
    >
      <ListTable
        aria-label="各探针协议能力汇总"
        row-key="protocol"
        :columns="columns"
        :data-source="pageOf(rows, page, pageSize)"
        :scroll="{ x: 750 }"
      >
        <template #bodyCell="{ column, record }">
          <template v-if="column.key === 'name'"
            >{{ record.name }} <span class="technical muted">{{ record.protocol }}</span></template
          >
          <span
            v-else-if="column.key === 'recognition' || column.key === 'transactions'"
            :title="countText(record[column.key], record.missing)"
          >
            <StatusTag
              :tone="tone(record[column.key])"
              :value="`${enabledCount(record[column.key])} / ${data!.observed} 台启用`"
            />
          </span>
          <template v-else-if="column.key === 'verified'">{{ record.verified }} 台</template>
          <a-button
            v-else
            type="link"
            size="small"
            :aria-label="`查看 ${record.name} 在各探针的状态`"
            @click="open(record as CoverageRow)"
            >查看探针</a-button
          >
        </template>
      </ListTable>
      <ListPager
        v-model:page="page"
        v-model:page-size="pageSize"
        :total="rows.length"
        :count="pageOf(rows, page, pageSize).length"
      />
    </StatePanel>
  </section>
  <AModal
    :open="!!selected"
    :title="
      selected === 'unobserved' ? '尚未核实的探针' : `${(selected as CoverageRow | null)?.name ?? ''} 在各探针的状态`
    "
    :footer="null"
    width="min(860px, 94vw)"
    @cancel="close"
  >
    <p v-if="selected && selected !== 'unobserved'" class="muted">
      已启用表示引擎会解析该协议。检测效果需要用样本验证，在探针详情的“协议能力”中登记。
    </p>
    <StatePanel
      :loading="!!selected && selected !== 'unobserved' && !members && !memberError"
      :error="memberError"
      :empty="!listed.length"
      description="没有符合条件的探针。"
      @retry="selected && selected !== 'unobserved' && open(selected)"
    >
      <ListTable
        aria-label="探针明细"
        row-key="id"
        :columns="memberColumns"
        :data-source="listed"
        :scroll="{ x: 640, y: 420 }"
      >
        <template #bodyCell="{ column, record }">
          <template v-if="column.key === 'sensor'"
            >{{ record.name }} <span class="technical muted">{{ record.id }}</span></template
          >
          <template v-else-if="column.key === 'code'">{{ reason(record.code) }}</template>
          <template v-else-if="column.key === 'verified'">{{ record.verified ? '已验证' : '未验证' }}</template>
          <template v-else-if="column.key === 'recognition' || column.key === 'transactions'">{{
            record[column.key] ? protocolStatus[record[column.key] as keyof typeof protocolStatus] : '引擎没有这个协议'
          }}</template>
        </template>
      </ListTable>
    </StatePanel>
  </AModal>
</template>

<style scoped>
.coverage-summary {
  margin: 0;
}
</style>
