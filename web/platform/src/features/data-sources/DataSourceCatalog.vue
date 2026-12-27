<script setup lang="ts">
import RefreshControl from '@starbeacon/shared/components/RefreshControl.vue';
import { computed, onScopeDispose, reactive, shallowRef, watch } from 'vue';
import { Modal as AModal, Descriptions as ADescriptions, InputNumber as AInputNumber } from 'ant-design-vue';
import ListFilters from '@starbeacon/shared/components/ListFilters.vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { useCursorPageSize } from '@starbeacon/shared/composables/useCursorPageSize.ts';
import { statusTerms } from '@starbeacon/shared/terms.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { formatBytes } from '@starbeacon/shared/utils/format.ts';
import { session } from '../../session';
import DataSourceEditor from './DataSourceEditor.vue';
import {
  clockLabels,
  fieldMissing,
  sourceActions,
  sourceKinds,
  sourceStates,
  type Overview,
  type SourcesPage,
  type Source,
  type SourceAction,
  type SourceSpec,
} from './dataSources';

const props = defineProps<{ qualityView: boolean }>();
const ADescriptionsItem = ADescriptions.Item;
const data = shallowRef<SourcesPage>({ items: [], next_cursor: '', day: '' });
const cursors = shallowRef(['']),
  pending = shallowRef(false),
  error = shallowRef(''),
  tick = shallowRef(0);
const qualityFilter = reactive({ date: new Date().toISOString().slice(0, 10) });
const day = shallowRef(qualityFilter.date);
const creating = shallowRef(false),
  selected = shallowRef<Overview | null>(null),
  action = shallowRef<SourceAction>();
const busy = shallowRef(false),
  changeError = shallowRef('');
const values = reactive({ owner_id: '', events_per_second: 0, bytes_per_second: 0 });
const { pageSize, changePageSize } = useCursorPageSize(cursors, pending, refresh);
const params = computed(() => ({
  cursor: cursors.value.at(-1) ?? '',
  limit: pageSize.value,
  day: day.value,
  tick: tick.value,
}));
const columns = computed(() => [
  { title: '编号', dataIndex: 'id', width: 124, className: 'technical', ellipsis: true },
  { title: '名称', key: 'name', width: 130, ellipsis: true },
  { title: '观测域', dataIndex: 'network_domain', width: 108, ellipsis: true },
  ...(props.qualityView
    ? [
        { title: '接收记录', key: 'records', width: 86 },
        { title: '迟到／乱序', key: 'order', width: 95 },
        { title: '时钟依据', key: 'clock', width: 96 },
      ]
    : [
        { title: '类型', key: 'kind', width: 92 },
        { title: '配额', key: 'quota', width: 148 },
        { title: '状态', key: 'state', width: 84 },
      ]),
  { title: '操作', key: 'action', width: 68, fixed: 'right' as const },
]);
let mutation: AbortController | undefined;
onScopeDispose(() => mutation?.abort());
function refresh() {
  tick.value++;
}
watch(
  params,
  async (value, _old, onCleanup) => {
    const controller = new AbortController();
    onCleanup(() => controller.abort());
    pending.value = true;
    error.value = '';
    try {
      const query = new URLSearchParams({ cursor: value.cursor, limit: String(value.limit), day: value.day });
      const result = await session.api.request<SourcesPage>(`/data-sources?${query}`, { signal: controller.signal });
      if (!controller.signal.aborted) data.value = result;
    } catch (cause) {
      if (!controller.signal.aborted) error.value = cause instanceof Error ? cause.message : '数据源读取失败';
    } finally {
      if (!controller.signal.aborted) pending.value = false;
    }
  },
  { immediate: true },
);
function page(forward: boolean) {
  if (pending.value) return;
  if (forward && !error.value && data.value.next_cursor) cursors.value = [...cursors.value, data.value.next_cursor];
  if (!forward && cursors.value.length > 1) cursors.value = cursors.value.slice(0, -1);
}
function applyDate() {
  if (!qualityFilter.date) return;
  cursors.value = [''];
  day.value = qualityFilter.date;
}
function openDetails(source: Overview) {
  selected.value = source;
  action.value = undefined;
  changeError.value = '';
}
function choose(value: SourceAction) {
  if (!selected.value) return;
  values.owner_id = selected.value.owner_id;
  values.events_per_second = selected.value.events_per_second;
  values.bytes_per_second = selected.value.bytes_per_second;
  changeError.value = '';
  action.value = value;
}
async function save(path: string, body: unknown, created = false) {
  if (busy.value) return;
  busy.value = true;
  changeError.value = '';
  const controller = new AbortController();
  mutation = controller;
  try {
    const updated = await session.api.request<Source>(path, { method: 'POST', body, signal: controller.signal });
    if (controller.signal.aborted) return;
    if (created) creating.value = false;
    else if (selected.value?.id === updated.id) selected.value = { ...selected.value, ...updated };
    action.value = undefined;
    refresh();
  } catch (cause) {
    if (!controller.signal.aborted) changeError.value = cause instanceof Error ? cause.message : '数据源操作失败';
  } finally {
    if (mutation === controller) busy.value = false;
  }
}
function create(spec: SourceSpec) {
  return save('/data-sources', spec, true);
}
function submitAction() {
  const source = selected.value,
    verb = action.value;
  if (!source || !verb) return;
  const body = {
    action: verb,
    expected_revision: source.revision,
    ...(verb === 'transfer' ? { owner_id: values.owner_id.trim() } : {}),
    ...(verb === 'quota'
      ? { quota: { events_per_second: values.events_per_second, bytes_per_second: values.bytes_per_second } }
      : {}),
  };
  return save(`/data-sources/${source.id}/change`, body);
}
const quality = computed(() => selected.value?.quality);
</script>

<template>
  <PageHeader
    :title="qualityView ? '数据质量' : '数据源中心'"
    :description="
      qualityView
        ? '按接收日期和观测域查看字段覆盖、到达顺序与实际接入缺口。'
        : '登记并核验探针、Syslog 和设备事件来源，维护责任人与接入配额。'
    "
  >
    <RefreshControl :loading="pending" @refresh="refresh" />
    <a-button
      v-if="!qualityView"
      type="primary"
      @click="
        creating = true;
        changeError = '';
      "
      >登记数据源</a-button
    >
  </PageHeader>
  <a-form v-if="qualityView" :model="qualityFilter" layout="horizontal" @finish="applyDate">
    <ListFilters label="质量筛选" :columns="2">
      <a-form-item label="接收日期（UTC）" html-for="source-quality-day"
        ><a-input id="source-quality-day" type="date" v-model:value="qualityFilter.date"
      /></a-form-item>
      <template #actions><a-button type="primary" html-type="submit" :loading="pending">查询</a-button></template>
    </ListFilters>
  </a-form>
  <section class="panel">
    <StatePanel
      :loading="pending"
      :error="error"
      :empty="data.items.length === 0"
      description="当前没有已登记的数据源。"
      @retry="refresh"
    >
      <ListTable :columns="columns" :data-source="data.items" :scroll="{ x: qualityView ? 710 : 754 }">
        <template #bodyCell="{ column, record }">
          <button v-if="column.key === 'name'" class="record-link" :title="record.name" @click="openDetails(record)">
            {{ record.name }}
          </button>
          <span v-else-if="column.key === 'kind'">{{ sourceKinds[(record as Overview).kind] }}</span>
          <span v-else-if="column.key === 'quota'"
            >{{ record.events_per_second }} EPS · {{ formatBytes(record.bytes_per_second) }}/秒</span
          >
          <StatusTag
            v-else-if="column.key === 'state'"
            :value="sourceStates[(record as Overview).state]"
            :tone="statusTerms[sourceStates[(record as Overview).state]]"
          />
          <span v-else-if="column.key === 'records'">{{ record.quality?.records ?? '无数据' }}</span>
          <span v-else-if="column.key === 'order'">{{
            record.quality ? `${record.quality.late} / ${record.quality.out_of_order}` : '无数据'
          }}</span>
          <span v-else-if="column.key === 'clock'">{{ clockLabels[(record as Overview).clock] }}</span>
          <button v-else-if="column.key === 'action'" class="link-button" @click="openDetails(record)">查看</button>
        </template>
      </ListTable>
    </StatePanel>
    <ListPager
      mode="cursor"
      :page="cursors.length"
      :page-size="pageSize"
      :count="error ? undefined : data.items.length"
      :has-previous="cursors.length > 1"
      :has-next="!error && !!data.next_cursor"
      :disabled="pending"
      @previous="page(false)"
      @next="page(true)"
      @update:page-size="changePageSize"
    />
  </section>
  <DataSourceEditor v-if="creating" :busy="busy" :error="changeError" @save="create" @close="creating = false" />
  <a-modal
    :title="selected?.name || '数据源详情'"
    :open="!!selected"
    :width="720"
    :footer="null"
    :closable="!busy"
    :mask-closable="!busy"
    @cancel="selected = null"
  >
    <template v-if="selected">
      <a-descriptions :column="2" size="small" bordered class="section-gap">
        <a-descriptions-item label="编号"
          ><span class="technical source-value">{{ selected.id }}</span></a-descriptions-item
        >
        <a-descriptions-item label="观测域">{{ selected.network_domain }}</a-descriptions-item>
        <a-descriptions-item label="探针编号">{{ selected.sensor_id }}</a-descriptions-item>
        <a-descriptions-item label="注册编号"
          ><span class="technical source-value">{{ selected.registration_id }}</span></a-descriptions-item
        >
        <a-descriptions-item label="责任人编号">{{ selected.owner_id }}</a-descriptions-item>
        <a-descriptions-item label="来源类型">{{ sourceKinds[selected.kind] }}</a-descriptions-item>
        <a-descriptions-item v-if="selected.source_key" label="接入编号">{{ selected.source_key }}</a-descriptions-item>
        <a-descriptions-item label="验证时间">{{
          selected.verified_at ? formatTime(selected.verified_at) : '待验证'
        }}</a-descriptions-item>
      </a-descriptions>
      <template v-if="qualityView">
        <h3>接收质量 · {{ data.day }} UTC</h3>
        <a-descriptions v-if="quality" :column="2" size="small" bordered class="section-gap">
          <a-descriptions-item label="接收记录">{{ quality.records }}</a-descriptions-item>
          <a-descriptions-item label="接收字节">{{ formatBytes(quality.bytes) }}</a-descriptions-item>
          <a-descriptions-item label="时间缺失率">{{
            fieldMissing(quality.missing_time, quality.records)
          }}</a-descriptions-item>
          <a-descriptions-item :label="selected.kind === 'syslog' ? '主机字段缺失率' : '源 IP 缺失率'">{{
            fieldMissing(quality.missing_primary, quality.records)
          }}</a-descriptions-item>
          <a-descriptions-item :label="selected.kind === 'syslog' ? '应用字段缺失率' : '目的 IP 缺失率'">{{
            fieldMissing(quality.missing_secondary, quality.records)
          }}</a-descriptions-item>
          <a-descriptions-item label="时钟依据">{{ clockLabels[selected.clock] }}</a-descriptions-item>
          <a-descriptions-item label="迟到（超过 30 秒）">{{ quality.late }}</a-descriptions-item>
          <a-descriptions-item label="乱序／重复"
            >{{ quality.out_of_order }} / {{ quality.repeated }}</a-descriptions-item
          >
          <a-descriptions-item label="时间偏差超过 5 分钟">{{ quality.skewed }}</a-descriptions-item>
          <a-descriptions-item label="最大时间偏差（毫秒）">{{ quality.max_offset_ms }}</a-descriptions-item>
          <a-descriptions-item v-if="selected.kind === 'syslog'" label="所见序列跳号">{{
            quality.sequence_gaps
          }}</a-descriptions-item>
        </a-descriptions>
        <p v-else class="page-description">该日期没有可用的接收质量统计。</p>
        <template v-if="selected.kind === 'syslog'">
          <h3>接收器缺口</h3>
          <a-descriptions v-if="selected.source_gap" :column="2" size="small" bordered>
            <a-descriptions-item label="观测时间">{{
              formatTime(selected.source_gap.observed_at)
            }}</a-descriptions-item>
            <a-descriptions-item label="上游丢失">{{
              selected.source_gap.upstream_loss === 'unmeasurable' ? '不可测量' : '无数据'
            }}</a-descriptions-item>
            <a-descriptions-item label="本地丢弃／拒绝"
              >{{ selected.source_gap.dropped }} / {{ selected.source_gap.rejected }}</a-descriptions-item
            >
            <a-descriptions-item label="分帧错误">{{ selected.source_gap.framing_errors }}</a-descriptions-item>
          </a-descriptions>
          <p v-else class="page-description">未观察到接收器缺口数据。</p>
        </template>
        <template v-if="selected.kind === 'eve'">
          <h3>最近镜像采集区间</h3>
          <a-descriptions v-if="selected.mirror" :column="2" size="small" bordered>
            <a-descriptions-item label="起始时间">{{
              selected.mirror.interval_started_at ? formatTime(selected.mirror.interval_started_at) : '无数据'
            }}</a-descriptions-item>
            <a-descriptions-item label="采样时间">{{
              selected.mirror.sampled_at ? formatTime(selected.mirror.sampled_at) : '无数据'
            }}</a-descriptions-item>
            <a-descriptions-item label="采集丢包">{{ selected.mirror.kernel_drops ?? '无数据' }}</a-descriptions-item>
            <a-descriptions-item label="观测状态">{{
              selected.mirror.state === 'stale' ? '已过期' : selected.mirror.kernel_drops !== null ? '已验证' : '无数据'
            }}</a-descriptions-item>
          </a-descriptions>
          <p v-else class="page-description">未取得镜像采集可信区间。</p>
        </template>
      </template>
      <template v-else>
        <div class="filter-actions section-gap">
          <a-button :disabled="busy" @click="choose('verify')">验证来源</a-button>
          <a-button
            v-if="selected.verified_at && selected.state !== 'active'"
            :disabled="busy"
            @click="choose('activate')"
            >启用</a-button
          >
          <a-button v-if="selected.state === 'active'" :disabled="busy" @click="choose('pause')">停用</a-button>
          <a-button :disabled="busy" @click="choose('transfer')">移交</a-button>
          <a-button :disabled="busy" @click="choose('quota')">修改配额</a-button>
        </div>
        <a-alert v-if="changeError" type="error" show-icon :message="changeError" class="section-gap" />
        <a-form v-if="action" layout="vertical" :model="values" :disabled="busy" @finish="submitAction">
          <a-form-item v-if="action === 'transfer'" label="新责任人编号" html-for="source-transfer-owner"
            ><a-input id="source-transfer-owner" v-model:value="values.owner_id" :maxlength="64"
          /></a-form-item>
          <template v-if="action === 'quota'">
            <a-form-item label="每秒记录配额（EPS）" html-for="source-change-eps"
              ><a-input-number
                id="source-change-eps"
                v-model:value="values.events_per_second"
                :min="1"
                :max="1000000"
                :precision="0"
            /></a-form-item>
            <a-form-item label="每秒字节配额" html-for="source-change-bytes"
              ><a-input-number
                id="source-change-bytes"
                v-model:value="values.bytes_per_second"
                :min="256"
                :max="1073741824"
                :precision="0"
            /></a-form-item>
          </template>
          <div class="dialog-actions">
            <a-button
              :disabled="busy"
              @click="
                action = undefined;
                changeError = '';
              "
              >取消</a-button
            >
            <a-button type="primary" html-type="submit" :loading="busy">确认{{ sourceActions[action] }}</a-button>
          </div>
        </a-form>
      </template>
    </template>
  </a-modal>
</template>

<style scoped>
.source-value {
  overflow-wrap: anywhere;
}
</style>
