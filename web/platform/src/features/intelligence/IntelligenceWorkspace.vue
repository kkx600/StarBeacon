<script setup lang="ts">
import RefreshControl from '@starbeacon/shared/components/RefreshControl.vue';
import { computed, onScopeDispose, ref, shallowRef, watch } from 'vue';
import { RouterLink, useRoute, useRouter } from 'vue-router';
import { Modal as AModal, Select as ASelect, type TableColumnType } from 'ant-design-vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import WorkspaceTabs from '@starbeacon/shared/components/WorkspaceTabs.vue';
import { useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import { defaultPageSize } from '@starbeacon/shared/pagination.ts';
import { statusTerms } from '@starbeacon/shared/terms.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { useWorkspaceView } from '@starbeacon/shared/utils/useWorkspaceView.ts';
import { session } from '../../session';
import IntelligenceHistoryDialog from './IntelligenceHistoryDialog.vue';
import IntelligenceSourceDialog from './IntelligenceSourceDialog.vue';
import {
  api,
  base,
  datasets,
  fields,
  formats,
  reports,
  states,
  views,
  type IntelView,
  type Hit,
  type Hunt,
  type Indicator,
  type Page,
  type Source,
  type Sync,
} from './intelligence';

type Entry = Source | Indicator | Hit | Hunt | Sync;
interface Row {
  id: string;
  number: string;
  name: string;
  type: string;
  status: string;
  time: string;
  note: string;
  data: Entry;
}
const route = useRoute(),
  router = useRouter(),
  feedback = useFeedback();
const { view: current, change } = useWorkspaceView(views.map(item => item.key));
const view = computed(() => current.value as IntelView);
const screen = computed(() => views.find(item => item.key === view.value)!);
const sourceDialog = shallowRef<{ action: 'create' | 'details' | 'preview' | 'sync'; source?: Source }>();
const historyDialog = ref(false),
  detail = shallowRef<Entry>();
const sourceID = computed(() => (typeof route.query.source_id === 'string' ? route.query.source_id : ''));
const jobID = computed(() =>
  view.value === 'hits' && typeof route.query.job_id === 'string' ? route.query.job_id : '',
);
const page = ref(1),
  size = ref(defaultPageSize),
  tick = ref(0),
  busy = ref(false),
  error = ref('');
const guides: Record<string, string> = {
  sources: '还没有情报源。接入后会定时同步恶意地址、域名和文件摘要，并与流量比对。',
  indicators: '还没有情报指标。接入情报源并完成同步后，这里列出全部指标。',
  hits: '没有命中记录。流量中出现情报指标时会记录在这里。',
  history: '还没有回溯。新情报到达后，可以用它检查过去一段时间的流量。',
  syncs: '还没有同步记录。情报源每次同步的结果会列在这里。',
};
const result = shallowRef<Page<Entry>>({ items: [], total: 0 }),
  sources = shallowRef<Source[]>([]);
const pickSources = computed(() => [
  { label: '全部情报源', value: '' },
  ...sources.value.map(item => ({ label: item.name, value: item.id })),
]);
const note = computed(() =>
  view.value === 'hits' && result.value.latest_gap_at && !jobID.value
    ? `最近一次命中登记达到限额的时间为 ${formatTime(result.value.latest_gap_at)}`
    : '',
);
const descriptions: Record<IntelView, string> = {
  sources: '登记情报的使用授权与同步地址。可在写入前查看 JSON 文档的试导入结果。',
  indicators: '查看来源中的指标规范值、当前状态和有效期。',
  hits: '按已索引事件和具体字段查看 IOC 命中，关联的资产与案件以可核对的记录为依据。',
  history: '对指定时间范围使用固定的情报版本回溯，结果记录字段覆盖与可检索数据的缺口。',
  syncs: '查看各次同步的来源、结果、版本及指标统计。',
};
const number = (title: string): TableColumnType<Row> => ({
  title,
  key: 'number',
  dataIndex: 'number',
  width: 135,
  ellipsis: true,
});
const column = (title: string, key: string, width?: number): TableColumnType<Row> => ({
  title,
  key,
  dataIndex: key,
  width,
  ellipsis: true,
});
const status = column('状态', 'status', 86),
  time = (name: string) => column(name, 'time', 164);
const operations = (width: number) => ({ title: '操作', key: 'action', width });
const indicatorType = (kind: string) => (kind === 'domain_suffix' ? '域名后缀' : kind.toUpperCase() || '—');
const columns: Record<IntelView, TableColumnType<Row>[]> = {
  sources: [
    number('来源编号'),
    column('名称', 'name'),
    column('格式', 'type', 122),
    column('维护人', 'note', 76),
    status,
    column('更新时间', 'time', 145),
    operations(135),
  ],
  indicators: [
    number('指标编号'),
    column('规范值', 'name'),
    column('类型', 'type', 82),
    column('情报源', 'note', 118),
    status,
    time('生效时间'),
    operations(66),
  ],
  hits: [
    number('命中编号'),
    column('匹配值', 'name'),
    column('匹配字段', 'type', 113),
    column('关联依据', 'note', 126),
    status,
    time('观测时间'),
    operations(66),
  ],
  history: [
    number('任务编号'),
    column('数据集', 'type', 86),
    column('扫描 / 命中', 'name', 102),
    column('时段与结果', 'note'),
    status,
    time('提交时间'),
    operations(104),
  ],
  syncs: [
    number('同步编号'),
    column('情报源', 'name'),
    column('同步方式', 'type', 86),
    column('支持 / 跳过 / 撤回', 'note', 135),
    status,
    time('同步时间'),
    operations(66),
  ],
};
function sourceName(id?: string) {
  return id ? (sources.value.find(source => source.id === id)?.name ?? id) : '全部情报源';
}
function label(code: string) {
  return states[code] ?? '结果未知';
}
function report(code?: string) {
  return code ? (reports[code] ?? '结果待核对') : '';
}
const rows = computed<Row[]>(() =>
  result.value.items.map(data => {
    if ('format' in data)
      return {
        id: data.id,
        number: data.id,
        name: data.name,
        type: formats[data.format],
        status: data.state,
        time: data.updated_at,
        note: data.owner,
        data,
      };
    if ('valid_from' in data)
      return {
        id: `${data.source_id}:${data.upstream_id}`,
        number: data.upstream_id,
        name: data.value || '—',
        type: indicatorType(data.kind),
        status: data.current_state,
        time: data.valid_from,
        note: sourceName(data.source_id),
        data,
      };
    if ('observed_at' in data)
      return {
        id: data.id,
        number: data.id,
        name: data.value,
        type: fields[data.field] ?? data.field,
        status: data.current_state,
        time: data.observed_at,
        note: `${data.assets.length} 项资产 · ${data.case_id ? '有案件' : '无案件'}`,
        data,
      };
    if ('start' in data)
      return {
        id: data.id,
        number: data.id,
        name: `${data.scanned} / ${data.hits}`,
        type: datasets[data.dataset],
        status: data.state,
        time: data.created_at,
        note: report(data.code) || `${formatTime(data.start)} 至 ${formatTime(data.end)}`,
        data,
      };
    const counts = `${data.supported} / ${data.skipped} / ${data.withdrawn}`;
    return {
      id: data.id,
      number: data.id,
      name: sourceName(data.source_id),
      type: data.mode === 'full' ? '全量' : '增量',
      status: data.state,
      time: data.created_at,
      note: data.code ? `${counts} · ${report(data.code)}` : counts,
      data,
    };
  }),
);

let sourceController: AbortController | undefined;
async function readSources() {
  sourceController?.abort();
  const request = new AbortController();
  sourceController = request;
  try {
    const data = await session.api.request<Page<Source>>(api + '/sources?page_size=100', { signal: request.signal });
    if (!request.signal.aborted) sources.value = data.items;
  } catch {
    /* 来源列表失败由主列表呈现；记录仍按来源编号显示。 */
  }
}
function reload() {
  tick.value++;
}
watch([view, sourceID, jobID], () => {
  page.value = 1;
  detail.value = undefined;
});
watch(
  [view, sourceID, jobID, page, size, tick],
  async ([section, source, job, currentPage, pageSize], _, onCleanup) => {
    const request = new AbortController();
    onCleanup(() => request.abort());
    const query = new URLSearchParams({ page: String(currentPage), page_size: String(pageSize) });
    if (source) query.set('source_id', source);
    if (job) query.set('job_id', job);
    busy.value = true;
    error.value = '';
    try {
      const data = await session.api.request<Page<Entry>>(`${api}/${section}?${query}`, { signal: request.signal });
      if (request.signal.aborted) return;
      if (!Array.isArray(data.items) || !Number.isSafeInteger(data.total) || data.total < data.items.length)
        throw new Error('列表结果不完整');
      if (currentPage > 1 && currentPage > Math.max(1, Math.ceil(data.total / pageSize))) {
        page.value = Math.max(1, Math.ceil(data.total / pageSize));
      } else {
        result.value = data;
      }
    } catch (e) {
      if (!request.signal.aborted) error.value = e instanceof Error ? e.message : '列表读取失败';
    } finally {
      if (!request.signal.aborted) busy.value = false;
    }
  },
  { immediate: true },
);
void readSources();
const statusTimer = setInterval(() => {
  if (
    view.value === 'history' &&
    !busy.value &&
    rows.value.some(row => row.status === 'queued' || row.status === 'running')
  )
    reload();
}, 5000);
onScopeDispose(() => {
  clearInterval(statusTimer);
  sourceController?.abort();
});
function changePage(next: number, pageSize: number) {
  page.value = next;
  size.value = pageSize;
}
function setSource(value: unknown) {
  const query = { ...route.query, source_id: typeof value === 'string' && value ? value : undefined };
  void router.replace({ path: route.path, query });
}
function changeView(key: string) {
  if (jobID.value) {
    void router.push(`${base}/${key}`);
    return;
  }
  void change(key);
}
function open(entry: Entry) {
  if ('format' in entry) sourceDialog.value = { action: 'details', source: entry };
  else detail.value = entry;
}
function saved() {
  sourceDialog.value = undefined;
  feedback.success('情报源已保存');
  void readSources();
  reload();
}
function synced(receipt: Sync) {
  sourceDialog.value = undefined;
  feedback.success(
    receipt.code === 'more_available' ? reports.more_available : `同步完成，支持 ${receipt.supported} 项`,
  );
  void router.push({ path: base + '/syncs', query: { source_id: receipt.source_id } });
  reload();
}
function created() {
  historyDialog.value = false;
  feedback.success('回溯任务已提交');
  reload();
}
const focus = computed(() => (detail.value && 'observed_at' in detail.value ? detail.value : undefined));
const run = computed(() => (detail.value && 'start' in detail.value ? detail.value : undefined));
const indicator = computed(() => (detail.value && 'valid_from' in detail.value ? detail.value : undefined));
const receipt = computed(() => (detail.value && 'supported' in detail.value ? detail.value : undefined));
const fieldCoverage = {
  ip: 'IP',
  domain: '域名',
  url: 'URL',
  file_hash: '文件哈希',
  no_fields: '缺少匹配字段',
  missing_original: '缺少原文',
};
</script>

<template>
  <WorkspaceTabs :active="view" :items="[...views]" label="威胁情报视图" @change="changeView" />
  <PageHeader title="威胁情报" :description="descriptions[view]">
    <RefreshControl :loading="busy" @refresh="reload" />
    <a-button v-if="view === 'sources'" type="primary" @click="sourceDialog = { action: 'create' }"
      >接入情报源</a-button
    >
    <a-button v-if="view === 'history'" type="primary" @click="historyDialog = true">创建回溯</a-button>
  </PageHeader>
  <a-alert v-if="note" type="warning" show-icon :message="note" class="intel-notice" />
  <section class="panel table-panel intel-table" :aria-label="screen.label">
    <div class="table-toolbar">
      <span class="muted">{{ busy || error || !result.total ? '' : `共 ${result.total} 条` }}</span>
      <div class="table-row-actions">
        <RouterLink v-if="jobID" :to="base + '/history'">返回历史回溯</RouterLink>
        <a-select
          v-if="view !== 'sources' && !jobID"
          :value="sourceID"
          :options="pickSources"
          aria-label="筛选情报源"
          class="filter-source"
          @change="setSource"
        />
      </div>
    </div>
    <StatePanel :loading="busy" :error="error" :empty="!rows.length" :description="guides[view]" @retry="reload">
      <ListTable :columns="columns[view]" :data-source="rows" :scroll="{ x: 755 }">
        <template #bodyCell="{ column: cell, record }">
          <code v-if="cell.key === 'number'" class="intel-id" :title="record.number">{{ record.number }}</code>
          <StatusTag
            v-else-if="cell.key === 'status'"
            :value="label(record.status)"
            :tone="statusTerms[label(record.status)]"
          />
          <template v-else-if="cell.key === 'time'">{{ formatTime(record.time) }}</template>
          <span v-else-if="cell.key === 'note' && view === 'syncs'" class="sync-result">
            {{ record.note }}
          </span>
          <div v-else-if="cell.key === 'action'" class="table-row-actions">
            <button class="record-link" type="button" @click="open(record.data)">查看</button>
            <template v-if="'format' in record.data && record.data.state === 'active'">
              <button
                class="record-link"
                type="button"
                @click="sourceDialog = { action: 'preview', source: record.data }"
              >
                试导入
              </button>
              <button
                v-if="record.data.endpoint"
                class="record-link"
                type="button"
                @click="sourceDialog = { action: 'sync', source: record.data }"
              >
                同步
              </button>
            </template>
            <RouterLink
              v-else-if="'start' in record.data && record.data.state === 'succeeded'"
              :to="{ path: base + '/hits', query: { job_id: record.data.id } }"
              >命中</RouterLink
            >
          </div>
        </template>
      </ListTable>
    </StatePanel>
    <ListPager :page="page" :page-size="size" :total="result.total" :disabled="busy" @change="changePage" />
  </section>

  <IntelligenceSourceDialog
    v-if="sourceDialog"
    v-bind="sourceDialog"
    @close="sourceDialog = undefined"
    @changed="saved"
    @synced="synced"
  />
  <IntelligenceHistoryDialog
    v-if="historyDialog"
    :sources="sources"
    :source-id="sourceID"
    @close="historyDialog = false"
    @created="created"
  />
  <a-modal
    v-if="detail"
    :open="true"
    :title="focus ? '命中详情' : run ? '回溯详情' : indicator ? '指标详情' : '同步详情'"
    :width="660"
    @cancel="detail = undefined"
  >
    <dl v-if="focus" class="intel-details">
      <dt>命中编号</dt>
      <dd>{{ focus.id }}</dd>
      <dt>来源与版本</dt>
      <dd>{{ sourceName(focus.source_id) }} · {{ focus.upstream_id }} · {{ focus.version }}</dd>
      <dt>指标值</dt>
      <dd>{{ focus.indicator_value }}</dd>
      <dt>匹配字段</dt>
      <dd>{{ fields[focus.field] ?? focus.field }} · {{ focus.value }}</dd>
      <template v-if="focus.kind === 'ip' || focus.kind === 'cidr'">
        <dt>共享地址风险</dt>
        <dd>CDN 和共享出口可能由多个业务共用同一 IP。请结合事件时间、域名和资产登记核对归属。</dd>
      </template>
      <dt>指标当前状态</dt>
      <dd>{{ label(focus.current_state) }}</dd>
      <dt>事件编号</dt>
      <dd>{{ focus.event_id }}</dd>
      <dt>事件摘要</dt>
      <dd>
        <code>{{ focus.raw_sha256 }}</code>
      </dd>
      <dt>探针与注册</dt>
      <dd>{{ focus.sensor_id }} · {{ focus.registration_id }}</dd>
      <dt>观测时间</dt>
      <dd>{{ formatTime(focus.observed_at) }}</dd>
      <dt>资产登记依据</dt>
      <dd>
        <ul v-if="focus.assets.length">
          <li v-for="asset in focus.assets" :key="`${asset.id}:${asset.field}`">
            {{ asset.id }} · 修订 {{ asset.revision }} · {{ fields[asset.field] }} {{ asset.address }}
          </li>
        </ul>
        <template v-else>无唯一的登记地址依据</template>
      </dd>
      <dt>关联案件</dt>
      <dd>
        <RouterLink
          v-if="focus.case_id"
          :to="{ path: '/incidents/investigation', query: { incident_id: focus.case_id } }"
          >{{ focus.case_id }}</RouterLink><template v-else>—</template>
      </dd>
    </dl>
    <dl v-else-if="run" class="intel-details">
      <dt>任务编号</dt>
      <dd>{{ run.id }}</dd>
      <dt>数据范围</dt>
      <dd>
        {{ datasets[run.dataset] }} · {{ sourceName(run.source_id)
        }}<template v-if="run.sensor_id"> · {{ run.sensor_id }}</template>
      </dd>
      <dt>起止时间</dt>
      <dd>{{ formatTime(run.start) }} 至 {{ formatTime(run.end) }}</dd>
      <dt>任务状态</dt>
      <dd>
        {{ label(run.state) }}<template v-if="run.code"> · {{ report(run.code) }}</template>
      </dd>
      <dt>扫描 / 命中</dt>
      <dd>{{ run.scanned }} / {{ run.hits }}</dd>
      <template v-if="run.state === 'succeeded'">
        <template v-for="(name, key) in fieldCoverage" :key="key"
          ><dt>{{ name }}</dt>
          <dd>{{ run.coverage[key] ?? 0 }} 条事件</dd></template
        >
      </template>
    </dl>
    <dl v-else-if="indicator" class="intel-details">
      <dt>指标编号</dt>
      <dd>{{ indicator.upstream_id }}</dd>
      <dt>上游版本</dt>
      <dd>{{ indicator.version }}</dd>
      <dt>情报源</dt>
      <dd>{{ sourceName(indicator.source_id) }}</dd>
      <dt>规范值</dt>
      <dd>{{ indicator.value || '—' }}</dd>
      <dt>类型</dt>
      <dd>{{ indicatorType(indicator.kind) }}</dd>
      <dt>匹配方向</dt>
      <dd>{{ indicator.direction ? (indicator.direction === 'src' ? '源 IP' : '目的 IP') : '按匹配字段' }}</dd>
      <dt>有效期间</dt>
      <dd>
        {{ formatTime(indicator.valid_from) }} 至
        {{ indicator.valid_until ? formatTime(indicator.valid_until) : '长期' }}
      </dd>
      <dt>当前状态</dt>
      <dd>{{ label(indicator.current_state) }}</dd>
    </dl>
    <dl v-else-if="receipt" class="intel-details">
      <dt>同步编号</dt>
      <dd>{{ receipt.id }}</dd>
      <dt>情报源</dt>
      <dd>{{ sourceName(receipt.source_id) }}</dd>
      <dt>来源修订</dt>
      <dd>{{ receipt.revision }}</dd>
      <dt>结果</dt>
      <dd>
        {{ label(receipt.state) }}<template v-if="receipt.code"> · {{ report(receipt.code) }}</template>
      </dd>
      <dt>支持 / 跳过 / 撤回</dt>
      <dd>{{ receipt.supported }} / {{ receipt.skipped }} / {{ receipt.withdrawn }}</dd>
      <template v-if="receipt.evidence_sha256"
        ><dt>原始材料摘要</dt>
        <dd>
          <code>{{ receipt.evidence_sha256 }}</code>
        </dd></template
      >
      <dt>同步时间</dt>
      <dd>{{ formatTime(receipt.created_at) }}</dd>
    </dl>
    <template #footer><a-button @click="detail = undefined">关闭</a-button></template>
  </a-modal>
</template>

<style scoped>
.intel-table {
  min-width: 0;
}
.filter-source {
  width: 184px;
}
.intel-notice {
  margin-bottom: var(--related-gap);
}
.sync-result {
  white-space: normal;
}
.intel-id {
  font-size: 12px;
}
.intel-details {
  display: grid;
  grid-template-columns: 120px minmax(0, 1fr);
  gap: var(--related-gap) var(--field-gap);
}
.intel-details dt {
  color: var(--muted);
}
.intel-details dd {
  margin: 0;
  overflow-wrap: anywhere;
}
.intel-details ul {
  margin: 0;
  padding-left: 16px;
}
</style>
