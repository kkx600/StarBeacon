<script setup lang="ts">
import { useFeedback } from '../../../web/packages/shared/src/composables/useFeedback';
import { palette } from '../theme';
import { computed, ref, useId, watch } from 'vue';
import { Modal, type TableColumnType } from 'ant-design-vue';
import { useRoute, useRouter } from 'vue-router';
import {
  PlusOutlined,
  SearchOutlined,
  ReloadOutlined,
  DownloadOutlined,
  SettingOutlined,
  FilterOutlined,
} from '@ant-design/icons-vue';
import type { BusinessRecord, ColumnSpec, PageSpec, PreviewState } from '../models';
import { metricsFor } from '../data/fixtures';
import { compareCells, formatCell } from '../composables/formatRecord';
import { useRecords, exportCsv, exportJson } from '../composables/useRecords';
import MetricBar from '../../../web/packages/shared/src/components/MetricBar.vue';
import PageHeader from '../../../web/packages/shared/src/components/PageHeader.vue';
import { helpEntries } from '../composables/pageHelp';
import StatusTag from '../../../web/packages/shared/src/components/StatusTag.vue';
import { recordStatusTone } from '../data/statuses';
import StatePanel from '../../../web/packages/shared/src/components/StatePanel.vue';
import RecordDetail from './RecordDetail.vue';
import DecisionResponseDialog from './DecisionResponseDialog.vue';
import RecordForm from './RecordForm.vue';
import PacketSessionDialog from './PacketSessionDialog.vue';
import PacketInspectionDialog from './PacketInspectionDialog.vue';
import SavedQueries from './SavedQueries.vue';
import type { QuerySnapshot } from './SavedQueries.vue';
import HelpNote from './HelpNote.vue';
import ListFilters from '../../../web/packages/shared/src/components/ListFilters.vue';
import ListPager from '../../../web/packages/shared/src/components/ListPager.vue';
import ListTable from '../../../web/packages/shared/src/components/ListTable.vue';
import TimeRangeField from '../../../web/packages/shared/src/components/TimeRangeField.vue';
import { defaultPageSize, pageOf } from '../../../web/packages/shared/src/pagination';
import { healthFor, sensorMetrics } from '../data/sensorHealth';
import { sensorThresholds } from '../composables/useSensorHealth';
import { packetPreviewLocation, openPacketPreview, closePacketPreview } from '../composables/packetPreview';
import { packetExampleLayers } from '../data/packetInspectionPreview';
const message = useFeedback();
const props = defineProps<{ page: PageSpec; state: PreviewState; embedded?: boolean; localArchives?: boolean }>();
const emit = defineEmits<{ state: [value: PreviewState] }>();
const { records, save, updateStatus } = useRecords(props.page);
const router = useRouter(),
  route = useRoute();
const filterId = useId();
const query = ref('');
const filterStatus = ref<string>();
const scope = ref('全部网络域');
const selectedKeys = ref<string[]>([]);
const currentPage = ref(1);
const pageSize = ref<number>(defaultPageSize);
const detailOpen = ref(false);
const formOpen = ref(false);
const selected = ref<BusinessRecord>();
const editing = ref<BusinessRecord>();
const activeQuery = ref('');
const advanced = ref(false);
const protocol = ref<string>();
const method = ref<string>();
const source = ref('');
const destination = ref('');
const path = ref('');
const timeWindows = ['最近 1 小时', '最近 24 小时', '最近 7 天'];
const timeWindow = ref('最近 24 小时');
const healthFilter = ref<string>();
const batchIds = ref<string[]>([]);
const sessionOpen = ref(false);
const responseOpen = ref(false);
const inspectionOpen = ref(false);
const inspectionError = ref('');
function canInspect(record: BusinessRecord) {
  return props.localArchives ? record.status === '等待上传' : record.status === '已归档';
}
function inspect(record: BusinessRecord) {
  if (!canInspect(record)) return;
  detailOpen.value = false;
  formOpen.value = false;
  sessionOpen.value = false;
  selected.value = record;
  void router.push({ query: openPacketPreview(route.query, record.id), hash: route.hash });
}
function closeInspection() {
  inspectionOpen.value = false;
  const query = closePacketPreview(route.query);
  if (props.state === 'detail' || props.state === 'action') query.state = 'data';
  void router.replace({ query, hash: route.hash });
}
watch(
  () => [props.state, props.page.id],
  () => {
    inspectionOpen.value = false;
  },
);
const querySnapshot = computed<QuerySnapshot>(() => ({
  dataset: props.page.family === 'alert' ? 'alerts' : 'context',
  mode: 'visual',
  window: timeWindow.value,
  filter: '',
  terms: {
    keyword: activeQuery.value,
    source_ip: source.value,
    destination_ip: destination.value,
    protocol: protocol.value ?? '',
    method: method.value ?? '',
    path: path.value,
    status: filterStatus.value ?? '',
    network_scope: scope.value,
  },
}));
function applySaved(value: QuerySnapshot) {
  query.value = value.terms.keyword ?? '';
  activeQuery.value = query.value;
  source.value = value.terms.source_ip ?? '';
  destination.value = value.terms.destination_ip ?? '';
  protocol.value = value.terms.protocol || undefined;
  method.value = value.terms.method || undefined;
  path.value = value.terms.path ?? '';
  filterStatus.value = value.terms.status || undefined;
  scope.value = value.terms.network_scope ?? '全部网络域';
  timeWindow.value = value.window;
  advanced.value = true;
  currentPage.value = 1;
  selectedKeys.value = [];
}
const sessionArchives = computed(() =>
  records.value.filter(row => row.status === '已归档' && selectedKeys.value.includes(row.id)),
);
const formPage = computed<PageSpec>(() =>
  batchIds.value.length
    ? {
        ...props.page,
        primary: `${props.page.family === 'alert' ? '批量研判' : '批量处理'} · ${batchIds.value.length} 项`,
        fields: [
          {
            key: 'owner',
            label: '分派给',
            type: 'select',
            required: true,
            value: '值班分析组',
            options: ['值班分析组', '陈宁', '林悦'],
          },
          {
            key: 'status',
            label: '处理状态',
            type: 'select',
            required: true,
            value: props.page.statusOptions?.[0] ?? '待验证',
            options: props.page.statusOptions ?? ['待验证'],
          },
          { key: 'reason', label: '处理依据', type: 'textarea', required: true },
        ],
      }
    : props.page,
);
const columnOptions = computed<ColumnSpec[]>(() =>
  props.page.family === 'sensor'
    ? [
        ...props.page.columns.slice(0, 1),
        { key: 'site', title: '站点', width: 120 },
        { key: 'role', title: '角色', width: 120 },
        ...props.page.columns.slice(1),
      ]
    : props.page.columns,
);
const hiddenSensorColumns = ['role', 'resources', 'bps', 'drop', 'version'];
const visibleCols = ref(
  columnOptions.value
    .filter(c => props.page.family !== 'sensor' || !hiddenSensorColumns.includes(c.key))
    .map(c => c.key),
);
const statusOptions = computed(() =>
  [...new Set(records.value.map(r => r.status))].map(value => ({ value, label: value })),
);
const displayRecords = computed(() =>
  props.page.family === 'sensor'
    ? records.value.map(record => ({ ...record, health: healthFor(record, sensorThresholds) }))
    : props.localArchives
      ? records.value.map(record =>
          record.status === '已归档' ? { ...record, rawSize: '未保留', codec: '详见主平台归档' } : record,
        )
      : records.value,
);
const filtered = computed(() =>
  props.state === 'empty'
    ? []
    : displayRecords.value.filter(
        r =>
          (!activeQuery.value ||
            [r.id, ...props.page.columns.map(c => r[c.key])].some(v =>
              String(v ?? '')
                .toLowerCase()
                .includes(activeQuery.value.toLowerCase()),
            )) &&
          (!filterStatus.value || r.status === filterStatus.value) &&
          (!healthFilter.value || r.health === healthFilter.value) &&
          (scope.value === '全部网络域' || (r.zone ?? r.scope) === scope.value) &&
          (!protocol.value || r.protocol === protocol.value) &&
          (!method.value || r.method === method.value) &&
          (!source.value || String(r.source).includes(source.value)) &&
          (!destination.value || String(r.destination).includes(destination.value)) &&
          (!path.value || String(r.path).includes(path.value)) &&
          (timeWindow.value !== '最近 1 小时' || String(r.time) >= '2026-09-30 08:45:00'),
      ),
);
const hasFilters = computed(() =>
  Boolean(
    activeQuery.value ||
    filterStatus.value ||
    healthFilter.value ||
    scope.value !== '全部网络域' ||
    protocol.value ||
    method.value ||
    source.value ||
    destination.value ||
    path.value ||
    timeWindow.value !== '最近 24 小时',
  ),
);
// 表格列标准：编号独立一列；每行单行显示；只有时间、级别和数值列可排序；操作列固定在右侧。
const sortableKeys = new Set([
  'time',
  'updated',
  'created',
  'expires',
  'lastSeen',
  'start',
  'end',
  'due',
  'risk',
  'score',
  'count',
  'cvss',
  'epss',
  'p50',
  'p95',
  'p99',
  'packets',
]);
const timeKeys = new Set(['time', 'updated', 'created', 'expires', 'lastSeen', 'start', 'end', 'due', 'captureWindow']);
const actionWidths: Record<string, number> = { sensor: 112, 'packet-archive': 196 };
const columns = computed<(ColumnSpec & TableColumnType<BusinessRecord>)[]>(() => [
  { title: '编号', key: 'id', dataIndex: 'id', width: 124, kind: 'code' as const, ellipsis: true },
  ...columnOptions.value
    .filter(c => visibleCols.value.includes(c.key))
    .map(c => ({
      ...c,
      dataIndex: c.key,
      // 名称列不定宽，吃掉剩余空间；时间与地址类列给足单行宽度。
      width: c.key === 'name' ? undefined : timeKeys.has(c.key) ? 160 : c.kind === 'code' ? 128 : c.width,
      ellipsis: c.key !== 'status',
      ...(sortableKeys.has(c.key) || c.kind === 'level' || c.kind === 'percent' || c.kind === 'progress'
        ? { sorter: (a: BusinessRecord, b: BusinessRecord) => compareCells(a[c.key], b[c.key], c) }
        : {}),
    })),
  { title: '操作', key: 'actions', width: actionWidths[props.page.family ?? ''] ?? 96, fixed: 'right' as const },
]);
const paged = computed(() => pageOf(filtered.value, currentPage.value, pageSize.value));
const metrics = computed(() =>
  props.page.family === 'sensor'
    ? sensorMetrics(filtered.value, sensorThresholds)
    : metricsFor(props.page, props.state === 'empty'),
);
watch(
  () => props.state,
  state => {
    responseOpen.value = state === 'action' && props.page.family === 'decision-evaluation';
    detailOpen.value = state === 'detail' || Boolean(props.localArchives && state === 'action');
    sessionOpen.value = state === 'action' && props.page.family === 'packet-archive' && !props.localArchives;
    formOpen.value =
      state === 'action' && !sessionOpen.value && !props.localArchives && props.page.family !== 'decision-evaluation';
    if (detailOpen.value || responseOpen.value)
      selected.value =
        props.localArchives && state === 'action'
          ? (displayRecords.value.find(record => record.status === '已归档') ?? displayRecords.value[0])
          : displayRecords.value[0];
    if (state === 'action') {
      if (props.page.family === 'packet-archive')
        selectedKeys.value = records.value
          .filter(row => row.status === '已归档')
          .slice(0, 2)
          .map(row => row.id);
      editing.value = undefined;
      batchIds.value = props.page.family === 'alert' ? records.value.map(r => r.id) : [];
    }
  },
  { immediate: true },
);
watch(
  [
    () => route.query.inspect,
    () => route.query.inspect_archive,
    () => route.query.packet,
    () => route.query.layer,
    () => route.query.inspection,
    () => props.page.id,
    () => props.state,
    displayRecords,
  ],
  () => {
    const location = packetPreviewLocation(route.query, packetExampleLayers);
    if (
      props.page.family !== 'packet-archive' ||
      !location.open ||
      props.state === 'empty' ||
      props.state === 'error' ||
      props.state === 'loading'
    ) {
      inspectionOpen.value = false;
      return;
    }
    const record = location.archive
      ? displayRecords.value.find(row => row.id === location.archive && canInspect(row))
      : displayRecords.value.find(canInspect);
    selected.value = record;
    inspectionError.value = record ? '' : '所选合成目录不可查看，请从归档列表重新选择';
    detailOpen.value = false;
    formOpen.value = false;
    sessionOpen.value = false;
    inspectionOpen.value = true;
  },
  { immediate: true },
);
function search() {
  activeQuery.value = query.value.trim();
  currentPage.value = 1;
  selectedKeys.value = [];
}
function reset() {
  query.value = '';
  activeQuery.value = '';
  filterStatus.value = undefined;
  healthFilter.value = undefined;
  scope.value = '全部网络域';
  protocol.value = undefined;
  method.value = undefined;
  source.value = '';
  destination.value = '';
  path.value = '';
  timeWindow.value = '最近 24 小时';
  currentPage.value = 1;
  selectedKeys.value = [];
}
function view(record: BusinessRecord) {
  selected.value = record;
  detailOpen.value = true;
}
function create() {
  if (props.page.family === 'packet-archive') {
    sessionOpen.value = true;
    return;
  }
  batchIds.value =
    props.page.family === 'alert'
      ? selectedKeys.value.length
        ? [...selectedKeys.value]
        : filtered.value.map(r => r.id)
      : [];
  editing.value = undefined;
  formOpen.value = true;
}
function operate(record: BusinessRecord) {
  batchIds.value = [];
  if (props.page.readOnly) {
    exportJson(record.id, record);
    return;
  }
  if (props.page.family === 'action') {
    Modal.confirm({
      title: '撤销响应租约',
      content: `目标：${record.target}。本原型将更新本地租约状态；生产撤销需要执行采集器回执与设备配置核验。`,
      okText: '确认撤销',
      cancelText: '取消',
      onOk: () => {
        updateStatus([record.id], '结果未知');
        message.success('已提交撤销。本地示例租约标记为结果未知，回读设备配置后才能确认已撤销。');
      },
    });
    return;
  }
  editing.value = record;
  formOpen.value = true;
}
function confirmResponse() {
  detailOpen.value = false;
  responseOpen.value = true;
}
function close() {
  responseOpen.value = false;
  detailOpen.value = false;
  formOpen.value = false;
  sessionOpen.value = false;
  inspectionOpen.value = false;
  batchIds.value = [];
  if (props.state === 'detail' || props.state === 'action') emit('state', 'data');
}
function submit(values: Record<string, unknown>) {
  if (props.page.actionMode === 'export') {
    if (values.format === 'JSON') exportJson(props.page.id, filtered.value);
    else exportCsv(props.page, filtered.value);
  } else if (batchIds.value.length) {
    batchIds.value.forEach(id => save(values, id));
  } else save(values, editing.value?.id);
  formOpen.value = false;
  selectedKeys.value = [];
  batchIds.value = [];
  if (props.state !== 'data') emit('state', 'data');
  message.success(props.page.actionMode === 'export' ? '示例数据已导出。' : '已保存在本地原型中。');
}
function batch() {
  if (!selectedKeys.value.length) return;
  batchIds.value = [...selectedKeys.value];
  editing.value = undefined;
  formOpen.value = true;
}
</script>
<template>
  <PageHeader
    :help-entries="helpEntries"
    v-if="!embedded"
    :title="page.title"
    :description="page.description"
    :notice="page.notice"
  >
    <a-space wrap>
      <SavedQueries v-if="['alert', 'session'].includes(page.family)" :snapshot="querySnapshot" @apply="applySaved" />
      <a-button v-if="page.family !== 'decision-evaluation'" @click="exportCsv(page, filtered)"
        ><DownloadOutlined /> 导出</a-button
      >
      <a-button
        v-if="
          page.kind === 'table' &&
          page.family !== 'audit' &&
          page.family !== 'login-log' &&
          page.family !== 'decision-evaluation' &&
          page.family !== 'intel-sync' &&
          page.family !== 'asset-membership'
        "
        type="primary"
        @click="create"
        ><PlusOutlined v-if="!page.readOnly" />{{ page.primary }}</a-button
      >
    </a-space>
  </PageHeader>
  <HelpNote v-if="embedded && page.notice" :message="page.notice" />
  <HelpNote
    v-if="page.family === 'sensor'"
    message="离线或心跳超时的探针，当前指标显示为无数据；执行采集器不计入捕获流量。健康阈值在系统设置的“探针健康”里调整。"
  />
  <MetricBar v-if="metrics.length && state !== 'loading' && state !== 'error'" :items="metrics" />
  <slot name="before" />
  <ListFilters :wide="page.family === 'sensor'">
    <label :for="filterId + '--keyword'"
      ><span>关键词</span
      ><a-input
        :id="filterId + '--keyword'"
        v-model:value="query"
        :placeholder="`名称、编号或${page.columns[1]?.title ?? '字段'}`"
        allow-clear
        @press-enter="search"
    /></label>
    <label :for="filterId + '--status'"
      ><span>状态</span
      ><a-select
        :id="filterId + '--status'"
        v-model:value="filterStatus"
        placeholder="全部状态"
        allow-clear
        :options="statusOptions"
    /></label>
    <label v-if="page.family === 'sensor'" :for="filterId + '--health'"
      ><span>健康</span
      ><a-select
        :id="filterId + '--health'"
        v-model:value="healthFilter"
        placeholder="全部健康状态"
        allow-clear
        :options="
          [...new Set(displayRecords.map(record => String(record.health)))].map(value => ({ value, label: value }))
        "
    /></label>
    <label v-if="page.family !== 'sensor-group' && page.family !== 'decision-evaluation'" :for="filterId + '--domain'"
      ><span>网络域</span
      ><a-select
        :id="filterId + '--domain'"
        v-model:value="scope"
        :options="['全部网络域', '总部网络域', '研发网络域', '分支网络域'].map(value => ({ value, label: value }))"
    /></label>
    <template #actions>
      <a-button type="primary" @click="search"><SearchOutlined />查询</a-button>
      <a-button @click="reset">重置</a-button>
      <a-button
        v-if="['alert', 'session', 'log', 'behavior'].includes(page.family)"
        type="link"
        @click="advanced = !advanced"
        >{{ advanced ? '收起' : '高级筛选' }}<FilterOutlined
      /></a-button>
    </template>
    <template v-if="advanced" #advanced>
      <label :for="filterId + '--source'"
        ><span>源 IP</span><a-input :id="filterId + '--source'" v-model:value="source" placeholder="例如 198.51.100.24"
      /></label>
      <label :for="filterId + '--destination'"
        ><span>目的 IP</span
        ><a-input :id="filterId + '--destination'" v-model:value="destination" placeholder="例如 10.20.1.15"
      /></label>
      <label :for="filterId + '--protocol'"
        ><span>协议</span
        ><a-select
          :id="filterId + '--protocol'"
          v-model:value="protocol"
          placeholder="全部协议"
          allow-clear
          :options="['HTTP', 'TLS', 'DNS', 'TCP', 'UDP', 'SMB'].map(value => ({ value, label: value }))"
      /></label>
      <label :for="filterId + '--method'"
        ><span>请求方法</span
        ><a-select
          :id="filterId + '--method'"
          v-model:value="method"
          placeholder="全部方法"
          allow-clear
          :options="['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS'].map(value => ({ value, label: value }))"
      /></label>
      <label :for="filterId + '--path'"
        ><span>Path 路径</span><a-input :id="filterId + '--path'" v-model:value="path" placeholder="例如 /admin/login"
      /></label>
      <TimeRangeField v-model:preset="timeWindow" :presets="timeWindows" />
    </template>
  </ListFilters>
  <section class="panel table-panel">
    <div class="table-toolbar">
      <div>
        <h2>
          {{
            page.family === 'sensor'
              ? '探针列表'
              : page.family === 'decision-evaluation'
                ? '评估记录'
                : page.objectLabel + '记录'
          }}
        </h2>
        <span v-if="page.family === 'sensor'" class="muted tabular">遥测快照 2026-09-30 09:45:00</span>
        <span v-if="selectedKeys.length" class="muted">已选 {{ selectedKeys.length }} 项</span>
      </div>
      <a-space>
        <a-button
          v-if="!page.readOnly && page.family !== 'sensor-group'"
          size="small"
          :disabled="!selectedKeys.length"
          @click="batch"
          >批量{{ page.family === 'alert' ? '分派' : '操作' }}</a-button
        >
        <a-tooltip title="刷新记录"
          ><a-button size="small" aria-label="刷新记录" @click="emit('state', 'data')"><ReloadOutlined /></a-button
        ></a-tooltip>
        <a-popover trigger="click" title="显示字段" placement="bottomRight">
          <template #content
            ><a-checkbox-group
              v-model:value="visibleCols"
              class="column-selector"
              :options="columnOptions.map(c => ({ label: c.title, value: c.key }))"
          /></template>
          <a-button size="small" aria-label="设置表格字段"><SettingOutlined /></a-button>
        </a-popover>
      </a-space>
    </div>
    <StatePanel
      v-if="state === 'loading' || state === 'error'"
      :loading="state === 'loading'"
      :error="state === 'error'"
      @retry="emit('state', 'data')"
    />
    <StatePanel
      v-else-if="!filtered.length"
      empty
      :title="hasFilters ? '暂无符合条件的记录' : page.emptyTitle"
      :description="hasFilters ? '没有匹配当前条件的记录。请调整筛选或清除条件。' : page.emptyDescription"
      :action="
        hasFilters ? '清除筛选' : page.family === 'alert' ? '查看数据源' : page.readOnly ? '重新加载' : page.primary
      "
      @action="
        hasFilters
          ? reset()
          : page.family === 'alert'
            ? router.push('/page/data-sources')
            : page.readOnly
              ? emit('state', 'data')
              : create()
      "
    />
    <template v-else>
      <ListTable
        :columns="columns"
        :data-source="paged"
        :scroll="{ x: columns.reduce((sum, c) => sum + (c.width ?? 200), 44) }"
        :row-selection="
          page.family === 'sensor-group' || page.family === 'decision-evaluation' || localArchives
            ? undefined
            : {
                selectedRowKeys: selectedKeys,
                onChange: (keys: unknown[]) => (selectedKeys = keys.map(String)),
                getCheckboxProps: (record: BusinessRecord) => ({
                  disabled:
                    page.family === 'packet-archive' &&
                    (record.status !== '已归档' || (selectedKeys.length >= 16 && !selectedKeys.includes(record.id))),
                }),
              }
        "
      >
        <template #bodyCell="{ column, record, text }">
          <button v-if="column.key === 'name'" class="record-link" :title="String(text ?? '')" @click="view(record)">
            {{ text }}
          </button>
          <span v-else-if="page.family === 'sensor' && column.key === 'lastSeen'" class="tabular">{{
            text ?? '尚未上报'
          }}</span>
          <span
            v-else-if="page.family === 'sensor' && column.key === 'resources'"
            class="tabular"
            :class="{ muted: record.health === '无数据' }"
            >{{ record.health === '无数据' ? '无数据' : text }}</span
          >
          <span
            v-else-if="
              page.family === 'sensor' &&
              ['bps', 'drop'].includes(column.key) &&
              (record.health === '无数据' || record.role === '执行采集器')
            "
            class="muted"
            >{{ record.role === '执行采集器' ? '不适用' : '无数据' }}</span
          >
          <StatusTag
            v-else-if="column.kind === 'status' || column.kind === 'level'"
            :value="text"
            :tone="recordStatusTone(page, record[column.key], column)"
          />
          <a-progress
            v-else-if="column.kind === 'progress'"
            :percent="Number(text)"
            size="small"
            :stroke-color="palette.primary"
          />
          <span v-else-if="column.kind === 'percent'" class="tabular">{{ formatCell(text, column) }}</span>
          <span v-else-if="column.key === 'actions'" class="table-row-actions">
            <a-button type="link" size="small" @click="view(record)">查看</a-button>
            <a-button
              v-if="page.family === 'packet-archive'"
              type="link"
              size="small"
              :disabled="!canInspect(record)"
              @click="inspect(record)"
              >协议查看</a-button
            >
            <a-button v-if="page.family !== 'decision-evaluation'" type="link" size="small" @click="operate(record)">{{
              page.rowAction
            }}</a-button>
          </span>
          <span v-else :class="{ mono: column.kind === 'code', muted: text === null || text === undefined }">{{
            formatCell(text, column)
          }}</span>
        </template>
      </ListTable>
      <ListPager v-model:page="currentPage" v-model:page-size="pageSize" :total="filtered.length" />
    </template>
  </section>
  <RecordDetail
    :open="detailOpen"
    :page="page"
    :record="selected"
    :local-archive="localArchives"
    @close="close"
    @action="
      detailOpen = false;
      operate(selected!);
    "
    @respond="confirmResponse"
  />
  <DecisionResponseDialog v-if="responseOpen && selected" :record="selected" @close="close" />
  <RecordForm :open="formOpen" :page="formPage" :record="editing" @close="close" @save="submit" />
  <PacketInspectionDialog
    v-if="page.family === 'packet-archive'"
    :open="inspectionOpen"
    :record="selected"
    :selection-error="inspectionError"
    @close="closeInspection"
  />
  <PacketSessionDialog
    v-if="page.family === 'packet-archive' && !localArchives"
    :open="sessionOpen"
    :archives="sessionArchives"
    @close="close"
  />
</template>
