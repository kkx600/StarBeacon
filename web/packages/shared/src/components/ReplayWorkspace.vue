<script setup lang="ts">
import RefreshControl from './RefreshControl.vue';
import { useFeedback } from '../composables/useFeedback';
import { readSensorDirectory } from '../sensors';
import { computed, inject, onMounted, onScopeDispose, reactive, shallowRef } from 'vue';
import { routeLocationKey, routerKey } from 'vue-router';
import { Checkbox as ACheckbox, Modal as AModal, Select as ASelect, Radio as ARadio } from 'ant-design-vue';
import ReplayArchiveDialog from './ReplayArchiveDialog.vue';
import type { ApiClient } from '../api';
import type { ReplaySample, RulePackage, Sensor, SensorTask, Principal } from '../types';
import { formatTime } from '../types';
import StatePanel from './StatePanel.vue';
import TaskTable from './TaskTable.vue';
import RuleEditorField from './RuleEditorField.vue';
import ListTable from './ListTable.vue';
import PageHelp from './PageHelp.vue';
import { tablePagination } from '../pagination';
import { formatBytes } from '../utils/format';
import { inspectRules } from '../utils/ruleSyntax';
import { importError, type ImportKind } from '../utils/sample';
import { useTaskDetail } from '../useTaskDetail';
const message = useFeedback();
const ARadioGroup = ARadio.Group;
// 设备逐个执行重放任务，批量过大会占满任务队列。
const maxBatch = 10;
const emit = defineEmits<{ tasks: [id?: string] }>();
const props = withDefaults(
  defineProps<{ api: ApiClient; principal?: Principal | null; local?: boolean; view?: 'samples' | 'tasks' }>(),
  { view: 'samples' },
);
const route = inject(routeLocationKey, undefined),
  router = inject(routerKey, undefined);
const { detail, refresh: refreshDetail } = useTaskDetail(
  computed(() => route?.query.task),
  {
    api: () => props.api,
    principal: () => props.principal,
    local: () => !!props.local,
    enabled: () => props.view === 'tasks',
  },
);
function viewTask(task: SensorTask) {
  if (route && router)
    void router.push({ path: route.path, query: { ...route.query, task: task.id }, hash: route.hash });
}
function closeDetail() {
  if (route && router)
    void router.replace({ path: route.path, query: { ...route.query, task: undefined }, hash: route.hash });
}
// 受理后进入任务视图的规范路径并打开原任务；没有路由元数据时交由上级切换。
function openAccepted() {
  const id = accepted.value;
  if (!id) return;
  selected.value = null;
  const path = (route?.meta.viewPaths as Record<string, string> | undefined)?.tasks;
  if (route && router && path) void router.push({ path, query: { ...route.query, task: id }, hash: route.hash });
  else emit('tasks', id);
}
const items = shallowRef<ReplaySample[]>([]),
  tasks = shallowRef<SensorTask[]>([]),
  sensors = shallowRef<Sensor[]>([]),
  packages = shallowRef<RulePackage[]>([]);
const pending = shallowRef(true),
  error = shallowRef(''),
  taskError = shallowRef(''),
  available = shallowRef(false),
  registered = shallowRef(true);
const importing = shallowRef<boolean>(),
  uploading = shallowRef(false),
  uploaded = shallowRef(0),
  files = shallowRef<File[]>([]),
  uploadError = shallowRef('');
const importKind = shallowRef<ImportKind>('pcap');
const selected = shallowRef<ReplaySample | null>(),
  batch = shallowRef<ReplaySample[]>([]),
  checked = shallowRef<string[]>([]),
  archiveOpen = shallowRef(false),
  saving = shallowRef(false),
  formError = shallowRef(''),
  accepted = shallowRef('');
const form = reactive({
  sensor_id: undefined as string | undefined,
  rule_mode: 'package',
  package_id: undefined as string | undefined,
  rules: '',
  any_network: false,
});
// 单个样本和批量重放共用同一表单。
const targets = computed(() => (batch.value.length ? batch.value : selected.value ? [selected.value] : []));
const selection = computed(() => ({
  selectedRowKeys: checked.value,
  onChange: (keys: (string | number)[]) => (checked.value = keys.map(String).slice(0, maxBatch)),
}));
let controller: AbortController | undefined,
  actionController: AbortController | undefined,
  uploadController: AbortController | undefined,
  taskKeys = new Map<string, string>(),
  timer: ReturnType<typeof setTimeout> | undefined,
  stopped = false,
  refreshFailures = 0;
const sensorOptions = computed(() =>
  sensors.value.map(row => ({
    value: row.id,
    label: `${row.name} · ${row.status === 'online' ? '在线' : '离线'}`,
    disabled: !row.active || !row.health.task_capabilities?.includes('rules.replay'),
  })),
);
const packageOptions = computed(() =>
  packages.value.map(row => ({ value: row.id, label: `${row.name} · 修订 ${row.revision}` })),
);
const registeredAllowed = computed(() =>
  props.local
    ? registered.value
    : (sensors.value.find(row => row.id === form.sensor_id)?.health.registered_rules_available ?? false),
);
const replayTasks = computed(() =>
  props.local ? tasks.value : tasks.value.filter(row => row.kind === 'rules.replay'),
);
const pagination = tablePagination();
const scroll = { x: 1329 };
const columns = [
  { title: '样本编号', dataIndex: 'id', width: 142, ellipsis: true, className: 'technical' },
  { title: '样本名称', key: 'name', width: 185, ellipsis: true },
  { title: '样本来源', key: 'origin', width: 152 },
  { title: '格式 / 大小', key: 'size', width: 150 },
  { title: 'SHA-256', key: 'sha', width: 200 },
  { title: '导入时间', key: 'created', width: 190 },
  { title: '保留至', key: 'expires', width: 190 },
  { title: '操作', key: 'action', width: 120, fixed: 'right' as const },
];
const size = formatBytes;
function schedule(failed = false) {
  if (timer) clearTimeout(timer);
  if (stopped) return;
  if (failed && refreshFailures >= 3) return;
  if (failed || tasks.value.some(row => ['queued', 'delivered', 'running'].includes(row.state)))
    timer = setTimeout(() => refresh(false), failed ? 5000 * 2 ** Math.max(0, refreshFailures - 1) : 5000);
}
async function refresh(showLoading = true) {
  if (stopped) return;
  controller?.abort();
  const current = new AbortController();
  controller = current;
  if (showLoading) {
    pending.value = true;
    refreshFailures = 0;
  }
  const [samples, result] = await Promise.allSettled([
    props.api.request<{ items: ReplaySample[]; available: boolean; registered_rules_available?: boolean }>(
      '/replay/samples',
      { signal: current.signal },
    ),
    props.api.request<{ items: SensorTask[] }>('/tasks', { signal: current.signal }),
  ]);
  if (current.signal.aborted) return;
  if (samples.status === 'fulfilled') {
    items.value = samples.value.items;
    checked.value = checked.value.filter(id => samples.value.items.some(item => item.id === id));
    available.value = samples.value.available;
    registered.value = samples.value.registered_rules_available ?? true;
    error.value = '';
  } else error.value = samples.reason instanceof Error ? samples.reason.message : '重放样本读取失败';
  if (result.status === 'fulfilled') {
    tasks.value = result.value.items;
    taskError.value = '';
  } else taskError.value = result.reason instanceof Error ? result.reason.message : '任务状态读取失败';
  const failed = samples.status === 'rejected' || result.status === 'rejected';
  if (failed) refreshFailures++;
  else refreshFailures = 0;
  pending.value = false;
  schedule(failed);
}
function chooseFile(event: Event) {
  files.value = [...((event.target as HTMLInputElement).files ?? [])];
  uploadError.value = files.value.length > 20 ? '一次最多选择 20 个文件' : '';
}
function changeImportKind() {
  files.value = [];
  uploadError.value = '';
}
async function upload() {
  if (uploading.value || stopped) return;
  const chosen = files.value;
  if (!chosen.length || chosen.length > 20) {
    uploadError.value = chosen.length ? '一次最多选择 20 个文件' : importError(undefined, importKind.value);
    return;
  }
  for (const file of chosen) {
    const problem = importError(file, importKind.value);
    if (problem) {
      uploadError.value = chosen.length > 1 ? `${file.name}：${problem}` : problem;
      return;
    }
  }
  const operation = new AbortController();
  uploadController = operation;
  uploading.value = true;
  uploaded.value = 0;
  uploadError.value = '';
  try {
    // 逐个上传；中途失败时已导入的保留，剩余文件可直接重试。
    for (const file of chosen) {
      await props.api.request<ReplaySample>(
        importKind.value === 'http_raw' ? '/replay/samples/http' : '/replay/samples',
        { method: 'POST', file, signal: operation.signal },
      );
      if (operation.signal.aborted) return;
      uploaded.value++;
      files.value = files.value.filter(item => item !== file);
    }
    importing.value = false;
    message.success(
      chosen.length > 1 ? `已导入 ${chosen.length} 个样本，勾选后可批量重放` : '样本导入成功，可选择规则执行重放',
    );
    await refresh();
  } catch (e) {
    if (operation.signal.aborted) return;
    const reason = e instanceof Error ? e.message : '样本导入失败';
    uploadError.value = uploaded.value ? `已导入 ${uploaded.value} 个，其余未完成：${reason}` : reason;
    if (uploaded.value) await refresh();
  } finally {
    if (!stopped) uploading.value = false;
  }
}
async function open(id: string) {
  if (saving.value || stopped || !available.value) return;
  const sample = items.value.find(row => row.id === id);
  if (!sample) return;
  if (!batch.value.some(row => row.id === id)) batch.value = [];
  selected.value = sample;
  // 采集器本机默认用当前装载的规则；外部样本的地址多半不在内网范围，默认一并视为内网。
  const mode = props.local && registered.value ? 'registered' : 'package';
  Object.assign(form, {
    sensor_id: undefined,
    rule_mode: mode,
    package_id: undefined,
    rules: '',
    any_network: props.local,
  });
  taskKeys = new Map();
  formError.value = '';
  accepted.value = '';
  if (props.local) return;
  sensors.value = [];
  packages.value = [];
  saving.value = true;
  const current = new AbortController();
  actionController = current;
  try {
    const [ss, ps] = await Promise.all([
      readSensorDirectory(props.api, current.signal),
      props.api.request<{ items: RulePackage[] }>('/rule-packages', { signal: current.signal }),
    ]);
    if (current.signal.aborted) return;
    sensors.value = ss;
    packages.value = ps.items;
  } catch (e) {
    if (!current.signal.aborted) formError.value = e instanceof Error ? e.message : '执行选项读取失败';
  } finally {
    if (!stopped) saving.value = false;
  }
}
function openBatch() {
  batch.value = items.value.filter(row => checked.value.includes(row.id));
  if (batch.value.length) void open(batch.value[0]!.id);
}
async function archived(sample: ReplaySample, extracted: { packets: number; limited: boolean }) {
  archiveOpen.value = false;
  const note = extracted.limited ? '，已达到样本上限，之后的数据包没有写入' : '';
  message.success(`已取出 ${extracted.packets} 个数据包${note}`);
  await refresh();
  batch.value = [];
  if (items.value.some(row => row.id === sample.id)) await open(sample.id);
}
function changed() {
  if (form.rule_mode === 'registered' && !registeredAllowed.value) form.rule_mode = 'package';
  taskKeys = new Map();
  accepted.value = '';
  formError.value = '';
}
async function submit() {
  if (!selected.value || saving.value || accepted.value || stopped) return;
  if (!props.local && !form.sensor_id) {
    formError.value = '请选择具有离线重放能力的探针';
    return;
  }
  if (form.rule_mode === 'package' && (props.local ? !form.rules.trim() : !form.package_id)) {
    formError.value = props.local ? '请输入用于本次重放的规则' : '请选择规则包修订';
    return;
  }
  if (props.local && new TextEncoder().encode(form.rules).length > 900 * 1024) {
    formError.value = '规则文本超过 900 KiB';
    return;
  }
  if (props.local && form.rule_mode === 'package') {
    const problems = inspectRules(form.rules);
    if (problems.length) {
      formError.value = `第 ${problems[0]!.line} 行：${problems[0]!.message}`;
      return;
    }
  }
  saving.value = true;
  formError.value = '';
  const current = new AbortController();
  actionController = current;
  let submitted = 0;
  try {
    for (const sample of targets.value) {
      let path = '/replay/tasks';
      let body: Record<string, unknown> = {
        sample_id: sample.id,
        rule_mode: form.rule_mode,
        rules: form.rule_mode === 'package' ? form.rules : '',
      };
      if (!props.local) {
        path = `/sensors/${encodeURIComponent(form.sensor_id!)}/tasks`;
        const pkg = packages.value.find(row => row.id === form.package_id);
        body = {
          kind: 'rules.replay',
          sample_id: sample.id,
          rule_mode: form.rule_mode,
          ...(form.rule_mode === 'package' ? { package_id: pkg?.id, revision: pkg?.revision } : {}),
        };
      }
      if (form.any_network) body.any_network = true;
      // 每个样本使用自己的幂等键，部分失败后重试不会重复创建已受理的任务。
      const key = taskKeys.get(sample.id) ?? crypto.randomUUID();
      taskKeys.set(sample.id, key);
      const result = await props.api.request<{ id: string }>(path, {
        method: 'POST',
        body,
        headers: { 'Idempotency-Key': key },
        signal: current.signal,
      });
      if (current.signal.aborted) return;
      submitted++;
      if (submitted === targets.value.length) accepted.value = result.id;
    }
    checked.value = [];
    await refresh(false);
  } catch (e) {
    if (current.signal.aborted) return;
    const reason = e instanceof Error ? e.message : '重放任务提交失败';
    formError.value = submitted ? `已提交 ${submitted} 个，其余未提交：${reason}` : reason;
  } finally {
    if (!stopped) saving.value = false;
  }
}
onMounted(() => refresh());
onScopeDispose(() => {
  stopped = true;
  controller?.abort();
  actionController?.abort();
  uploadController?.abort();
  if (timer) clearTimeout(timer);
});
</script>
<template>
  <section v-if="view === 'samples'" class="panel table-panel">
    <div class="table-toolbar">
      <div class="heading-with-help">
        <h2>PCAP 重放</h2>
        <PageHelp title="PCAP 重放">
          <p>导入离线样本，使用登记规则快照或指定规则排查检测问题。</p>
          <p>
            支持 PCAP / PCAPNG（100 MiB）和 HTTP Raw（2 MiB）。样本默认保留 180 天，执行前核验
            SHA-256。重放仅在隔离环境离线执行。
          </p>
        </PageHelp>
      </div>
      <a-space
        ><RefreshControl :loading="pending" @refresh="refresh()" /><a-button
          :disabled="!available || !checked.length"
          @click="openBatch"
          >{{ checked.length ? `批量重放（${checked.length}）` : '批量重放' }}</a-button
        ><a-button v-if="local" :disabled="!available" @click="archiveOpen = true">从归档选用</a-button
        ><a-button
          type="primary"
          :disabled="!available"
          @click="
            importing = true;
            uploadError = '';
            files = [];
            importKind = 'pcap';
          "
          >导入样本</a-button
        ></a-space
      >
    </div>
    <div class="panel-body">
      <a-alert
        v-if="!pending && !error && !available"
        type="warning"
        show-icon
        :message="local ? '离线重放引擎或隔离环境未配置，请联系管理员。' : '平台样本存储未配置，请联系管理员。'"
        class="section-gap"
      />
    </div>
    <StatePanel
      :loading="pending"
      :error="error"
      :empty="items.length === 0"
      description="暂无重放样本，请导入用于规则验证或问题排查的 PCAP 或 HTTP Raw。"
      @retry="refresh()"
    >
      <ListTable
        :columns="columns"
        :data-source="items"
        row-key="id"
        :row-selection="selection"
        :pagination="pagination"
        :scroll="scroll"
        ><template #bodyCell="{ column, record }"
          ><button
            v-if="column.key === 'name'"
            type="button"
            class="link-button record-link"
            :title="record.name"
            :disabled="!available"
            @click="open(record.id)"
          >
            {{ record.name }}
          </button>
          <template v-else-if="column.key === 'origin'">{{
            record.origin?.synthetic ? 'HTTP Raw 合成样本' : '—'
          }}</template>
          <template v-else-if="column.key === 'size'"
            >{{ record.format.toUpperCase() }} · {{ size(record.size) }}</template
          ><span v-else-if="column.key === 'sha'" class="technical" :title="record.sha256"
            >{{ record.sha256.slice(0, 20) }}…</span
          ><template v-else-if="column.key === 'created'">{{ formatTime(record.created_at) }}</template
          ><template v-else-if="column.key === 'expires'">{{ formatTime(record.expires_at) }}</template
          ><button
            v-else-if="column.key === 'action'"
            type="button"
            class="link-button record-link"
            :disabled="!available"
            @click="open(record.id)"
          >
            重放测试
          </button></template
        ></ListTable
      >
    </StatePanel>
  </section>
  <section v-else class="panel table-panel">
    <div class="table-toolbar">
      <div class="heading-with-help">
        <h2>{{ local ? '任务记录' : '重放任务' }}</h2>
        <PageHelp :title="local ? '任务记录' : '重放任务'">
          <p>
            {{
              local
                ? '列表显示最近 200 项本地及平台任务。指定任务链接可独立读取留存档案。'
                : '查看探针的离线重放执行回执。'
            }}
          </p>
        </PageHelp>
      </div>
      <RefreshControl
        :loading="pending"
        @refresh="
          refresh();
          refreshDetail();
        "
      />
    </div>
    <div v-if="taskError && tasks.length > 0" class="panel-body">
      <a-alert
        type="warning"
        show-icon
        message="任务状态更新失败"
        :description="`${taskError}。当前显示上次成功读取的状态，请刷新后核实执行结果。`"
        ><template #action
          ><a-button size="small" :loading="pending" @click="refresh()">重试</a-button></template
        ></a-alert
      >
    </div>
    <StatePanel
      :loading="pending && tasks.length === 0 && !detail.open"
      :error="tasks.length === 0 && !detail.open ? taskError : ''"
      :empty="replayTasks.length === 0 && !detail.open"
      @retry="refresh()"
      description="暂无执行任务。提交重放测试后，可在这里查看包处理统计、命中规则和失败原因。"
      ><TaskTable
        :items="replayTasks"
        :local="local"
        :detail="route ? detail : undefined"
        @view="viewTask"
        @close="closeDetail"
        @refresh-detail="refreshDetail"
    /></StatePanel>
  </section>
  <ReplayArchiveDialog v-if="archiveOpen" :api="api" @close="archiveOpen = false" @created="archived" />
  <a-modal
    v-if="importing !== undefined"
    title="导入重放样本"
    :destroy-on-close="true"
    :open="importing"
    :confirm-loading="uploading"
    ok-text="上传样本"
    cancel-text="取消"
    :closable="!uploading"
    :mask-closable="!uploading"
    :keyboard="!uploading"
    :cancel-button-props="{ disabled: uploading }"
    @ok="upload"
    @cancel="importing = false"
  >
    <a-alert v-if="uploadError" type="error" show-icon :message="uploadError" class="section-gap" />
    <a-form layout="vertical"
      ><a-form-item label="材料类型"
        ><a-radio-group v-model:value="importKind" :disabled="uploading" @change="changeImportKind"
          ><a-radio value="pcap">PCAP / PCAPNG</a-radio><a-radio value="http_raw">HTTP Raw</a-radio></a-radio-group
        ></a-form-item
      >
      <a-form-item :label="importKind === 'http_raw' ? 'HTTP Raw 文件' : 'PCAP 文件'" html-for="replay-file" required
        ><input
          id="replay-file"
          :key="importKind"
          type="file"
          multiple
          :accept="importKind === 'pcap' ? '.pcap,.pcapng' : undefined"
          :disabled="uploading"
          @change="chooseFile"
        />
        <p class="page-description">
          {{
            importKind === 'pcap'
              ? '选择原始 PCAP 或 PCAPNG 文件，最大 100 MiB，不支持压缩包。'
              : '按原始字节读取 HTTP 请求文件，最大 2 MiB；包含 CRLF、二进制载荷及重复字段时请保持文件原样。'
          }}
        </p></a-form-item
      ></a-form
    >
    <a-alert
      v-if="importKind === 'http_raw'"
      type="info"
      show-icon
      message="HTTP Raw 将封装为离线 TCP 样本"
      description="使用文档地址和合成三次握手，不补造 HTTP 响应，不向真实网络发包。合成握手和时间不代表真实捕获证据。"
      class="section-gap"
    />
    <ul v-if="files.length" class="replay-files">
      <li v-for="item in files" :key="item.name + item.size">{{ item.name }} · {{ size(item.size) }}</li>
    </ul>
    <p v-if="uploading" role="status">已上传 {{ uploaded }} 个，剩余 {{ files.length }} 个</p>
  </a-modal>
  <a-modal
    v-if="selected !== undefined"
    title="PCAP 重放测试"
    :open="selected !== null"
    :width="780"
    :footer="null"
    :closable="!saving"
    :mask-closable="!saving"
    :keyboard="!saving"
    @cancel="selected = null"
    ><template v-if="selected"
      ><p class="section-gap">
        <template v-if="targets.length > 1"
          >{{ targets.length }} 个样本：{{ targets.map(row => row.name).join('、') }}</template
        ><template v-else>{{ selected.name }} · {{ size(selected.size) }}</template>
      </p>
      <a-alert
        v-if="selected.origin?.synthetic"
        type="info"
        show-icon
        message="HTTP Raw 合成样本"
        description="TCP 握手、地址及时间由离线封装生成；本次重放不证明真实网络连接或响应。"
        class="section-gap"
      /><a-alert v-if="formError" type="error" show-icon :message="formError" class="section-gap" /><a-alert
        v-if="accepted"
        type="success"
        show-icon
        :message="targets.length > 1 ? `${targets.length} 个重放任务已受理，设备逐个执行` : '重放任务已受理'"
        class="section-gap"
        ><template #description
          ><span class="technical">{{ accepted }}</span
          >，执行结果会更新到任务记录中。<a-button type="link" size="small" @click="openAccepted"
            >查看任务记录</a-button
          ></template
        ></a-alert
      >
      <a-form layout="vertical" :model="form" name="replay-test"
        ><a-form-item v-if="!local" label="执行探针" name="sensor_id" required
          ><a-select
            v-model:value="form.sensor_id"
            :options="sensorOptions"
            :disabled="saving"
            placeholder="选择具有离线重放能力的探针"
            @change="changed" /></a-form-item
        ><a-form-item label="规则来源" name="rule_mode" required
          ><a-radio-group v-model:value="form.rule_mode" :disabled="saving" @change="changed"
            ><a-radio value="package">{{ local ? '指定规则' : '指定规则包修订' }}</a-radio
            ><a-radio value="registered" :disabled="!registeredAllowed">{{
              local ? '当前装载的规则' : '登记规则快照'
            }}</a-radio></a-radio-group
          >
          <p v-if="!local && form.sensor_id && !registeredAllowed" class="page-description">
            该探针未登记规则快照，可选择指定规则包修订。
          </p></a-form-item
        ><a-form-item v-if="form.rule_mode === 'package' && !local" label="规则包修订" name="package_id" required
          ><a-select
            v-model:value="form.package_id"
            :options="packageOptions"
            :disabled="saving"
            placeholder="选择规则包与修订"
            @change="changed" /></a-form-item
        ><a-form-item v-if="form.rule_mode === 'package' && local" label="规则文本" name="rules" required
          ><RuleEditorField v-model="form.rules" :disabled="saving" @update:model-value="changed" />
          <p class="page-description">规则仅用于本次离线重放。</p></a-form-item
        ><a-form-item name="any_network"
          ><a-checkbox v-model:checked="form.any_network" :disabled="saving" @change="changed"
            >把样本中的地址都视为内部网络</a-checkbox
          >
          <p class="page-description">
            多数规则限定内外网方向。外部样本的地址不在内网范围时不会命中，应勾选此项。{{
              local ? '' : '勾选后的结果不能作为规则发布证据。'
            }}
          </p></a-form-item
        ></a-form
      >
      <a-alert
        type="info"
        show-icon
        message="离线检测使用受限配置：单次最多 100 万包、重组深度 1 MiB、校验和检查、执行期限 2 分钟。结果与实时检测配置可能存在差异。"
        class="section-gap"
      /><a-button type="primary" :loading="saving" :disabled="!!accepted" @click="submit">执行重放</a-button>
    </template></a-modal
  >
</template>
<style scoped>
.replay-files {
  max-height: 160px;
  margin: 0 0 var(--related-gap);
  padding-left: 18px;
  overflow-y: auto;
}
</style>
