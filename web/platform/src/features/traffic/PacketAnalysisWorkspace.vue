<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref, shallowRef } from 'vue';
import { useRoute } from 'vue-router';
import {
  Checkbox as ACheckbox,
  InputNumber as AInputNumber,
  Modal as AModal,
  Select as ASelect,
  Tree as ATree,
} from 'ant-design-vue';
import type { ApiClient } from '@starbeacon/shared/api.ts';
import ListFilters from '@starbeacon/shared/components/ListFilters.vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import PageHelp from '@starbeacon/shared/components/PageHelp.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { useCursorPageSize } from '@starbeacon/shared/composables/useCursorPageSize.ts';
import { statusTerms, type StatusTerm } from '@starbeacon/shared/terms.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';
import EvidencePicker from './EvidencePicker.vue';
import PacketDecryptionDialog from './PacketDecryptionDialog.vue';
import PacketMirrorDialog from './PacketMirrorDialog.vue';

type Job = {
  id: string;
  state: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';
  code?: string;
  profile: string;
  source: {
    id: string;
    kind: 'archive' | 'sample';
    raw_sha256: string;
    version: string;
    capture_start?: string;
    capture_end?: string;
  };
  hits: number;
  include_dependencies?: boolean;
  session_qualification?: { state: 'full_session' | 'incomplete'; path?: string; reset_evidence?: string };
  limit?: { reason: 'output' | 'time' | 'export'; through_ordinal: number };
  hold_until?: string;
  expires_at: string;
  created_at: string;
  direction_timing?: {
    section_id: number;
    interface_id: number;
    direction: 'inbound' | 'outbound';
    first_seen_at: string;
    last_seen_at: string;
  }[];
};
type Node = {
  name: string;
  display?: string;
  range?: { offset: string; length: string; status: string };
  subfields?: Node[];
};
type Frame = {
  ordinal: number;
  original_ordinal: string;
  section_id: number;
  interface_id: number;
  interface_name?: string;
  linktype: number;
  captured_at: string | null;
  timestamp_resolution?: string;
  observed_direction: 'inbound' | 'outbound' | 'unknown';
  record_offset: string;
  data_offset: string;
  captured_length: number;
  original_length: number;
  protocols: string[];
  protocol_evidence?: {
    name: string;
    state: 'observed' | 'partial' | 'reassembly_context' | 'bytes_only';
    fields: number;
  }[];
  depends_on?: number[];
  observed_flows?: {
    layer: string;
    source_ip: string;
    destination_ip: string;
    transport?: string;
    source_port?: number;
    destination_port?: number;
    tunnel?: string;
  }[];
  layers?: Node[];
  layers_omitted?: boolean;
  fields_limited?: boolean;
};
type JobsPage = { items: Job[]; next?: string; available: boolean; decryption_available?: boolean };
type FramesPage = { items: Frame[]; next?: number; hits: number };
type Tree = { key: string; title: string; children?: Tree[] };

const props = defineProps<{ api: ApiClient }>();
const route = useRoute();
const base = '/packet-analysis/jobs';
const sourceKind = ref<'archive' | 'sample'>('archive');
const sourceID = ref(typeof route.query.archive === 'string' ? route.query.archive : '');
const expression = ref('');
const includeDependencies = ref(false);
const decryptionOpen = ref(false);
const mirrorOpen = ref(false);
const sourceKinds = [
  { value: 'archive', label: '原包归档' },
  { value: 'sample', label: '已上传的 PCAP 样本' },
];
const states: Record<Job['state'], StatusTerm> = {
  queued: '排队中',
  running: '运行中',
  completed: '已完成',
  failed: '失败',
  cancelled: '已取消',
};
const directions = { inbound: '入站', outbound: '出站', unknown: '未采集' };
const handshakePaths: Record<string, string> = {
  three_way: '普通三次握手',
  tcp_fast_open: 'TCP Fast Open',
  simultaneous_open: '同时打开',
};
const protocolStates = {
  observed: '字段可见',
  partial: '不完整',
  reassembly_context: '有重组上下文',
  bytes_only: '仅字节',
};
const codes: Record<string, string> = {
  isolation_unavailable: '专用离线解析环境不可用',
  source_unavailable: '原包或样本版本无法核对',
  staging_unavailable: '私有暂存空间不足',
  output_limit: '结果超过预算，请缩小匹配范围',
  frame_mapping_failed: '解析记录无法对应原始包',
  analysis_timeout: '离线解析超过时限',
  artifact_unavailable: '制品暂不可读取',
  authorization_changed: '证据授权已变化',
  worker_interrupted: '执行服务已中断',
};
const limitReasons = {
  output: '结果达到大小上限',
  time: '解析达到时限',
  export: '导出的原包达到大小上限',
};
function limitMessage(limit: NonNullable<Job['limit']>) {
  const scope =
    limit.reason === 'export'
      ? `下载文件只包含到第 ${limit.through_ordinal} 号报文，逐包结果不受影响`
      : `只处理到第 ${limit.through_ordinal} 号报文，其后的报文没有检查`;
  return `${limitReasons[limit.reason]}，${scope}。`;
}
const jobs = shallowRef<JobsPage>({ items: [], available: false });
const frames = shallowRef<FramesPage>({ items: [], hits: 0 });
const selected = shallowRef<Job | null>(null);
const detail = shallowRef<Frame | null>(null);
const jobPending = ref(false);
const framePending = ref(false);
const working = ref(false);
const jobError = ref('');
const frameError = ref('');
const actionError = ref('');
const jobCursors = ref(['']);
const frameCursors = ref(['']);
const jobPaging = useCursorPageSize(jobCursors, jobPending, loadJobs);
const framePaging = useCursorPageSize(frameCursors, framePending, loadFrames);
const holdOpen = ref(false);
const holdDays = ref<number>(30);
const holdReason = ref('');
const deriveOpen = ref(false);
const transform = ref<'gzip' | 'redact'>('redact');
const inputOffset = ref<number>(0);
const inputLength = ref<number>();
const maskOffset = ref<number>(0);
const maskLength = ref<number>(1);
const compareOpen = ref(false);
const counterpart = ref('');
const counterpartOrdinal = ref<number>();
const comparison = ref<{ frame_identity: string; flow_match: string; temporal_order: string } | null>(null);
const active = new AbortController();
let detailController: AbortController | undefined;
let frameController: AbortController | undefined;
let poll: ReturnType<typeof setTimeout> | undefined;
let attempt: { fingerprint: string; key: string } | undefined;
const columns = [
  { title: '任务编号', dataIndex: 'id', width: 170, ellipsis: true, className: 'technical' },
  { title: '证据', key: 'source', width: 260, ellipsis: true },
  { title: '任务状态', key: 'state', width: 110 },
  { title: '匹配包数', key: 'hits', width: 116 },
  { title: '创建时间', key: 'created', width: 158 },
  { title: '操作', key: 'action', width: 102 },
];
const frameColumns = [
  { title: '包序号', dataIndex: 'ordinal', width: 86 },
  { title: '捕获时间', key: 'captured', width: 250 },
  { title: '观测方向', key: 'direction', width: 94 },
  { title: '接口', key: 'interface', width: 100, ellipsis: true },
  { title: '协议栈', key: 'protocols', width: 176, ellipsis: true, className: 'technical' },
  { title: '字节数', key: 'length', width: 90 },
  { title: '操作', key: 'action', width: 94 },
];

// 归档用捕获时段表示，样本没有时段时显示编号。
function sourceText(source: Job['source']) {
  if (!source.capture_start) return (source.kind === 'sample' ? '样本 ' : '归档 ') + source.id;
  const end = source.capture_end ? ' 至 ' + formatTime(source.capture_end).slice(11) : '';
  return '归档 ' + formatTime(source.capture_start) + end;
}
function path(job: Job) {
  return base + '/' + encodeURIComponent(job.id);
}
function reason(error: unknown) {
  return error instanceof Error ? error.message : '请求失败，请稍后重试';
}
function save(file: Blob, name: string) {
  const link = document.createElement('a');
  const url = URL.createObjectURL(file);
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function schedule() {
  clearTimeout(poll);
  if (
    !active.signal.aborted &&
    !jobError.value &&
    jobs.value.items.some(item => item.state === 'queued' || item.state === 'running')
  )
    poll = setTimeout(loadJobs, 2200);
}
async function loadJobs() {
  if (jobPending.value || active.signal.aborted) return;
  jobPending.value = true;
  jobError.value = '';
  const query = new URLSearchParams({ limit: String(jobPaging.pageSize.value) });
  const cursor = jobCursors.value.at(-1);
  if (cursor) query.set('cursor', cursor);
  try {
    const value = await props.api.request<JobsPage>(`${base}?${query}`, { signal: active.signal });
    if (active.signal.aborted) return;
    if (!Array.isArray(value.items) || typeof value.available !== 'boolean') throw new Error('取证目录响应无法核对');
    jobs.value = value;
    const current = value.items.find(item => item.id === selected.value?.id);
    if (current) {
      const completed = selected.value?.state !== 'completed' && current.state === 'completed';
      selected.value = current;
      if (completed) void loadFrames();
    }
  } catch (error) {
    if (!active.signal.aborted) jobError.value = reason(error);
  } finally {
    jobPending.value = false;
    schedule();
  }
}
async function choose(job: Job) {
  frameController?.abort();
  detailController?.abort();
  selected.value = job;
  detail.value = null;
  frameError.value = '';
  actionError.value = '';
  holdOpen.value = false;
  frames.value = { items: [], hits: 0 };
  frameCursors.value = [''];
  if (job.state === 'completed') await loadFrames();
}
async function loadFrames() {
  const job = selected.value;
  if (job?.state !== 'completed' || active.signal.aborted) return;
  frameController?.abort();
  const controller = new AbortController();
  frameController = controller;
  framePending.value = true;
  frameError.value = '';
  const query = new URLSearchParams({ limit: String(framePaging.pageSize.value) });
  const after = frameCursors.value.at(-1);
  if (after) query.set('after', after);
  try {
    const value = await props.api.request<FramesPage>(`${path(job)}/packets?${query}`, { signal: controller.signal });
    if (controller.signal.aborted) return;
    if (!Array.isArray(value.items)) throw new Error('取证包列表响应无法核对');
    frames.value = value;
  } catch (error) {
    if (!controller.signal.aborted) frameError.value = reason(error);
  } finally {
    if (frameController === controller) framePending.value = false;
  }
}
async function viewFrame(frame: Frame) {
  const job = selected.value;
  if (!job) return;
  detailController?.abort();
  const controller = new AbortController();
  detailController = controller;
  detail.value = null;
  frameError.value = '';
  try {
    const value = await props.api.request<Frame>(`${path(job)}/packets/${frame.ordinal}`, {
      signal: controller.signal,
    });
    if (controller.signal.aborted) return;
    if (value.ordinal !== frame.ordinal || (!value.layers_omitted && !Array.isArray(value.layers)))
      throw new Error('协议树响应无法核对');
    detail.value = value;
  } catch (error) {
    if (!controller.signal.aborted) frameError.value = reason(error);
  }
}
function continueAfter(job: Job) {
  if (!job.limit) return;
  const rest = `frame.number > ${job.limit.through_ordinal}`;
  const current = expression.value.trim();
  sourceKind.value = job.source.kind;
  sourceID.value = job.source.id;
  expression.value = current ? `(${current}) && ${rest}` : rest;
}
async function submit() {
  if (working.value || !jobs.value.available || !sourceID.value.trim()) return;
  working.value = true;
  actionError.value = '';
  const source =
    sourceKind.value === 'archive' ? { archive_id: sourceID.value.trim() } : { sample_id: sourceID.value.trim() };
  const body = {
    ...source,
    filter: expression.value,
    ...(includeDependencies.value ? { include_dependencies: true } : {}),
  };
  const fingerprint = JSON.stringify(body);
  if (attempt?.fingerprint !== fingerprint) attempt = { fingerprint, key: crypto.randomUUID() };
  try {
    const job = await props.api.request<Job>(base, {
      method: 'POST',
      body,
      headers: { 'Idempotency-Key': attempt.key },
      signal: active.signal,
    });
    if (active.signal.aborted) return;
    attempt = undefined;
    jobCursors.value = [''];
    await choose(job);
    await loadJobs();
  } catch (error) {
    if (!active.signal.aborted) actionError.value = reason(error);
  } finally {
    working.value = false;
  }
}
async function jobAction(action: 'cancel' | 'download' | 'hold', release = false) {
  const job = selected.value;
  if (!job || working.value) return;
  working.value = true;
  actionError.value = '';
  try {
    if (action === 'download') {
      const blob = await props.api.downloadPacketEvidence(path(job), active.signal);
      if (active.signal.aborted) return;
      save(blob, job.id + '.zip');
    } else {
      const updated = await props.api.request<Job>(path(job) + '/' + action, {
        method: 'POST',
        signal: active.signal,
        body: action === 'hold' ? { days: release ? 0 : holdDays.value, reason: holdReason.value } : undefined,
      });
      if (active.signal.aborted) return;
      if (selected.value?.id === updated.id) selected.value = updated;
      holdOpen.value = false;
      holdReason.value = '';
      await loadJobs();
    }
  } catch (error) {
    if (!active.signal.aborted) actionError.value = reason(error);
  } finally {
    working.value = false;
  }
}
function openDerivation() {
  inputOffset.value = 0;
  inputLength.value = detail.value?.captured_length;
  maskOffset.value = 0;
  maskLength.value = 1;
  actionError.value = '';
  deriveOpen.value = true;
}
async function derive() {
  const job = selected.value;
  const item = detail.value;
  if (!job || !item || working.value || typeof inputOffset.value !== 'number' || !inputLength.value) return;
  const body = {
    input: { offset: inputOffset.value, length: inputLength.value },
    kind: transform.value,
    ...(transform.value === 'redact' ? { masks: [{ offset: maskOffset.value, length: maskLength.value }] } : {}),
  };
  working.value = true;
  actionError.value = '';
  try {
    const file = await props.api.derivePacketEvidence(`${path(job)}/packets/${item.ordinal}`, body, active.signal);
    if (!active.signal.aborted) {
      save(file, `${job.id}-${item.ordinal}-derived.bin`);
      deriveOpen.value = false;
    }
  } catch (error) {
    if (!active.signal.aborted) actionError.value = reason(error);
  } finally {
    working.value = false;
  }
}
async function compare() {
  const job = selected.value;
  const item = detail.value;
  if (!job || !item || working.value || !counterpart.value.trim() || !counterpartOrdinal.value) return;
  working.value = true;
  actionError.value = '';
  comparison.value = null;
  try {
    comparison.value = await props.api.request<NonNullable<typeof comparison.value>>(
      '/packet-analysis/observations/compare',
      {
        method: 'POST',
        signal: active.signal,
        body: {
          observations: [
            { job_id: job.id, ordinal: item.ordinal },
            { job_id: counterpart.value.trim(), ordinal: counterpartOrdinal.value },
          ],
        },
      },
    );
  } catch (error) {
    if (!active.signal.aborted) actionError.value = reason(error);
  } finally {
    working.value = false;
  }
}
function move(cursors: typeof jobCursors, reload: () => void, next?: string) {
  if (next) cursors.value = [...cursors.value, next];
  else if (cursors.value.length > 1) cursors.value = cursors.value.slice(0, -1);
  else return;
  reload();
}
const nextJobs = () => jobs.value.next && move(jobCursors, loadJobs, jobs.value.next);
const previousJobs = () => move(jobCursors, loadJobs);
const nextFrames = () => frames.value.next && move(frameCursors, loadFrames, String(frames.value.next));
const previousFrames = () => move(frameCursors, loadFrames);

function tree(nodes: Node[], parent = ''): Tree[] {
  return nodes.map((node, i) => {
    const key = parent + '/' + i;
    const range =
      node.range?.status === 'original_frame' ? ` · 原帧 ${node.range.offset} 起 ${node.range.length} 字节` : '';
    return { key, title: (node.display ?? node.name) + range, children: node.subfields && tree(node.subfields, key) };
  });
}
const protocolTree = computed(() => tree(detail.value?.layers ?? []));
onMounted(loadJobs);
onScopeDispose(() => {
  active.abort();
  frameController?.abort();
  detailController?.abort();
  clearTimeout(poll);
});
</script>

<template>
  <PageHeader title="PCAP 取证" description="在获准读取的原包中按显示过滤器检索逐包证据，核对后下载匹配包和协议树。">
    <a-button v-if="jobs.decryption_available" :disabled="!sourceID.trim()" @click="decryptionOpen = true"
      >授权解密核验</a-button
    >
    <a-button @click="mirrorOpen = true">镜像对比</a-button>
  </PageHeader>
  <PacketDecryptionDialog
    v-if="decryptionOpen"
    :api="api"
    :source-kind="sourceKind"
    :source-id="sourceID.trim()"
    @close="decryptionOpen = false"
  />
  <PacketMirrorDialog
    v-if="mirrorOpen"
    :api="api"
    :archive="sourceKind === 'archive' ? sourceID.trim() : ''"
    @close="mirrorOpen = false"
  />
  <a-alert
    v-if="!jobPending && !jobError && !jobs.available"
    type="info"
    show-icon
    message="TShark 4.6.9 离线解析服务未就绪。"
    class="section-gap"
  />
  <form @submit.prevent="submit">
    <ListFilters label="创建取证任务" :columns="4">
      <label
        ><span>证据来源</span
        ><a-select v-model:value="sourceKind" :options="sourceKinds" aria-label="证据来源" @change="sourceID = ''"
      /></label>
      <label
        ><span>{{ sourceKind === 'archive' ? '归档' : '样本' }}</span
        ><EvidencePicker v-model="sourceID" :api="api" :kind="sourceKind" label="取证对象"
      /></label>
      <label class="analysis-filter"
        ><span>显示过滤器</span
        ><a-input
          v-model:value="expression"
          :maxlength="8192"
          placeholder="留空取全部，例如 dns 或 ip.addr == 192.0.2.1"
          aria-label="显示过滤器"
      /></label>
      <template #actions
        ><a-button html-type="submit" type="primary" :loading="working" :disabled="!jobs.available || !sourceID.trim()"
          >开始取证</a-button
        ><a-checkbox v-model:checked="includeDependencies" title="下载包中附带还原完整报文所需的相邻数据包"
          >附带重组所需的数据包</a-checkbox
        ></template
      >
    </ListFilters>
  </form>
  <a-alert v-if="actionError" type="error" show-icon :message="actionError" class="section-gap" />
  <section class="panel">
    <div class="table-toolbar">
      <div>
        <h2>取证任务</h2>
        <PageHelp title="取证任务">
          <p>逐包检索使用 Wireshark 显示过滤器和 TShark 4.6.9。留空时读取该证据中的全部包。</p>
          <p>匹配包 ZIP 包含筛选后的原始帧、协议树和来源清单。原始证据过期或授权变化后需重新核对下载。</p>
          <p>单独按 tcp.stream 等于指定序号检索并附带重组依赖时，显示该捕获点的 TCP 会话完整性。</p>
        </PageHelp>
      </div>
      <a-button :loading="jobPending" @click="loadJobs">刷新任务</a-button>
    </div>
    <StatePanel
      :loading="jobPending && !jobs.items.length"
      :error="jobError"
      :empty="!jobs.items.length"
      description="还没有取证任务。选择一份归档，填写要查找的条件后开始。"
      @retry="loadJobs"
    >
      <ListTable :columns="columns" :data-source="jobs.items" :scroll="{ x: 810 }">
        <template #bodyCell="{ column, record }">
          <span v-if="column.key === 'source'" :title="record.source.id">{{ sourceText(record.source) }}</span>
          <StatusTag
            v-else-if="column.key === 'state'"
            :value="states[record.state]"
            :tone="statusTerms[states[record.state]]"
          />
          <span v-else-if="column.key === 'hits'"
            >{{ formatNumber(record.hits)
            }}{{ record.limit && record.limit.reason !== 'export' ? '（部分）' : '' }}</span
          >
          <span v-else-if="column.key === 'created'">{{ formatTime(record.created_at) }}</span>
          <a-button
            v-else-if="column.key === 'action'"
            size="small"
            type="link"
            :disabled="working"
            @click="choose(record)"
            >查看</a-button
          >
        </template>
      </ListTable>
      <ListPager
        mode="cursor"
        :page="jobCursors.length"
        :page-size="jobPaging.pageSize.value"
        :count="jobs.items.length"
        :has-previous="jobCursors.length > 1"
        :has-next="!!jobs.next"
        :disabled="jobPending"
        @change="(_, size) => jobPaging.changePageSize(size)"
        @previous="previousJobs"
        @next="nextJobs"
      />
    </StatePanel>
  </section>
  <section v-if="selected" class="panel section-gap">
    <div class="table-toolbar">
      <div>
        <h2>任务详情</h2>
        <StatusTag :value="states[selected.state]" :tone="statusTerms[states[selected.state]]" />
      </div>
      <div class="table-row-actions">
        <a-button
          v-if="selected.state === 'queued' || selected.state === 'running'"
          :disabled="working"
          @click="jobAction('cancel')"
          >取消任务</a-button
        >
        <template v-if="selected.state === 'completed'">
          <a-button :disabled="working" @click="holdOpen = true">制品保全</a-button>
          <a-button :disabled="working" @click="jobAction('download')">下载取证 ZIP</a-button>
        </template>
      </div>
    </div>
    <dl class="analysis-metadata">
      <div>
        <dt>任务编号</dt>
        <dd>{{ selected.id }}</dd>
      </div>
      <div>
        <dt>解析器</dt>
        <dd>{{ selected.profile }}</dd>
      </div>
      <div>
        <dt>来源版本</dt>
        <dd>{{ selected.source.version }}</dd>
      </div>
      <div>
        <dt>原始捕获摘要</dt>
        <dd>{{ selected.source.raw_sha256 }}</dd>
      </div>
      <div v-if="selected.hold_until">
        <dt>保全至</dt>
        <dd>{{ formatTime(selected.hold_until) }}</dd>
      </div>
      <div>
        <dt>读取许可到期</dt>
        <dd>{{ formatTime(selected.expires_at) }}</dd>
      </div>
      <div>
        <dt>制品范围</dt>
        <dd>{{ selected.include_dependencies ? '匹配包和已识别依赖' : '匹配包' }}</dd>
      </div>
      <template v-if="selected.session_qualification">
        <div>
          <dt>TCP 会话完整性</dt>
          <dd>{{ selected.session_qualification.state === 'full_session' ? '已验证' : '不完整' }}</dd>
        </div>
        <div v-if="selected.session_qualification.path">
          <dt>握手路径</dt>
          <dd>{{ handshakePaths[selected.session_qualification.path] }}</dd>
        </div>
        <div v-if="selected.session_qualification.reset_evidence">
          <dt>RST 观察</dt>
          <dd>
            {{
              selected.session_qualification.reset_evidence === 'traffic_observed_after_reset'
                ? 'RST 后仍捕获到通信'
                : '接收结果未知'
            }}
          </dd>
        </div>
      </template>
      <div
        v-for="timing in selected.direction_timing"
        :key="`${timing.section_id}/${timing.interface_id}/${timing.direction}`"
      >
        <dt>{{ directions[timing.direction] }}观测 · {{ timing.section_id }} / {{ timing.interface_id }}</dt>
        <dd>{{ timing.first_seen_at }} 至 {{ timing.last_seen_at }}</dd>
      </div>
    </dl>
    <a-alert
      v-if="selected.state === 'failed'"
      type="error"
      show-icon
      :message="codes[selected.code ?? ''] ?? '显示过滤器有误或解析未完成。'"
    />
    <template v-if="selected.state === 'completed'">
      <a-alert
        v-if="selected.limit"
        type="warning"
        show-icon
        class="section-gap"
        :message="limitMessage(selected.limit)"
      >
        <template #action
          ><a-button size="small" :disabled="working" @click="continueAfter(selected)">填入续查条件</a-button></template
        >
      </a-alert>
      <StatePanel
        :loading="framePending"
        :error="frameError"
        :empty="!frames.items.length"
        description="没有满足过滤条件的数据包"
        @retry="loadFrames"
      >
        <ListTable :columns="frameColumns" :data-source="frames.items" row-key="ordinal" :scroll="{ x: 890 }">
          <template #bodyCell="{ column, record }">
            <time v-if="column.key === 'captured' && record.captured_at" :datetime="record.captured_at">{{
              record.captured_at
            }}</time>
            <span v-else-if="column.key === 'captured'">未采集</span>
            <span v-else-if="column.key === 'direction'">{{ directions[record.observed_direction] }}</span>
            <span v-else-if="column.key === 'interface'">{{ record.interface_name || record.interface_id }}</span>
            <span v-else-if="column.key === 'protocols'">{{ record.protocols.join(' / ') }}</span>
            <span v-else-if="column.key === 'length'">{{ record.captured_length }} / {{ record.original_length }}</span>
            <a-button v-else-if="column.key === 'action'" size="small" type="link" @click="viewFrame(record)"
              >协议树</a-button
            >
          </template>
        </ListTable>
        <ListPager
          mode="cursor"
          :page="frameCursors.length"
          :page-size="framePaging.pageSize.value"
          :count="frames.items.length"
          :total="frames.hits"
          :has-previous="frameCursors.length > 1"
          :has-next="!!frames.next"
          :disabled="framePending"
          @change="(_, size) => framePaging.changePageSize(size)"
          @previous="previousFrames"
          @next="nextFrames"
        />
      </StatePanel>
      <div v-if="detail" class="analysis-tree section-gap">
        <div class="table-toolbar">
          <h3>包 {{ detail.ordinal }} 协议树</h3>
          <div class="table-row-actions">
            <a-button :disabled="working || !detail.captured_length" @click="openDerivation">字节派生</a-button>
            <a-button
              :disabled="working"
              @click="
                compareOpen = true;
                comparison = null;
                actionError = '';
              "
              >观测对比</a-button
            >
          </div>
        </div>
        <dl class="analysis-metadata">
          <div>
            <dt>原包序号</dt>
            <dd>{{ detail.original_ordinal }}</dd>
          </div>
          <div>
            <dt>节／接口编号</dt>
            <dd>{{ detail.section_id }} / {{ detail.interface_id }}</dd>
          </div>
          <div>
            <dt>链路类型</dt>
            <dd>{{ detail.linktype }}</dd>
          </div>
          <div>
            <dt>原始数据偏移</dt>
            <dd>{{ detail.data_offset }} 字节</dd>
          </div>
          <div v-if="detail.depends_on?.length">
            <dt>报告的依赖包序号</dt>
            <dd>{{ detail.depends_on.join('、') }}</dd>
          </div>
          <div v-if="detail.protocol_evidence?.length">
            <dt>协议观测</dt>
            <dd>
              {{ detail.protocol_evidence.map(item => item.name + ' · ' + protocolStates[item.state]).join('、') }}
            </dd>
          </div>
          <div>
            <dt>时间分辨率</dt>
            <dd>{{ detail.timestamp_resolution || '未采集' }}</dd>
          </div>
          <div v-for="(flow, index) in detail.observed_flows" :key="index">
            <dt>
              {{ { observed: '观测层', outer: '外层', inner: '内层', quoted: '引用首部' }[flow.layer] ?? '观测层' }}
              {{ flow.tunnel || flow.transport }}
            </dt>
            <dd>
              {{ flow.source_ip }}{{ flow.source_port ? ' / ' + flow.source_port : '' }} → {{ flow.destination_ip
              }}{{ flow.destination_port ? ' / ' + flow.destination_port : '' }}
            </dd>
          </div>
        </dl>
        <a-alert
          v-if="detail.layers_omitted"
          type="info"
          show-icon
          :message="`协议树超出保存上限，该报文只保留摘要。用 frame.number == ${detail.ordinal} 重新分析可以查看。`"
        />
        <a-alert
          v-else-if="detail.fields_limited"
          type="warning"
          show-icon
          class="section-gap"
          message="该报文字段过多，协议树没有完整展示。"
        />
        <a-tree v-if="!detail.layers_omitted" :key="detail.ordinal" :tree-data="protocolTree" :selectable="false" />
      </div>
    </template>
  </section>
  <a-modal v-model:open="holdOpen" title="取证制品保全" :footer="null">
    <p>只延期保留派生的匹配包 ZIP。原始证据留存和读取许可仍按对应记录执行。</p>
    <ListFilters label="制品保全期限" :columns="1">
      <label
        ><span>延期天数</span><a-input-number v-model:value="holdDays" :min="1" :max="365" aria-label="延期天数"
      /></label>
      <label><span>保全原因</span><a-input v-model:value="holdReason" :maxlength="160" aria-label="保全原因" /></label>
      <template #actions>
        <a-button v-if="selected?.hold_until" :disabled="working || !holdReason.trim()" @click="jobAction('hold', true)"
          >解除保全</a-button
        >
        <a-button type="primary" :disabled="working || !holdReason.trim() || !holdDays" @click="jobAction('hold')"
          >确认保全</a-button
        >
      </template>
    </ListFilters>
  </a-modal>
  <a-modal v-model:open="deriveOpen" title="字节派生" :footer="null">
    <p>选区以原帧的字节为单位。脱敏范围以选区起点为零位，输出文件可独立核对摘要。</p>
    <a-alert v-if="actionError" show-icon type="error" :message="actionError" class="section-gap" />
    <ListFilters label="派生范围" :columns="2">
      <label
        ><span>变换方式</span
        ><a-select
          v-model:value="transform"
          aria-label="变换方式"
          :options="[
            { value: 'redact', label: '掩码脱敏' },
            { value: 'gzip', label: 'gzip 解压' },
          ]"
      /></label>
      <label
        ><span>起始偏移</span
        ><a-input-number v-model:value="inputOffset" :min="0" :max="detail?.captured_length" aria-label="起始偏移"
      /></label>
      <label
        ><span>字节长度</span
        ><a-input-number v-model:value="inputLength" :min="1" :max="detail?.captured_length" aria-label="字节长度"
      /></label>
      <template v-if="transform === 'redact'">
        <label
          ><span>掩码偏移</span
          ><a-input-number v-model:value="maskOffset" :min="0" :max="inputLength ?? 0" aria-label="掩码偏移"
        /></label>
        <label
          ><span>掩码长度</span
          ><a-input-number v-model:value="maskLength" :min="1" :max="inputLength ?? 0" aria-label="掩码长度"
        /></label>
      </template>
      <template #actions
        ><a-button
          type="primary"
          :loading="working"
          :disabled="!inputLength || typeof inputOffset !== 'number'"
          @click="derive"
          >下载派生文件</a-button
        ></template
      >
    </ListFilters>
  </a-modal>
  <a-modal v-model:open="compareOpen" title="观测对比" :footer="null">
    <ListFilters label="另一处观测" :columns="2">
      <label
        ><span>任务编号</span><a-input v-model:value="counterpart" :maxlength="64" aria-label="对比任务编号"
      /></label>
      <label
        ><span>包序号</span
        ><a-input-number v-model:value="counterpartOrdinal" :min="1" :max="10000000" aria-label="对比包序号"
      /></label>
      <template #actions
        ><a-button
          type="primary"
          :loading="working"
          :disabled="!counterpart.trim() || !counterpartOrdinal"
          @click="compare"
          >对比观测</a-button
        ></template
      >
    </ListFilters>
    <a-alert v-if="actionError" show-icon type="error" :message="actionError" class="section-gap" />
    <dl v-if="comparison" class="analysis-metadata">
      <div>
        <dt>捕获字节</dt>
        <dd>{{ comparison.frame_identity === 'same_captured_bytes' ? '摘要相同' : '摘要不同' }}</dd>
      </div>
      <div>
        <dt>通信元组</dt>
        <dd>{{ comparison.flow_match === 'observed_tuple_equal' ? '观测元组相同' : '证据不足' }}</dd>
      </div>
      <div>
        <dt>时间先后</dt>
        <dd>
          {{
            { first_before_second: '当前包在前', second_before_first: '对比包在前' }[comparison.temporal_order] ??
            '先后无法确定'
          }}
        </dd>
      </div>
    </dl>
  </a-modal>
</template>

<style scoped>
.filter-grid > .analysis-filter {
  flex-grow: 2;
  max-width: 460px;
}
.analysis-metadata {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px 20px;
  margin: 12px 16px;
}
.analysis-metadata dd {
  margin: 0;
  overflow-wrap: anywhere;
}
.analysis-tree {
  padding: 0 16px 16px;
  overflow-wrap: anywhere;
}
</style>
