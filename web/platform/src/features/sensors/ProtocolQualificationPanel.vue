<script setup lang="ts">
import { InputNumber as AInputNumber, Select as ASelect } from 'ant-design-vue';
import { computed, onMounted, onScopeDispose, shallowRef } from 'vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { statusTerms } from '@starbeacon/shared/terms.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { session } from '../../session';

type Scenario = 'normal' | 'anomaly' | 'nonstandard_port' | 'version' | 'encrypted';
interface Revision {
  engine_sha256: string;
  config_sha256: string;
  profile_sha256: string;
}
interface Evidence extends Revision {
  protocol: string;
  scenario: Scenario;
  task_id: string;
  state: 'observed' | 'not_observed';
  recorded_at: string;
  sample_sha256: string;
  expected_port?: number;
  expected_version?: string;
  expectation?: 'observed' | 'not_observed';
}
interface QualificationPage {
  items: Evidence[];
  revisions: Revision[];
  selected?: Revision;
  current_config: boolean;
  supplement: { id: string; name: string; state: string; transport: string; persisted: string; observed_at: string }[];
}
interface ReplayTask {
  id: string;
  kind: string;
  state: string;
  created_at: string;
  receipt?: { result?: { protocol_observations?: object } };
}

const props = defineProps<{ sensorId: string; protocol: string }>();
const names: Record<Scenario, string> = {
  normal: '正常流量',
  anomaly: '异常观测',
  nonstandard_port: '非标准服务端口',
  version: '协议版本',
  encrypted: '加密流量',
};
const path = `/sensors/${encodeURIComponent(props.sensorId)}/protocol-qualifications`;
const controller = new AbortController();
onScopeDispose(() => controller.abort());
const page = shallowRef<QualificationPage>(),
  selected = shallowRef(''),
  tasks = shallowRef<ReplayTask[]>(),
  editing = shallowRef(false),
  loading = shallowRef(false),
  error = shallowRef('');
const scenario = shallowRef<Scenario>('normal'),
  expectedPort = shallowRef<number>(),
  expectedVersion = shallowRef(''),
  expectation = shallowRef<'observed' | 'not_observed'>('observed'),
  taskID = shallowRef<string>();
const columns = [
  { title: '样本场景', dataIndex: 'label', width: 110 },
  { title: '重放结果', key: 'state', width: 108 },
  { title: '任务编号', key: 'task', width: 150, ellipsis: true },
  { title: '证据', key: 'evidence' },
];
const scenarios = Object.entries(names).map(([value, label]) => ({ value, label }));
const outcomes = [
  { value: 'observed', label: '应观察到' },
  { value: 'not_observed', label: '应无观测' },
];
const rows = computed(() =>
  scenarios.map(({ value, label }) => {
    const evidence = page.value?.items.find(item => item.protocol === props.protocol && item.scenario === value);
    return { key: value, label, evidence, matches: evidence?.state === (evidence?.expectation ?? 'observed') };
  }),
);
const digestKey = (r: Revision) => [r.engine_sha256, r.config_sha256, r.profile_sha256].join('/');
const revisions = computed(() => [
  { label: '当前探针配置', value: '' },
  ...(page.value?.revisions ?? []).map(r => ({
    label: `配置 ${r.config_sha256.slice(0, 10)} · 引擎 ${r.engine_sha256.slice(0, 10)} · 剖面 ${r.profile_sha256.slice(0, 10)}`,
    value: digestKey(r),
  })),
]);
const taskOptions = computed(() =>
  (tasks.value ?? []).map(t => ({
    label: `${formatTime(t.created_at)} · ${t.id}`,
    value: t.id,
  })),
);

async function run(fn: () => Promise<void>) {
  if (loading.value) return;
  loading.value = true;
  error.value = '';
  try {
    await fn();
  } catch (cause) {
    if (!controller.signal.aborted) error.value = cause instanceof Error ? cause.message : '协议样本证据读取失败';
  } finally {
    if (!controller.signal.aborted) loading.value = false;
  }
}
async function read(key: string) {
  const r = page.value?.revisions.find(revision => digestKey(revision) === key);
  const query = r ? `?${new URLSearchParams({ ...r })}` : '';
  page.value = await session.api.request<QualificationPage>(path + query, { signal: controller.signal });
  selected.value = key;
}
function choose(value: unknown) {
  if (typeof value === 'string') void run(() => read(value));
}
function begin() {
  editing.value = true;
  void run(async () => {
    const result = await session.api.request<{ items: ReplayTask[] }>(
      `/tasks?sensor_id=${encodeURIComponent(props.sensorId)}`,
      {
        signal: controller.signal,
      },
    );
    tasks.value = result.items.filter(
      t => t.kind === 'rules.replay' && t.state === 'succeeded' && t.receipt?.result?.protocol_observations,
    );
  });
}
function record() {
  void run(async () => {
    const saved = await session.api.request<Evidence>(path, {
      method: 'POST',
      body: {
        protocol: props.protocol,
        task_id: taskID.value,
        scenario: scenario.value,
        expected_port: scenario.value === 'nonstandard_port' ? expectedPort.value : undefined,
        expected_version: scenario.value === 'version' ? expectedVersion.value.trim() : undefined,
        expectation: expectation.value === 'not_observed' ? expectation.value : undefined,
      },
      signal: controller.signal,
    });
    editing.value = false;
    taskID.value = undefined;
    expectation.value = 'observed';
    await read('');
    const key = digestKey(saved);
    if (page.value?.selected && digestKey(page.value.selected) === key) return;
    if (page.value?.revisions.some(r => digestKey(r) === key)) await read(key);
  });
}
onMounted(() => void run(() => read('')));
</script>

<template>
  <section class="section-gap" aria-label="重放样本资格">
    <div class="filter-actions section-gap">
      <a-select
        :value="selected"
        :options="revisions"
        :disabled="loading"
        aria-label="选择检测配置和重放剖面"
        class="qualification-revision"
        @change="choose"
      />
      <a-button v-if="session.current.value?.role === 'admin'" :disabled="loading || editing" @click="begin">
        登记重放样本
      </a-button>
    </div>
    <a-alert v-if="error" show-icon type="warning" :message="error" class="section-gap" />
    <a-alert
      v-if="selected && page && !page.current_config"
      show-icon
      type="info"
      message="正在查看历史检测配置的离线样本。"
      class="section-gap"
    />
    <a-form
      v-if="editing"
      layout="vertical"
      :model="{ taskID, scenario, expectedPort, expectedVersion, expectation }"
      class="section-gap"
      @finish="record"
    >
      <a-form-item label="已完成的 PCAP 重放任务">
        <a-select
          v-model:value="taskID"
          :options="taskOptions"
          aria-label="重放任务"
          :loading="loading"
          show-search
          option-filter-prop="label"
        />
      </a-form-item>
      <a-form-item label="样本场景">
        <a-select v-model:value="scenario" :options="scenarios" aria-label="样本场景" />
      </a-form-item>
      <a-form-item label="预期结果">
        <a-select v-model:value="expectation" :options="outcomes" aria-label="预期结果" />
      </a-form-item>
      <a-form-item v-if="scenario === 'nonstandard_port'" label="样本的服务端口">
        <a-input-number v-model:value="expectedPort" :min="1024" :max="65535" :precision="0" aria-label="服务端口" />
      </a-form-item>
      <a-form-item v-if="scenario === 'version'" label="样本的协议版本">
        <a-input v-model:value="expectedVersion" :maxlength="64" aria-label="预期协议版本" />
      </a-form-item>
      <div class="filter-actions">
        <a-button
          type="primary"
          html-type="submit"
          :loading="loading"
          :disabled="
            !taskID ||
            (scenario === 'nonstandard_port' && !expectedPort) ||
            (scenario === 'version' && !expectedVersion.trim())
          "
        >
          保存样本记录
        </a-button>
        <a-button :disabled="loading" @click="editing = false">取消</a-button>
      </div>
    </a-form>
    <ListTable aria-label="重放样本矩阵" :columns="columns" :data-source="rows" :pagination="false">
      <template #bodyCell="{ column, record: row }">
        <StatusTag
          v-if="column.key === 'state'"
          :value="row.evidence ? (row.matches ? '已验证' : '验证失败') : '待验证'"
          :tone="row.evidence ? (row.matches ? statusTerms.已验证 : statusTerms.验证失败) : statusTerms.待验证"
        />
        <span v-if="column.key === 'task' && row.evidence" class="technical" :title="row.evidence.sample_sha256">
          {{ row.evidence.task_id }}
        </span>
        <div v-if="column.key === 'evidence' && row.evidence" class="qualification-evidence">
          <span>{{ formatTime(row.evidence.recorded_at) }}</span>
          <span v-if="row.evidence.expectation === 'not_observed'">预期无观测</span>
          <span v-if="row.evidence.expected_port">{{ row.evidence.expected_port }}</span>
          <span v-if="row.evidence.expected_version">{{ row.evidence.expected_version }}</span>
        </div>
      </template>
    </ListTable>
    <p class="page-description section-gap">记录来自固定样本的隔离重放。加密行只核对可见握手。</p>
    <details v-if="page?.supplement.length">
      <summary>外部补充 · 已登记的 Syslog 接收观测</summary>
      <ul>
        <li v-for="source in page.supplement" :key="source.id">
          {{ source.name }} · {{ source.transport.toUpperCase() }} · 持久接收 {{ source.persisted }} 条 ·
          {{ formatTime(source.observed_at) }}<span v-if="source.state === 'stale'"> · 观测已过期</span>
        </li>
      </ul>
    </details>
  </section>
</template>

<style scoped>
.qualification-revision {
  min-width: 250px;
  max-width: 100%;
}
.qualification-evidence {
  display: flex;
  flex-wrap: wrap;
  column-gap: 10px;
  overflow-wrap: anywhere;
}
</style>
