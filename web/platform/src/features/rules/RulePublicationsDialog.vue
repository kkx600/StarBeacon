<script setup lang="ts">
import { computed, onMounted, onScopeDispose, reactive, ref, shallowRef } from 'vue';
import { InputNumber as AInputNumber, Modal as AModal, Select as ASelect } from 'ant-design-vue';
import { RouterLink } from 'vue-router';
import { ApiError } from '@starbeacon/shared/api.ts';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { useCursorPageSize } from '@starbeacon/shared/composables/useCursorPageSize.ts';
import { cursorQuery } from '@starbeacon/shared/pagination.ts';
import { statusTone } from '@starbeacon/shared/statusTones.ts';
import { statusTerms } from '@starbeacon/shared/terms.ts';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';
import { formatTime, type ReplaySample, type RulePackage } from '@starbeacon/shared/types.ts';
import { session } from '../../session';
import RuleQualityFields from './RuleQualityFields.vue';
import {
  qualityDraft,
  qualityInput,
  validPolicy,
  samePolicy,
  validObservation,
  policySummary,
  qualitySummary,
  type QualityPolicy,
  type QualityObservation,
} from './quality';
import { syncCodes, syncStates, syncStateTones } from './sync';

interface Publication {
  quality?: QualityPolicy;
  id: string;
  package_id: string;
  package_revision: number;
  positive_sample_id: string;
  negative_sample_id: string;
  created_by: string;
  created_at: string;
  next_expiry?: string;
  previous_release_id?: string;
  superseded_at?: string;
  targets: number;
}
interface Deployment {
  quality?: QualityObservation;
  sensor_id: string;
  name: string;
  registration_id: string;
  network_domain: string;
  sha256: string;
  state: string;
  code: string;
  tasks: string[];
  current?: boolean;
  last_verified?: { package_id: string; revision: number; sha256: string; applied_at: string };
}
const props = defineProps<{ rulePackage?: RulePackage }>();
const emit = defineEmits<{ close: []; single: [id: string] }>();
const view = ref<'form' | 'history' | 'deployment'>(props.rulePackage ? 'form' : 'history');
const pending = ref(false),
  submitting = ref(false),
  uncertain = ref(false),
  error = ref('');
const samples = shallowRef<ReplaySample[]>([]);
const publications = shallowRef<Publication[]>([]);
const deployments = shallowRef<Deployment[]>([]);
const selected = shallowRef<Publication>();
const cursors = shallowRef(['']),
  nextCursor = ref('');
const { pageSize, changePageSize } = useCursorPageSize(cursors, pending, refresh);
const form = reactive({ revision: props.rulePackage?.revision ?? 1, positive: '', negative: '' });
const quality = ref(qualityDraft());
const policy = computed(() => qualityInput(quality.value));
const evidence = shallowRef<Deployment>();
let lastCall: AbortController | undefined;
let requestKey = '';
onScopeDispose(() => lastCall?.abort());

const id = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const validTime = (value: string) => typeof value === 'string' && Number.isFinite(Date.parse(value));
const validPublication = (value: Publication) =>
  value &&
  validPolicy(value.quality) &&
  id.test(value.id) &&
  id.test(value.package_id) &&
  id.test(value.created_by) &&
  id.test(value.positive_sample_id) &&
  id.test(value.negative_sample_id) &&
  Number.isSafeInteger(value.package_revision) &&
  value.package_revision > 0 &&
  Number.isSafeInteger(value.targets) &&
  value.targets >= 0 &&
  validTime(value.created_at) &&
  (!value.next_expiry || validTime(value.next_expiry)) &&
  (!value.superseded_at || validTime(value.superseded_at)) &&
  (!value.previous_release_id || id.test(value.previous_release_id));
const validDeployment = (value: Deployment) =>
  value &&
  validObservation(value.quality) &&
  id.test(value.sensor_id) &&
  id.test(value.registration_id) &&
  typeof value.name === 'string' &&
  typeof value.network_domain === 'string' &&
  /^[a-f0-9]{64}$/.test(value.sha256) &&
  (value.current === undefined || typeof value.current === 'boolean') &&
  (value.last_verified === undefined
    ? !value.current
    : value.last_verified &&
      typeof value.last_verified.package_id === 'string' &&
      id.test(value.last_verified.package_id) &&
      Number.isSafeInteger(value.last_verified.revision) &&
      value.last_verified.revision > 0 &&
      /^[a-f0-9]{64}$/.test(value.last_verified.sha256) &&
      validTime(value.last_verified.applied_at)) &&
  Object.hasOwn(syncStates, value.state) &&
  typeof value.code === 'string' &&
  Array.isArray(value.tasks) &&
  value.tasks.length === 4 &&
  value.tasks.every(task => task === '' || id.test(task));
const sampleOptions = computed(() =>
  samples.value.map(sample => ({ value: sample.id, label: `${sample.name} · ${sample.id}` })),
);
const canPublish = computed(
  () =>
    validPolicy(policy.value) &&
    Number.isSafeInteger(form.revision) &&
    form.revision > 0 &&
    form.revision <= (props.rulePackage?.revision ?? 0) &&
    form.positive !== form.negative &&
    samples.value.some(s => s.id === form.positive) &&
    samples.value.some(s => s.id === form.negative),
);
const historyColumns = [
  { title: '发布编号', dataIndex: 'id', width: 175, ellipsis: true, className: 'technical' },
  { title: '规则包编号', dataIndex: 'package_id', width: 140, ellipsis: true, className: 'technical' },
  { title: '修订', dataIndex: 'package_revision', width: 75 },
  { title: '采集器', dataIndex: 'targets', width: 80 },
  { title: '创建时间', key: 'created', width: 155 },
  { title: '操作', key: 'open', width: 75 },
];
const deploymentColumns = [
  { title: '采集器编号', dataIndex: 'sensor_id', width: 112, ellipsis: true, className: 'technical' },
  { title: '采集器', dataIndex: 'name', width: 94, ellipsis: true },
  { title: '网络域', key: 'domain', width: 76, ellipsis: true },
  { title: '目标摘要', dataIndex: 'sha256', width: 93, ellipsis: true, className: 'technical' },
  { title: '运行版本', key: 'version', width: 147, ellipsis: true },
  { title: '执行状态', key: 'state', width: 119 },
  { title: '执行说明', key: 'code', ellipsis: true },
  { title: '回执', key: 'task', width: 77 },
];
function versionLabel(row: Deployment): string {
  const version = row.last_verified;
  if (!version || !row.current) return '版本待核实';
  return `${version.package_id} · 修订 ${formatNumber(version.revision)}`;
}
function versionDetail(row: Deployment): string {
  const version = row.last_verified;
  if (!version) return '暂无有效装载回执';
  return `最近核实于 ${formatTime(version.applied_at)}，${version.package_id} · 修订 ${formatNumber(version.revision)} · ${version.sha256}`;
}
function deploymentStatus(row: Deployment) {
  if (row.state === 'blocked') {
    const value = ['rule_rollback_confirmed', 'quality_rollback_confirmed'].includes(row.code) ? '已回退' : '待处理';
    return { value, tone: statusTerms[value] };
  }
  if (row.code === 'quality_observing' || row.code === 'quality_reverting')
    return { value: '运行中', tone: statusTerms.运行中 };
  return { value: syncStates[row.state], tone: statusTone(syncStateTones, row.state) };
}
const recentTask = (tasks: string[]) => tasks.filter(task => task !== '').at(-1);
const title = computed(() =>
  view.value === 'form' ? '发布规则' : view.value === 'deployment' ? '采集器同步详情' : '规则发布记录',
);
const displayedCount = computed(() =>
  view.value === 'deployment' ? deployments.value.length : publications.value.length,
);

function startCall() {
  lastCall?.abort();
  lastCall = new AbortController();
  error.value = '';
  return lastCall;
}
async function refresh() {
  if (submitting.value) return;
  const call = startCall();
  pending.value = true;
  const path = '/rule-releases';
  const query = cursorQuery(cursors.value.at(-1) ?? '', pageSize.value);
  try {
    if (view.value === 'form') {
      const value = await session.api.request<{ items: ReplaySample[] }>('/replay/samples', { signal: call.signal });
      if (call.signal.aborted) return;
      if (
        !Array.isArray(value.items) ||
        !value.items.every(s => s && id.test(s.id) && validTime(s.expires_at) && typeof s.name === 'string')
      )
        throw new Error('重放样本目录返回异常');
      samples.value = value.items.filter(s => Date.parse(s.expires_at) > Date.now() + 31 * 60000);
    } else if (view.value === 'deployment' && selected.value) {
      const releaseID = selected.value.id;
      const value = await session.api.request<{ release: Publication; items: Deployment[]; next_cursor: string }>(
        `${path}/${encodeURIComponent(releaseID)}/deployments${query}`,
        { signal: call.signal },
      );
      if (call.signal.aborted) return;
      if (
        !validPublication(value.release) ||
        value.release.id !== releaseID ||
        !samePolicy(value.release.quality, selected.value?.quality) ||
        !Array.isArray(value.items) ||
        value.items.length > pageSize.value ||
        !value.items.every(
          row => validDeployment(row) && (!row.quality || samePolicy(row.quality.policy, value.release.quality)),
        ) ||
        (value.next_cursor !== '' && value.next_cursor !== value.items.at(-1)?.sensor_id)
      )
        throw new Error('采集器同步详情返回异常');
      selected.value = value.release;
      deployments.value = value.items;
      nextCursor.value = value.next_cursor;
    } else {
      const value = await session.api.request<{ items: Publication[]; next_cursor: string }>(path + query, {
        signal: call.signal,
      });
      if (call.signal.aborted) return;
      if (
        !Array.isArray(value.items) ||
        value.items.length > pageSize.value ||
        !value.items.every(validPublication) ||
        (value.next_cursor !== '' && value.next_cursor !== value.items.at(-1)?.id)
      )
        throw new Error('规则发布记录返回异常');
      publications.value = value.items;
      nextCursor.value = value.next_cursor;
    }
  } catch (cause) {
    if (!call.signal.aborted) error.value = cause instanceof Error ? cause.message : '发布信息读取失败';
  } finally {
    if (lastCall === call) pending.value = false;
  }
}
function show(value?: Publication) {
  selected.value = value;
  view.value = value ? 'deployment' : 'history';
  cursors.value = [''];
  deployments.value = [];
  nextCursor.value = '';
  void refresh();
}
function page(direction: 'next' | 'previous') {
  if (direction === 'next') {
    if (!nextCursor.value) return;
    cursors.value = [...cursors.value, nextCursor.value];
  } else cursors.value = cursors.value.slice(0, -1);
  void refresh();
}
async function publish() {
  if (!props.rulePackage || submitting.value || pending.value || (!uncertain.value && !canPublish.value)) return;
  const call = startCall();
  requestKey ||= crypto.randomUUID();
  submitting.value = true;
  try {
    const value = await session.api.request<Publication>('/rule-releases', {
      method: 'POST',
      headers: { 'Idempotency-Key': requestKey },
      signal: call.signal,
      body: {
        package_id: props.rulePackage.id,
        package_revision: form.revision,
        positive_sample_id: form.positive,
        negative_sample_id: form.negative,
        ...(policy.value ? { quality: policy.value } : {}),
      },
    });
    if (call.signal.aborted) return;
    if (
      !validPublication(value) ||
      value.package_id !== props.rulePackage.id ||
      value.package_revision !== form.revision ||
      !samePolicy(value.quality, policy.value)
    )
      throw new Error('提交回执未核对，请核对原提交');
    submitting.value = false;
    uncertain.value = false;
    show(value);
  } catch (cause) {
    if (call.signal.aborted) return;
    uncertain.value = !(cause instanceof ApiError) || cause.status >= 500 || cause.status === 0;
    if (!uncertain.value) requestKey = '';
    error.value = cause instanceof Error ? cause.message : '规则发布提交失败';
  } finally {
    if (lastCall === call) submitting.value = false;
  }
}
onMounted(() => void refresh());
</script>

<template>
  <a-modal
    :title="title"
    open
    :width="view === 'deployment' ? 970 : 890"
    :footer="null"
    :mask-closable="false"
    :closable="!submitting"
    :keyboard="!submitting"
    @cancel="emit('close')"
  >
    <template v-if="view === 'form' && rulePackage">
      <p class="page-description">
        将 {{ rulePackage.name }} 发布到全部启用的采集器。发布前先用两份样本验证：一份应当触发告警，一份不应触发。
      </p>
      <a-alert v-if="error" type="error" show-icon :message="error" class="section-gap" />
      <a-form :model="form" layout="vertical" :disabled="submitting || uncertain || pending" @finish="publish">
        <a-form-item label="规则修订" required
          ><a-input-number
            v-model:value="form.revision"
            :min="1"
            :max="rulePackage.revision"
            :precision="0"
            aria-label="规则修订"
        /></a-form-item>
        <a-form-item label="应触发告警的样本" required
          ><a-select
            :value="form.positive || undefined"
            @update:value="value => (form.positive = String(value ?? ''))"
            show-search
            option-filter-prop="label"
            :options="sampleOptions"
            aria-label="正样本"
            placeholder="选择包含攻击特征的样本"
        /></a-form-item>
        <a-form-item label="不应触发告警的样本" required
          ><a-select
            :value="form.negative || undefined"
            @update:value="value => (form.negative = String(value ?? ''))"
            show-search
            option-filter-prop="label"
            :options="sampleOptions"
            aria-label="反样本"
            placeholder="选择正常流量的样本"
        /></a-form-item>
        <RuleQualityFields v-model="quality" :disabled="submitting || uncertain || pending" />
      </a-form>
      <div class="publish-actions">
        <a-button type="link" :disabled="submitting || uncertain" @click="show()">查看发布记录</a-button>
        <a-button :disabled="submitting || uncertain" @click="emit('single', rulePackage.id)">单台发布与回滚</a-button>
        <a-button
          type="primary"
          :loading="submitting"
          :disabled="pending || (!uncertain && !canPublish)"
          @click="publish"
          >{{ uncertain ? '核对原提交' : '发布到全部采集器' }}</a-button
        >
      </div>
    </template>
    <template v-else>
      <div class="table-toolbar section-gap">
        <p v-if="selected" class="page-description">
          规则修订 {{ selected.package_revision }} · {{ selected.targets }} 台采集器
        </p>
        <a-space>
          <a-button v-if="view === 'deployment'" @click="show()">返回发布记录</a-button>
          <a-button :loading="pending" @click="refresh">刷新</a-button>
        </a-space>
      </div>
      <p v-if="selected?.quality" class="page-description">{{ policySummary(selected.quality) }}</p>
      <a-modal v-if="evidence?.quality" open title="质量观察与回执" :footer="null" @cancel="evidence = undefined">
        <p>{{ evidence.name }} · {{ syncCodes[evidence.code] || syncStates[evidence.state] }}</p>
        <p>{{ policySummary(evidence.quality.policy) }}</p>
        <p>{{ qualitySummary(evidence.quality) }}</p>
        <a-space>
          <RouterLink :to="{ path: '/sensors/tasks', query: { task: evidence.tasks[3] } }">发布任务</RouterLink>
          <RouterLink
            v-if="evidence.quality.rollback_task_id"
            :to="{ path: '/sensors/tasks', query: { task: evidence.quality.rollback_task_id } }"
            >回退任务</RouterLink
          >
        </a-space></a-modal
      >
      <StatePanel
        :loading="pending"
        :error="error"
        :empty="displayedCount === 0"
        description="当前没有发布记录。"
        @retry="refresh"
      >
        <ListTable
          v-if="view === 'deployment'"
          :columns="deploymentColumns"
          :data-source="deployments"
          row-key="sensor_id"
          :pagination="false"
        >
          <template #bodyCell="{ column, record }">
            <span v-if="column.key === 'domain'">{{ record.network_domain || '—' }}</span>
            <span v-else-if="column.key === 'version'" :title="versionDetail(record)">{{ versionLabel(record) }}</span>
            <StatusTag v-else-if="column.key === 'state'" v-bind="deploymentStatus(record)" />
            <span v-else-if="column.key === 'code'" :title="syncCodes[record.code]">{{
              syncCodes[record.code] ?? '—'
            }}</span>
            <button
              v-else-if="column.key === 'task' && record.quality"
              type="button"
              class="record-link"
              @click="evidence = record as Deployment"
            >
              查看证据
            </button>
            <RouterLink
              v-else-if="column.key === 'task' && recentTask(record.tasks)"
              :to="{ path: '/sensors/tasks', query: { task: recentTask(record.tasks) } }"
              >查看任务</RouterLink
            >
          </template>
        </ListTable>
        <ListTable v-else :columns="historyColumns" :data-source="publications" row-key="id" :pagination="false">
          <template #bodyCell="{ column, record }">
            <span v-if="column.key === 'created'">{{ formatTime(record.created_at) }}</span>
            <a-button v-else-if="column.key === 'open'" type="link" size="small" @click="show(record as Publication)"
              >查看</a-button
            >
          </template>
        </ListTable>
        <ListPager
          mode="cursor"
          :page="cursors.length"
          :page-size="pageSize"
          :count="displayedCount"
          :has-previous="cursors.length > 1"
          :has-next="!!nextCursor"
          :disabled="pending"
          @next="page('next')"
          @previous="page('previous')"
          @update:page-size="changePageSize"
        />
      </StatePanel>
    </template>
  </a-modal>
</template>
<style scoped>
.publish-actions {
  display: flex;
  gap: var(--related-gap);
  justify-content: flex-end;
}
.publish-actions > :first-child {
  margin-right: auto;
  padding-inline: 0;
}
</style>
