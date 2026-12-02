<script setup lang="ts">
import { computed, onMounted, onScopeDispose, reactive, ref, shallowRef } from 'vue';
import { InputNumber as AInputNumber, Modal as AModal, Select as ASelect } from 'ant-design-vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { tablePagination } from '@starbeacon/shared/pagination.ts';
import { formatTime, type RulePackage } from '@starbeacon/shared/types.ts';
import { session } from '../../session';

type ScopeKind = 'organization' | 'network_domain' | 'asset_group';
interface Exception {
  sid: number;
  kind: 'suppress' | 'threshold';
  track: string;
  ranges?: string[];
  scope?: { kind: ScopeKind; id: string; networks?: Record<string, string[]> };
  mode?: string;
  count?: number;
  seconds?: number;
  reason: string;
  expires_at: string;
}
interface Draft {
  revision: number;
  policy: { author: string; registered_at: string; entries: Exception[] };
  compiled: string;
  next_expiry?: string;
  domains?: { network_domain: string; range_count: number; compiled: string }[];
}
const props = defineProps<{ rulePackage: RulePackage }>();
const emit = defineEmits<{ close: []; saved: [] }>();
const result = shallowRef<Draft>(),
  rows = shallowRef<Exception[]>([]);
const loading = ref(false),
  saved = ref(false),
  changed = ref(false),
  error = ref('');
const editing = ref<number>();
const previewDomain = ref('');
const controller = new AbortController();
onScopeDispose(() => controller.abort());

const form = reactive({
  sid: 0,
  kind: 'suppress' as Exception['kind'],
  track: 'by_src',
  ranges: '',
  scopeKind: 'cidr' as ScopeKind | 'cidr',
  scopeID: '',
  mode: 'limit',
  count: 1,
  seconds: 60,
  reason: '',
  expiry: '',
});
const kinds = { suppress: '告警抑制', threshold: '告警阈值' };
const scopes = { cidr: '地址网段', organization: '组织', network_domain: '网络域', asset_group: '资产组' };
const tracks = { by_src: '按源地址', by_dst: '按目的地址', by_rule: '按规则', by_both: '按地址对', by_flow: '按流' };
const modes = [
  { value: 'limit', label: '每周期保留前 N 条' },
  { value: 'threshold', label: '每 N 次产生一条' },
  { value: 'both', label: '每周期达到 N 次时产生一条' },
];
const trackOptions = computed(() =>
  Object.entries(tracks)
    .filter(([key]) => form.kind === 'threshold' || key === 'by_src' || key === 'by_dst')
    .map(([value, label]) => ({ value, label })),
);
const domainOptions = computed(() =>
  (result.value?.domains ?? []).map(row => ({
    value: row.network_domain,
    label: `${row.network_domain} · ${row.range_count} 条地址`,
  })),
);
const domainCompiled = computed(
  () => result.value?.domains?.find(row => row.network_domain === previewDomain.value)?.compiled ?? '',
);
const columns = [
  { title: '规则 SID', dataIndex: 'sid', width: 100, className: 'technical' },
  { title: '例外类型', key: 'kind', width: 105 },
  { title: '匹配范围', key: 'scope', width: 165, ellipsis: true },
  { title: '有效至', key: 'expiry', width: 155 },
  { title: '备注', dataIndex: 'reason', ellipsis: true },
  { title: '操作', key: 'actions', width: 115 },
];
const path = `/rule-packages/${encodeURIComponent(props.rulePackage.id)}/exceptions`;
async function task(fn: () => Promise<void>) {
  if (loading.value) return;
  loading.value = true;
  error.value = '';
  try {
    await fn();
  } catch (cause) {
    if (!controller.signal.aborted) error.value = cause instanceof Error ? cause.message : '规则例外读取失败';
  } finally {
    if (!controller.signal.aborted) loading.value = false;
  }
}
function accept(draft: Draft) {
  result.value = draft;
  rows.value = draft.policy.entries;
  previewDomain.value = draft.domains?.[0]?.network_domain ?? '';
  changed.value = false;
}
function reload() {
  return task(async () => accept(await session.api.request<Draft>(path, { signal: controller.signal })));
}
onMounted(() => void reload());

function edit(sid = 0) {
  const prior = rows.value.find(row => row.sid === sid);
  const expiry = prior ? new Date(prior.expires_at) : new Date(Date.now() + 3600000);
  const local = new Date(expiry.getTime() - expiry.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
  Object.assign(form, {
    sid,
    kind: prior?.kind ?? 'suppress',
    track: prior?.track ?? 'by_src',
    ranges:
      (prior?.scope?.kind === 'network_domain' ? prior.scope.networks?.[prior.scope.id] : prior?.ranges)?.join('\n') ??
      '',
    scopeKind: prior?.scope?.kind ?? 'cidr',
    scopeID: prior?.scope?.id ?? '',
    mode: prior?.mode ?? 'limit',
    count: prior?.count ?? 1,
    seconds: prior?.seconds ?? 60,
    reason: prior?.reason ?? '',
    expiry: local,
  });
  editing.value = sid;
  error.value = '';
  saved.value = false;
}
function applyEdit() {
  const expires = Date.parse(form.expiry);
  if (
    !Number.isInteger(form.sid) ||
    form.sid < 1 ||
    rows.value.some(row => row.sid === form.sid && row.sid !== editing.value) ||
    !form.reason.trim() ||
    !Number.isFinite(expires) ||
    expires <= Date.now()
  ) {
    error.value = '请输入唯一的规则 SID、原因及将来的有效期限';
    return;
  }
  const rule: Exception = {
    sid: form.sid,
    kind: form.kind,
    track: form.track,
    reason: form.reason.trim(),
    expires_at: new Date(expires).toISOString(),
  };
  if (form.kind === 'suppress') {
    const ranges = form.ranges
      .split(/[\n,，]/)
      .map(value => value.trim())
      .filter(Boolean);
    if (form.scopeKind === 'cidr' && !ranges.length) {
      error.value = '请输入至少一条地址网段';
      return;
    }
    if (form.scopeKind !== 'cidr') {
      if (!form.scopeID.trim()) {
        error.value = `请填写${scopes[form.scopeKind]}${form.scopeKind === 'network_domain' ? '名称' : '编号'}`;
        return;
      }
      rule.scope = { kind: form.scopeKind, id: form.scopeID.trim() };
    }
    if (ranges.length && (form.scopeKind === 'cidr' || form.scopeKind === 'network_domain')) rule.ranges = ranges;
  } else {
    Object.assign(rule, { mode: form.mode, count: form.count, seconds: form.seconds });
  }
  rows.value = [...rows.value.filter(row => row.sid !== editing.value), rule];
  editing.value = undefined;
  changed.value = true;
  error.value = '';
}
function remove(sid: number) {
  rows.value = rows.value.filter(row => row.sid !== sid);
  changed.value = true;
  saved.value = false;
}
function save() {
  if (!result.value || editing.value !== undefined || !changed.value) return;
  void task(async () => {
    accept(
      await session.api.request<Draft>(path, {
        method: 'POST',
        body: {
          expected_revision: result.value!.revision,
          entries: rows.value.map(row => {
            if (!row.scope) return row;
            const { kind, id, networks } = row.scope;
            return {
              ...row,
              scope: { kind, id },
              ranges: kind === 'network_domain' ? (row.ranges ?? networks?.[id]) : undefined,
            };
          }),
        },
        signal: controller.signal,
      }),
    );
    saved.value = true;
    emit('saved');
  });
}
</script>

<template>
  <a-modal
    title="规则告警例外"
    :open="true"
    :width="930"
    :footer="null"
    :mask-closable="false"
    :closable="!loading"
    :keyboard="!loading"
    @cancel="emit('close')"
  >
    <p class="page-description">{{ rulePackage.name }} · 修订 {{ result?.revision ?? rulePackage.revision }}</p>
    <a-alert v-if="error && result" type="error" :message="error" show-icon class="section-gap" />
    <a-alert
      v-if="saved"
      type="success"
      message="候选修订已保存，请完成装载检查、样本重放和发布"
      show-icon
      class="section-gap"
    />
    <StatePanel :loading="loading && !result" :error="!result ? error : ''" @retry="reload">
      <template v-if="result">
        <a-space class="section-gap">
          <a-button :disabled="loading || editing !== undefined || rows.length >= 64" @click="edit()"
            >添加例外</a-button
          >
          <a-button type="primary" :disabled="editing !== undefined || !changed" :loading="loading" @click="save"
            >保存候选修订</a-button
          >
        </a-space>
        <a-form
          v-if="editing !== undefined"
          layout="vertical"
          :model="form"
          class="exception-form section-gap"
          @finish="applyEdit"
        >
          <a-form-item label="规则 SID" required
            ><a-input-number
              :value="form.sid"
              :min="1"
              :max="4294967295"
              aria-label="规则 SID"
              @update:value="form.sid = Number($event ?? 0)"
          /></a-form-item>
          <a-form-item label="例外类型"
            ><a-select
              v-model:value="form.kind"
              :options="Object.entries(kinds).map(([value, label]) => ({ value, label }))"
              aria-label="例外类型"
              @change="form.track = 'by_src'"
          /></a-form-item>
          <a-form-item label="匹配维度"
            ><a-select v-model:value="form.track" :options="trackOptions" aria-label="匹配维度"
          /></a-form-item>
          <template v-if="form.kind === 'suppress'">
            <a-form-item label="范围类型"
              ><a-select
                v-model:value="form.scopeKind"
                :options="Object.entries(scopes).map(([value, label]) => ({ value, label }))"
                aria-label="范围类型"
            /></a-form-item>
            <a-form-item
              v-if="form.scopeKind !== 'cidr'"
              :label="scopes[form.scopeKind] + (form.scopeKind === 'network_domain' ? '名称' : '编号')"
              required
            >
              <a-input
                v-model:value="form.scopeID"
                :maxlength="form.scopeKind === 'network_domain' ? 512 : 64"
                :aria-label="scopes[form.scopeKind]"
              />
            </a-form-item>
            <a-form-item
              v-if="form.scopeKind === 'cidr' || form.scopeKind === 'network_domain'"
              label="匹配网段"
              :required="form.scopeKind === 'cidr'"
            >
              <a-textarea
                v-model:value="form.ranges"
                :rows="2"
                :placeholder="form.scopeKind === 'cidr' ? '每行填写一个 CIDR' : '留空时使用本域已登记资产地址'"
                aria-label="匹配网段"
              />
            </a-form-item>
          </template>
          <template v-else>
            <a-form-item label="阈值模式"
              ><a-select v-model:value="form.mode" :options="modes" aria-label="阈值模式"
            /></a-form-item>
            <a-form-item label="次数"
              ><a-input-number
                :value="form.count"
                :min="1"
                :max="1000000"
                aria-label="次数"
                @update:value="form.count = Number($event ?? 0)"
            /></a-form-item>
            <a-form-item label="周期（秒）"
              ><a-input-number
                :value="form.seconds"
                :min="1"
                :max="86400"
                aria-label="周期"
                @update:value="form.seconds = Number($event ?? 0)"
            /></a-form-item>
          </template>
          <a-form-item label="有效至" required
            ><input v-model="form.expiry" type="datetime-local" aria-label="有效至"
          /></a-form-item>
          <a-form-item label="设置原因" required
            ><a-input v-model:value="form.reason" :maxlength="160" aria-label="设置原因"
          /></a-form-item>
          <a-space
            ><a-button @click="editing = undefined">取消编辑</a-button
            ><a-button html-type="submit" type="primary">应用</a-button></a-space
          >
        </a-form>
        <ListTable :columns="columns" :data-source="rows" row-key="sid" :pagination="tablePagination()">
          <template #bodyCell="{ column, record }">
            <span v-if="column.key === 'kind'">{{ kinds[record.kind as keyof typeof kinds] }}</span>
            <span v-else-if="column.key === 'scope'" :title="record.scope?.id || record.ranges?.join('、')">{{
              record.scope
                ? `${scopes[record.scope.kind as ScopeKind]} · ${record.scope.id}`
                : record.ranges?.join('、') || tracks[record.track as keyof typeof tracks]
            }}</span>
            <span v-else-if="column.key === 'expiry'">{{ formatTime(record.expires_at) }}</span>
            <a-space v-else-if="column.key === 'actions'"
              ><a-button type="link" size="small" :disabled="loading || editing !== undefined" @click="edit(record.sid)"
                >编辑</a-button
              ><a-button
                type="link"
                size="small"
                :disabled="loading || editing !== undefined"
                @click="remove(record.sid)"
                >移除</a-button
              ></a-space
            >
          </template>
          <template #emptyText>暂无告警例外</template>
        </ListTable>
        <details v-if="result.compiled && !changed" class="section-gap">
          <summary>查看共有例外的编译结果</summary>
          <pre class="raw-data technical">{{ result.compiled }}</pre>
        </details>
        <details v-if="domainOptions.length && !changed" class="section-gap">
          <summary>查看各网络域的编译结果</summary>
          <a-select
            v-model:value="previewDomain"
            :options="domainOptions"
            aria-label="预览网络域"
            class="section-gap"
          />
          <pre class="raw-data technical">{{ domainCompiled }}</pre>
        </details>
      </template>
    </StatePanel>
  </a-modal>
</template>

<style scoped>
.exception-form {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  column-gap: var(--field-gap);
}
</style>
