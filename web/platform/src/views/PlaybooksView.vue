<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref, shallowRef, watch } from 'vue';
import { RouterLink, useRoute, useRouter } from 'vue-router';
import { Alert, Button, Input, Modal, Select } from 'ant-design-vue';
import { PlusOutlined, RobotOutlined } from '@ant-design/icons-vue';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import { session } from '../session';
import CopilotAnalysis from '../features/copilot/CopilotAnalysis.vue';
import type { DraftStep } from '../features/analysis/analysis';
import PlaybookEditor from '../features/playbooks/PlaybookEditor.vue';
import {
  adoptDraft,
  errorText,
  isDigest,
  issueNames,
  newDefinition,
  request,
  stepNames,
  verdictNames,
  type AlertIdentity,
  type Page,
  type Playbook,
  type PlaybookIssue,
  type PlaybookRun,
} from '../features/playbooks/playbooks';

const route = useRoute(),
  router = useRouter(),
  feedback = useFeedback();
const catalog = shallowRef<Playbook[]>([]);
const selected = ref<string>();
const definition = ref(newDefinition());
const issues = shallowRef<PlaybookIssue[]>();
const busy = ref(false),
  loading = ref(false),
  failure = ref(''),
  catalogError = ref('');
const aiOpen = ref<boolean>(),
  rehearsal = ref<boolean>(),
  templateOpen = ref<boolean>(),
  publication = ref<'publish' | 'unpublish' | null>(),
  startOpen = ref<boolean>();
const templateText = ref('');
const source = ref<AlertIdentity>({ event_id: '', raw_sha256: '' });
let read: AbortController | undefined;
let mutation: AbortController | undefined;
let saveAttempt: { stamp: string; key: string } | undefined;
let startAttempt: { stamp: string; key: string } | undefined;
const saved = computed(() => catalog.value.find(item => item.id === selected.value));
const dirty = computed(
  () => !saved.value || JSON.stringify(saved.value.definition) !== JSON.stringify(definition.value),
);
const mine = computed(() => !saved.value || saved.value.owner_id === session.current.value?.id);
const admin = computed(() => session.current.value?.role === 'admin');
const options = computed(() =>
  catalog.value.map(item => ({
    value: item.id,
    label: item.definition.name + (item.published_revision ? ' · 已发布 ' + item.published_revision : ' · 草稿'),
  })),
);
const routeAlert = computed(() =>
  isDigest(route.query.event_id) && isDigest(route.query.sha256)
    ? { event_id: route.query.event_id, raw_sha256: route.query.sha256 }
    : undefined,
);
const sourceValid = computed(() => isDigest(source.value.event_id) && isDigest(source.value.raw_sha256));

async function load() {
  read?.abort();
  const control = new AbortController();
  read = control;
  loading.value = true;
  catalogError.value = '';
  try {
    const page = await session.api.request<Page<Playbook>>('/playbooks?limit=100', { signal: control.signal });
    if (control.signal.aborted) return;
    catalog.value = page.items ?? [];
    if (!selected.value && catalog.value[0] && !definition.value.name.trim()) select(catalog.value[0].id);
  } catch (cause) {
    if (!control.signal.aborted) catalogError.value = errorText(cause);
  } finally {
    if (read === control) loading.value = false;
  }
}
function select(id?: string, automatic = false) {
  const item = catalog.value.find(row => row.id === id);
  selected.value = item?.id;
  definition.value = item ? structuredClone(item.definition) : newDefinition(automatic);
  issues.value = undefined;
  failure.value = '';
}
watch(
  definition,
  () => {
    issues.value = undefined;
  },
  { deep: true, flush: 'sync' },
);
async function perform(fn: (signal: AbortSignal) => Promise<unknown>) {
  if (busy.value) return;
  const control = new AbortController();
  mutation = control;
  busy.value = true;
  failure.value = '';
  try {
    await fn(control.signal);
  } catch (cause) {
    if (!control.signal.aborted) failure.value = errorText(cause);
  } finally {
    if (mutation === control) busy.value = false;
  }
}
async function validate(signal: AbortSignal) {
  const result = await request<{ issues: PlaybookIssue[] }>(
    '/playbooks/validate',
    'POST',
    definition.value,
    undefined,
    signal,
  );
  if (!signal.aborted) issues.value = result.issues;
  return result.issues.length === 0;
}
function update(item: Playbook) {
  catalog.value = [...catalog.value.filter(row => row.id !== item.id), item].sort((a, b) => a.id.localeCompare(b.id));
  select(item.id);
}
function save() {
  void perform(async signal => {
    await validate(signal);
    if (signal.aborted) return;
    const existing = saved.value;
    const input = { expected_revision: existing?.revision ?? 0, definition: definition.value };
    const stamp = (existing?.id ?? '') + JSON.stringify(input);
    if (saveAttempt?.stamp !== stamp) saveAttempt = { stamp, key: crypto.randomUUID() };
    const result = await request<Playbook>(
      existing ? '/playbooks/' + existing.id : '/playbooks',
      existing ? 'PUT' : 'POST',
      input,
      saveAttempt.key,
      signal,
    );
    if (signal.aborted) return;
    const validation = issues.value;
    update(result);
    issues.value = validation;
    saveAttempt = undefined;
    feedback.success('草稿已保存');
  });
}
function changePublication() {
  const item = saved.value;
  const action = publication.value;
  if (!item || !action || !admin.value) return;
  const unpublish = action === 'unpublish';
  const revision = unpublish ? item.published_revision : item.revision;
  const digest = unpublish ? item.published_sha256 : item.sha256;
  if (!revision || !digest || (!unpublish && dirty.value)) return;
  void perform(async signal => {
    if (!unpublish && (!(await validate(signal)) || signal.aborted)) {
      publication.value = null;
      return;
    }
    const result = await request<Playbook>(
      '/playbooks/' + item.id + '/' + action,
      'POST',
      { revision, sha256: digest },
      undefined,
      signal,
    );
    if (signal.aborted) return;
    catalog.value = catalog.value.map(row => (row.id === result.id ? result : row));
    publication.value = null;
    feedback.success(unpublish ? '编排已停用' : '编排修订已发布');
  });
}
function importTemplate() {
  void perform(async signal => {
    let candidate: unknown;
    try {
      candidate = JSON.parse(templateText.value);
    } catch {
      throw new Error('模板不是有效的 JSON。');
    }
    const result = await request<{ issues: PlaybookIssue[] }>(
      '/playbooks/validate',
      'POST',
      candidate,
      undefined,
      signal,
    );
    if (signal.aborted) return;
    selected.value = undefined;
    definition.value = candidate as typeof definition.value;
    issues.value = result.issues;
    templateOpen.value = false;
    templateText.value = '';
    feedback.success('模板已载入草稿');
  });
}
function importSteps(steps: DraftStep[]) {
  definition.value.steps = adoptDraft(steps);
  aiOpen.value = false;
}
function openStart() {
  source.value = routeAlert.value ? { ...routeAlert.value } : { event_id: '', raw_sha256: '' };
  failure.value = '';
  startOpen.value = true;
}
function start() {
  const item = saved.value;
  if (!item?.published_revision || item.definition.automation || !item.published_sha256 || !sourceValid.value) return;
  void perform(async signal => {
    const input = { ...source.value, revision: item.published_revision, sha256: item.published_sha256 };
    const stamp = item.id + JSON.stringify(input);
    if (startAttempt?.stamp !== stamp) startAttempt = { stamp, key: crypto.randomUUID() };
    const result = await request<PlaybookRun>(
      '/playbooks/' + item.id + '/runs',
      'POST',
      input,
      startAttempt.key,
      signal,
    );
    if (signal.aborted) return;
    startAttempt = undefined;
    startOpen.value = false;
    await router.push({ path: '/response/playbook-runs', query: { run: result.id } });
  });
}
onMounted(load);
onScopeDispose(() => {
  read?.abort();
  mutation?.abort();
});
</script>

<template>
  <PageHeader class="playbook-workspace" title="自动化编排" description="按告警条件自动启动，或从指定告警逐步运行。">
    <RouterLink to="/response/playbook-runs">运行记录</RouterLink>
    <Button :disabled="busy" @click="select(undefined, true)"><PlusOutlined aria-hidden="true" /> 新建自动编排</Button>
    <Button :disabled="busy" @click="select()">新建人工编排</Button>
    <Button
      :disabled="busy"
      @click="
        templateOpen = true;
        failure = '';
      "
      >导入模板</Button
    >
  </PageHeader>
  <div class="playbook-toolbar">
    <Select
      aria-label="选择编排"
      :value="selected"
      :options="options"
      placeholder="选择已保存的编排"
      :loading="loading"
      :disabled="busy"
      @update:value="v => select(String(v))"
    />
    <StatusTag
      v-if="saved"
      :value="'修订 ' + saved.revision + (saved.revision === saved.published_revision ? ' · 已发布' : ' · 草稿')"
      :tone="saved.revision === saved.published_revision ? 'success' : 'neutral'"
    />
    <Button v-if="!definition.automation" :disabled="busy || !mine" @click="aiOpen = true"
      ><RobotOutlined aria-hidden="true" /> AI 生成编排</Button
    >
    <Button :disabled="busy" @click="rehearsal = true">预览出口</Button>
    <Button :disabled="busy || !definition.name.trim()" @click="perform(validate)">校验</Button>
    <Button :disabled="busy || !mine || !dirty || !definition.name.trim()" @click="save">保存草稿</Button>
    <Button
      v-if="admin"
      type="primary"
      :disabled="busy || !saved || dirty || saved.published_revision === saved.revision"
      @click="
        publication = 'publish';
        failure = '';
      "
      >发布修订</Button
    >
    <Button
      v-if="admin && saved?.published_revision"
      :disabled="busy"
      @click="
        publication = 'unpublish';
        failure = '';
      "
      >停用编排</Button
    >
    <Button
      v-if="saved?.published_revision && !saved.definition.automation"
      :type="routeAlert ? 'primary' : 'default'"
      :disabled="busy"
      @click="openStart"
      >从告警运行</Button
    >
  </div>
  <Alert v-if="routeAlert" type="info" show-icon message="已带入原告警。选择已发布的编排后可核对并启动。" />
  <Alert v-if="catalogError" type="error" show-icon :message="catalogError">
    <template #action><Button size="small" @click="load">重试</Button></template>
  </Alert>
  <Alert v-if="failure && !startOpen && !templateOpen && !publication" type="error" show-icon :message="failure" />
  <Alert
    v-if="issues"
    :type="issues.length ? 'warning' : 'success'"
    show-icon
    :message="issues.length ? '发布前需要核对这些步骤' : '编排校验通过'"
  >
    <template v-if="issues.length" #description>
      <ul class="issues">
        <li v-for="item in issues" :key="item.step + item.code">
          第 {{ item.step + 1 }} 步 {{ issueNames[item.code] ?? '步骤配置待核对。' }}
        </li>
      </ul>
    </template>
  </Alert>
  <PlaybookEditor
    :key="selected ?? (definition.automation ? 'automatic' : 'manual')"
    v-model="definition"
    :disabled="busy || !mine"
  />
  <Modal
    v-if="aiOpen !== undefined"
    v-model:open="aiOpen"
    title="AI 生成编排"
    :footer="null"
    :width="680"
    destroy-on-close
  >
    <CopilotAnalysis v-if="aiOpen" draft adoptable context="自动化编排" @adopt="importSteps" />
  </Modal>
  <Modal v-if="rehearsal !== undefined" v-model:open="rehearsal" title="步骤出口" :footer="null" :width="640">
    <ol class="rehearsal">
      <li v-for="(step, index) in definition.steps" :key="index">
        <strong>{{ step.name || stepNames[step.kind] }}</strong>
        <p v-if="step.description" class="muted">{{ step.description }}</p>
        <ul v-if="step.flow && step.kind !== 'end'">
          <li>下一步 {{ step.flow.next || '未配置' }}</li>
          <li v-if="step.flow.otherwise">不满足时 {{ step.flow.otherwise }}</li>
          <li v-for="item in step.flow.verdict_routes" :key="item.verdict">
            {{ verdictNames[item.verdict] }} {{ item.next }}
          </li>
          <li v-if="step.flow.on_failure">失败后 {{ step.flow.on_failure }}</li>
          <li v-if="step.flow.on_timeout">超时后 {{ step.flow.on_timeout }}</li>
        </ul>
      </li>
    </ol>
  </Modal>
  <Modal
    v-if="templateOpen !== undefined"
    v-model:open="templateOpen"
    title="导入编排模板"
    ok-text="载入草稿"
    cancel-text="取消"
    :confirm-loading="busy"
    :ok-button-props="{ disabled: !templateText.trim() }"
    :closable="!busy"
    :mask-closable="!busy"
    @ok="importTemplate"
  >
    <div class="start-form">
      <label for="playbook-template">编排定义 JSON</label>
      <Input.TextArea
        id="playbook-template"
        v-model:value="templateText"
        :rows="10"
        :maxlength="32768"
        :disabled="busy"
      />
      <Alert v-if="failure" type="error" show-icon :message="failure" />
    </div>
  </Modal>
  <Modal
    v-if="publication !== undefined"
    :open="!!publication"
    wrap-class-name="playbook-publication"
    :title="publication === 'unpublish' ? '停用编排' : '发布编排修订'"
    :ok-text="publication === 'unpublish' ? '停用编排' : '发布修订'"
    cancel-text="取消"
    :confirm-loading="busy"
    :closable="!busy"
    :mask-closable="!busy"
    @ok="changePublication"
    @cancel="!busy && (publication = null)"
  >
    <p>
      {{ saved?.definition.name }} · 修订
      {{ publication === 'unpublish' ? saved?.published_revision : saved?.revision }}
    </p>
    <p v-if="publication === 'unpublish' && saved?.definition.automation">
      停用后停止接收触发，现有运行会核对已执行动作和补偿结果。
    </p>
    <p v-else-if="saved?.definition.automation">发布后，符合条件的新告警会自动启动此修订。</p>
    <Alert v-if="failure" type="error" show-icon :message="failure" />
  </Modal>
  <Modal
    v-if="startOpen !== undefined"
    v-model:open="startOpen"
    title="从告警运行"
    ok-text="启动编排"
    cancel-text="取消"
    :confirm-loading="busy"
    :ok-button-props="{ disabled: !sourceValid }"
    :closable="!busy"
    :mask-closable="!busy"
    @ok="start"
  >
    <div class="start-form">
      <p>{{ saved?.definition.name }} · 已发布修订 {{ saved?.published_revision }}</p>
      <label for="playbook-event">告警标识</label>
      <Input id="playbook-event" v-model:value="source.event_id" :maxlength="64" :disabled="busy" />
      <label for="playbook-sha">告警原文摘要</label>
      <Input id="playbook-sha" v-model:value="source.raw_sha256" :maxlength="64" :disabled="busy" />
      <Alert v-if="failure" type="error" show-icon :message="failure" />
    </div>
  </Modal>
</template>

<style scoped>
@media (min-width: 1024px) {
  :global(body:has(.playbook-workspace)),
  :global(.app-shell:has(.playbook-workspace)) {
    min-width: 0;
  }
}
.playbook-toolbar {
  display: flex;
  align-items: center;
  gap: var(--related-gap);
  flex-wrap: wrap;
  margin-bottom: var(--section-gap);
}
.playbook-toolbar :deep(.ant-select) {
  min-width: 220px;
}
.start-form {
  display: grid;
  gap: var(--related-gap);
}
.issues,
.rehearsal p {
  margin-block: 0;
}
.rehearsal li + li {
  margin-top: var(--related-gap);
}
</style>
