<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref, shallowRef, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { Alert, Button, Input, Modal } from 'ant-design-vue';
import { ArrowLeftOutlined, RobotOutlined } from '@ant-design/icons-vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import RefreshControl from '@starbeacon/shared/components/RefreshControl.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { formatTime } from '@starbeacon/shared/types.ts';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import { session } from '../session';
import ScreenTabs from '../components/ScreenTabs.vue';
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
const columns = [
  { title: '编排名称', key: 'name', width: 260, ellipsis: true },
  { title: '启动方式', key: 'trigger', width: 160 },
  { title: '步骤数', key: 'steps', width: 80, align: 'right' as const },
  { title: '状态', key: 'state', width: 180 },
  { title: '最近修改', key: 'updated', width: 170 },
  { title: '操作', key: 'action', width: 150, fixed: 'right' as const },
];
function publicationState(item: Playbook) {
  if (!item.published_revision) return { value: '草稿', tone: 'neutral' as const };
  return item.published_revision === item.revision
    ? { value: '已发布', tone: 'success' as const }
    : { value: '已发布，有未发布修改', tone: 'warning' as const };
}
// 正在编辑的编排记在地址中，浏览器后退回到列表。new 与 automatic 为尚未保存的新编排。
const editing = computed(() => (typeof route.query.edit === 'string' ? route.query.edit : ''));
const creating = ref(false),
  leaving = ref(false),
  ready = ref(false);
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
    if (!ready.value) open(editing.value);
    ready.value = true;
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
function open(id: string) {
  if (!id || id === selected.value) return;
  if (id === 'manual' || id === 'automatic') select(undefined, id === 'automatic');
  else if (catalog.value.some(item => item.id === id)) select(id);
  else if (id !== 'template') close();
}
function edit(id: string) {
  select(id === 'template' || id === 'manual' || id === 'automatic' ? undefined : id, id === 'automatic');
  void router.push({ query: { ...route.query, edit: id } });
}
function create(kind: 'automatic' | 'manual') {
  creating.value = false;
  edit(kind);
}
function close() {
  leaving.value = false;
  selected.value = undefined;
  definition.value = newDefinition();
  issues.value = undefined;
  failure.value = '';
  const { edit: _edit, ...query } = route.query;
  void router.push({ query });
}
function leave() {
  const blank = JSON.stringify(newDefinition(!!definition.value.automation));
  if (mine.value && dirty.value && JSON.stringify(definition.value) !== blank) leaving.value = true;
  else close();
}
watch(editing, (id, previous) => {
  if (id && !previous && ready.value) open(id);
});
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
    if (editing.value !== result.id) await router.replace({ query: { ...route.query, edit: result.id } });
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
    await router.push({ query: { ...route.query, edit: 'template' } });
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
  <template v-if="!editing">
    <ScreenTabs workspace="playbooks" label="自动化编排功能" />
    <PageHeader
      title="自动化编排"
      description="编排把研判、确认、处置和通知按顺序串起来。可以由符合条件的告警自动启动，也可以在告警详情中手动运行。"
    >
      <RefreshControl :loading="loading" :paused="busy" @refresh="load" />
      <Button type="primary" :disabled="busy" @click="creating = true">创建编排</Button>
    </PageHeader>
    <Alert
      v-if="routeAlert"
      class="section-gap"
      type="info"
      show-icon
      message="选择一条已发布的人工编排，点“运行”后核对并启动。"
    />
    <section class="panel table-panel playbook-workspace">
      <StatePanel
        :loading="loading && !catalog.length"
        :error="catalogError"
        :empty="!catalog.length"
        title="还没有编排"
        description="新建一条编排，规定告警出现后依次做什么。"
        action="创建编排"
        @retry="load"
        @action="creating = true"
      >
        <ListTable :columns="columns" :data-source="catalog" :scroll="{ x: 960 }">
          <template #bodyCell="{ column, record }">
            <button v-if="column.key === 'name'" type="button" class="record-link" @click="edit(record.id)">
              {{ record.definition.name }}
            </button>
            <template v-else-if="column.key === 'trigger'">{{
              record.definition.automation ? '告警自动触发' : '在告警中手动运行'
            }}</template>
            <template v-else-if="column.key === 'steps'">{{ record.definition.steps.length }}</template>
            <StatusTag v-else-if="column.key === 'state'" v-bind="publicationState(record)" />
            <template v-else-if="column.key === 'updated'">{{ formatTime(record.updated_at) }}</template>
            <div v-else-if="column.key === 'action'" class="table-row-actions">
              <button
                v-if="record.published_revision && !record.definition.automation"
                type="button"
                class="record-link"
                :disabled="busy"
                @click="
                  select(record.id);
                  openStart();
                "
              >
                运行
              </button>
              <button type="button" class="record-link" @click="edit(record.id)">编辑</button>
              <button
                v-if="admin && record.published_revision"
                type="button"
                class="record-link"
                :disabled="busy"
                @click="
                  select(record.id);
                  publication = 'unpublish';
                "
              >
                停用
              </button>
            </div>
          </template>
        </ListTable>
      </StatePanel>
    </section>
  </template>
  <template v-else>
    <PageHeader
      :title="saved?.definition.name || (definition.automation ? '新建自动编排' : '新建人工编排')"
      description="左侧排列步骤，右侧配置选中的步骤。保存草稿不影响正在使用的版本，发布后才生效。"
    >
      <StatusTag
        v-if="saved"
        :value="'修订 ' + saved.revision + (saved.revision === saved.published_revision ? ' · 已发布' : ' · 草稿')"
        :tone="saved.revision === saved.published_revision ? 'success' : 'neutral'"
      />
      <Button :disabled="busy" @click="leave"><ArrowLeftOutlined aria-hidden="true" /> 返回列表</Button>
      <Button v-if="!definition.automation" :disabled="busy || !mine" @click="aiOpen = true"
        ><RobotOutlined aria-hidden="true" /> AI 生成编排</Button
      >
      <Button :disabled="busy" @click="rehearsal = true">查看步骤走向</Button>
      <Button :disabled="busy || !definition.name.trim()" @click="perform(validate)">校验</Button>
      <Button :disabled="busy || !mine || !dirty || !definition.name.trim()" @click="save">保存草稿</Button>
      <Button
        v-if="saved?.published_revision && !saved.definition.automation && !dirty"
        :disabled="busy"
        @click="openStart"
        >从告警运行</Button
      >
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
    </PageHeader>
    <Alert
      v-if="failure && !startOpen && !templateOpen && !publication"
      class="section-gap"
      type="error"
      show-icon
      :message="failure"
    />
    <Alert
      v-if="issues"
      class="section-gap"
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
    <StatePanel v-if="loading && !ready" loading />
    <PlaybookEditor
      v-else
      class="playbook-workspace"
      :key="selected ?? (definition.automation ? 'automatic' : 'manual')"
      v-model="definition"
      :disabled="busy || !mine"
    />
  </template>
  <Modal v-model:open="creating" title="创建编排" :footer="null" :width="560">
    <div class="create-options">
      <button type="button" @click="create('automatic')">
        <strong>告警自动触发</strong>
        <span>出现符合条件的告警时自动启动，可限制频率和处置级别。</span>
      </button>
      <button type="button" @click="create('manual')">
        <strong>在告警中手动运行</strong>
        <span>由值班人员从告警详情启动，逐步核对和确认。</span>
      </button>
      <button
        type="button"
        @click="
          creating = false;
          failure = '';
          templateOpen = true;
        "
      >
        <strong>导入模板</strong>
        <span>粘贴从其他环境导出的编排定义。</span>
      </button>
    </div>
  </Modal>
  <Modal
    v-model:open="leaving"
    title="放弃未保存的修改？"
    ok-text="放弃修改"
    cancel-text="继续编辑"
    :width="420"
    @ok="close"
  >
    <p>当前修改还没有保存为草稿，返回列表后不会保留。</p>
  </Modal>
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
  <Modal v-if="rehearsal !== undefined" v-model:open="rehearsal" title="步骤走向" :footer="null" :width="640">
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
.create-options {
  display: grid;
  gap: var(--related-gap);
}
.create-options button {
  display: grid;
  gap: 4px;
  padding: 14px 16px;
  text-align: left;
  cursor: pointer;
  background: var(--surface);
  border: 1px solid var(--line);
  border-radius: 8px;
}
.create-options button:hover {
  background: var(--row-hover);
  border-color: var(--primary);
}
.create-options span {
  font-size: 13px;
  color: var(--muted);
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
