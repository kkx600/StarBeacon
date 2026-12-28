<script setup lang="ts">
import RefreshControl from '@starbeacon/shared/components/RefreshControl.vue';
import { usePageTitle } from '@starbeacon/shared/utils/usePageTitle.ts';
const pageTitle = usePageTitle('规则管理');
import { useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import { computed, onMounted, onScopeDispose, reactive, shallowRef, watch } from 'vue';
import { Modal as AModal, Select as ASelect } from 'ant-design-vue';
import type { RulePackage, Sensor } from '@starbeacon/shared/types.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import { tablePagination } from '@starbeacon/shared/pagination.ts';
import ReplayWorkspace from '@starbeacon/shared/components/ReplayWorkspace.vue';
import RuleEditorField from '@starbeacon/shared/components/RuleEditorField.vue';
import WorkspaceTabs from '@starbeacon/shared/components/WorkspaceTabs.vue';
import { useWorkspaceView } from '@starbeacon/shared/utils/useWorkspaceView.ts';
import { inspectRules, RULE_LIMIT } from '@starbeacon/shared/utils/ruleSyntax.ts';
import { session } from '../../session';
import { readSensorDirectory } from '@starbeacon/shared/sensors.ts';
import RuleReleaseDialog from './RuleReleaseDialog.vue';
import { useRuleRelease } from './useRuleRelease';
import RuleGenerationWorkspace from './RuleGenerationWorkspace.vue';
import ApplicationRulesWorkspace from '../applications/ApplicationRulesWorkspace.vue';
import RuleSyncWorkspace from './RuleSyncWorkspace.vue';
import RuleRolloutsWorkspace from './RuleRolloutsWorkspace.vue';
import RuleWorkspaceNavigation from './RuleWorkspaceNavigation.vue';
import RuleSourcesDialog from './RuleSourcesDialog.vue';
import RuleExceptionsDialog from './RuleExceptionsDialog.vue';
import RuleEntriesDialog from './RuleEntriesDialog.vue';
import RulePublicationsDialog from './RulePublicationsDialog.vue';
import { importSummary, maxRuleFileBytes, type RuleImportResult } from './ruleImport';
import { formatNumber, formatQuantity } from '@starbeacon/shared/utils/format.ts';
import { useRoute, useRouter } from 'vue-router';
const message = useFeedback();
const release = useRuleRelease();
const { view, change } = useWorkspaceView(
  session.current.value?.role === 'admin'
    ? ['packages', 'samples', 'tasks', 'generation', 'applications', 'sync']
    : ['packages', 'applications'],
);
const canEdit = computed(() => session.current.value?.role === 'admin');
const route = useRoute(),
  router = useRouter();
const syncMode = computed(() => (typeof route.meta.syncMode === 'string' ? route.meta.syncMode : 'plans'));
function changeSyncMode(key: string) {
  const path = (route.meta.modePaths as Record<string, string> | undefined)?.[key];
  if (path) void router.push({ path, query: route.query, hash: route.hash });
}
const views = [
  { key: 'packages', label: '规则包' },
  { key: 'samples', label: '重放样本' },
  { key: 'tasks', label: '重放任务' },
  { key: 'generation', label: 'AI 规则生成' },
  { key: 'applications', label: '应用识别规则' },
  { key: 'sync', label: '规则自动同步' },
];
const notices: Partial<Record<string, string>> = {
  packages: '旁路规则包支持 alert 检测规则。发布前须完成原生装载检查、样本回放和完整包验收。',
  samples: '支持 PCAP / PCAPNG（100 MiB）和 HTTP Raw（2 MiB）。样本默认保留 180 天，重放仅在隔离环境离线执行。',
  tasks: '查看探针的离线重放执行回执。',
  generation: '根据自然语言与离线样本生成 alert 检测规则候选。原生语法、误报率和检测结论需独立验证。',
  applications:
    '编辑或停用后，通过签名任务部署到指定探针。最多支持 128 条规则，历史修订默认保留 180 天，当前配置持续保留。',
  sync: '平台持续核对获批的固定修订，再由采集器执行。已下发的任务须独立核对结果。',
  rollouts: '每个目标独立验证。前一批心跳与观察窗口核对通过后启用下一批，回滚需单独发起。',
};
const items = shallowRef<RulePackage[]>([]),
  pending = shallowRef(true),
  error = shallowRef(''),
  saving = shallowRef(false),
  sourcesOpen = shallowRef(false),
  exceptionPackage = shallowRef<RulePackage>(),
  viewing = shallowRef<RulePackage>(),
  probes = shallowRef<Sensor[]>([]),
  publishing = shallowRef<RulePackage | true>(),
  editor = shallowRef(false),
  editing = shallowRef(false),
  formError = shallowRef('');
const form = reactive({ id: '', name: '', text: '', expected_revision: 0 });
// 超过在线编辑上限的规则包只展示开头部分，新修订通过规则文件导入。
const large = shallowRef<RulePackage>(),
  file = shallowRef<File>(),
  fileInput = shallowRef<HTMLInputElement>();
function chooseFile(event: Event) {
  const input = event.target as HTMLInputElement;
  const chosen = input.files?.[0];
  input.value = '';
  if (!chosen) return;
  formError.value = '';
  if (!/\.(rules|tar\.gz|tgz)$/i.test(chosen.name) || !chosen.size || chosen.size > maxRuleFileBytes) {
    formError.value = '请选择不超过 64 MiB 的 .rules 或 .tar.gz 规则文件';
    return;
  }
  file.value = chosen;
  if (!form.name.trim()) form.name = chosen.name.replace(/\.(rules|tar\.gz|tgz)$/i, '').slice(0, 128);
}
let controller: AbortController | undefined,
  actionController: AbortController | undefined,
  checkController: AbortController | undefined,
  stopped = false;
async function refresh() {
  // 规则正文只对管理员开放，其他角色在本工作区只查看应用识别规则和关联规则。
  if (stopped || session.current.value?.role !== 'admin') return;
  controller?.abort();
  const current = new AbortController();
  controller = current;
  pending.value = true;
  error.value = '';
  try {
    const result = await session.api.request<{ items: RulePackage[] }>('/rule-packages', { signal: current.signal });
    if (current.signal.aborted) return;
    items.value = result.items;
    // 装载情况来自探针心跳，读取失败时规则包仍可管理。
    readSensorDirectory(session.api, current.signal)
      .then(value => (probes.value = value))
      .catch(() => (current.signal.aborted ? undefined : (probes.value = [])));
  } catch (e) {
    if (!current.signal.aborted) error.value = e instanceof Error ? e.message : '规则包读取失败';
  } finally {
    if (controller === current) pending.value = false;
  }
}
function publish(id: string) {
  publishing.value = undefined;
  const value = items.value.find(item => item.id === id);
  if (value) void release.open(value);
}
async function edit(id?: string) {
  if (saving.value || stopped) return;
  formError.value = '';
  large.value = undefined;
  file.value = undefined;
  editing.value = !!id;
  if (!id) {
    Object.assign(form, {
      id: 'pkg_' + crypto.randomUUID().replaceAll('-', ''),
      name: '',
      text: '',
      expected_revision: 0,
    });
    editor.value = true;
    return;
  }
  const target = items.value.find(item => item.id === id);
  if (!target) return;
  saving.value = true;
  const current = new AbortController();
  actionController = current;
  try {
    const result = await session.api.request<RulePackage>(
      `/rule-packages/${encodeURIComponent(id)}/${target.revision}`,
      { signal: current.signal },
    );
    if (current.signal.aborted) return;
    Object.assign(form, {
      id: result.id,
      name: result.name,
      text: result.text ?? '',
      expected_revision: result.revision,
    });
    if (!result.text && result.preview) large.value = result;
    editor.value = true;
  } catch (e) {
    if (!current.signal.aborted) message.error(e instanceof Error ? e.message : '读取失败');
  } finally {
    if (!stopped) saving.value = false;
  }
}
async function save() {
  if (!canEdit.value || saving.value || stopped) return;
  if (file.value) return importFile(file.value);
  if (large.value) {
    formError.value = '该规则包超过在线编辑上限，请选择规则文件导入新修订';
    return;
  }
  if (!form.name.trim() || !form.text.trim()) {
    formError.value = '请填写规则包名称和规则文本';
    return;
  }
  if (new TextEncoder().encode(form.text).length > RULE_LIMIT) {
    formError.value = '在线编辑最多 900 KiB，更大的规则包请从文件导入';
    return;
  }
  const problems = inspectRules(form.text);
  if (problems.length) {
    formError.value = `第 ${problems[0]!.line} 行：${problems[0]!.message}`;
    return;
  }
  saving.value = true;
  formError.value = '';
  const current = new AbortController();
  actionController = current;
  try {
    await session.api.request('/rule-packages', {
      method: 'POST',
      body: { ...form, name: form.name.trim() },
      signal: current.signal,
    });
    if (current.signal.aborted) return;
    editor.value = false;
    message.success('规则包已保存，请完成装载检查与样本回放');
    await refresh();
  } catch (e) {
    if (!current.signal.aborted) formError.value = e instanceof Error ? e.message : '保存失败';
  } finally {
    if (!stopped) saving.value = false;
  }
}
async function importFile(source: File) {
  if (!form.name.trim()) {
    formError.value = '请填写规则包名称';
    return;
  }
  saving.value = true;
  formError.value = '';
  const current = new AbortController();
  actionController = current;
  const query = new URLSearchParams({
    id: form.id,
    name: form.name.trim(),
    expected_revision: String(form.expected_revision),
  });
  try {
    const result = await session.api.request<RuleImportResult>('/rule-package-imports?' + query, {
      method: 'POST',
      file: source,
      signal: current.signal,
    });
    if (current.signal.aborted) return;
    editor.value = false;
    message.success(importSummary(result));
    await refresh();
  } catch (e) {
    if (!current.signal.aborted) formError.value = e instanceof Error ? e.message : '导入失败';
  } finally {
    if (!stopped) saving.value = false;
  }
}
async function downloadText() {
  const target = large.value;
  if (!target || saving.value || stopped) return;
  saving.value = true;
  const current = new AbortController();
  actionController = current;
  try {
    const blob = await session.api.download(
      `/rule-packages/${encodeURIComponent(target.id)}/${target.revision}/text`,
      current.signal,
    );
    if (current.signal.aborted) return;
    const url = URL.createObjectURL(blob),
      link = document.createElement('a');
    link.href = url;
    link.download = `${target.id}-r${target.revision}.rules`;
    link.click();
    URL.revokeObjectURL(url);
  } catch (e) {
    if (!current.signal.aborted) formError.value = e instanceof Error ? e.message : '下载失败';
  } finally {
    if (!stopped) saving.value = false;
  }
}
const selected = shallowRef<RulePackage | null>(null),
  sensors = shallowRef<Sensor[]>([]),
  sensorID = shallowRef<string | undefined>(),
  checking = shallowRef(false),
  checkError = shallowRef(''),
  checkResult = shallowRef('');
const options = computed(() =>
  sensors.value.map(row => ({
    value: row.id,
    label: `${row.name} · ${row.status === 'online' ? '在线' : '离线'}`,
    disabled: !row.active || !row.health.task_capabilities?.includes('rules.validate'),
  })),
);
let taskKey: string | undefined;
async function inspect(id: string) {
  if (checking.value || stopped) return;
  const row = items.value.find(item => item.id === id);
  if (!row) return;
  selected.value = row;
  sensorID.value = undefined;
  taskKey = undefined;
  checkError.value = '';
  checkResult.value = '';
  sensors.value = [];
  checking.value = true;
  const current = new AbortController();
  checkController = current;
  try {
    const result = await readSensorDirectory(session.api, current.signal);
    if (!current.signal.aborted) sensors.value = result;
  } catch (e) {
    if (!current.signal.aborted) checkError.value = e instanceof Error ? e.message : '探针读取失败';
  } finally {
    if (!stopped) checking.value = false;
  }
}
async function check() {
  if (checking.value || checkResult.value || stopped) return;
  if (!selected.value || !sensorID.value) {
    checkError.value = '请选择已配置检测引擎的探针';
    return;
  }
  checking.value = true;
  checkError.value = '';
  taskKey ??= crypto.randomUUID();
  const current = new AbortController();
  checkController = current;
  try {
    const result = await session.api.request<{ id: string }>(`/sensors/${encodeURIComponent(sensorID.value)}/tasks`, {
      method: 'POST',
      body: { kind: 'rules.validate', package_id: selected.value.id, revision: selected.value.revision },
      headers: { 'Idempotency-Key': taskKey },
      signal: current.signal,
    });
    if (current.signal.aborted) return;
    checkResult.value = result.id;
  } catch (e) {
    if (!current.signal.aborted) checkError.value = e instanceof Error ? e.message : '检查提交失败';
  } finally {
    if (!stopped) checking.value = false;
  }
}
// 按正文摘要核对探针实际装载的规则包，只统计在线探针。
function loaded(record: RulePackage) {
  const rows = probes.value.filter(
    probe => probe.status === 'online' && probe.health.engine_health?.rules_sha256 === record.sha256,
  );
  if (!rows.length) return '未装载';
  const counts = [...new Set(rows.map(probe => probe.health.engine_health?.rules_loaded ?? 0))];
  return `${rows.length} 台 · ${counts.map(formatNumber).join(' / ')} 条`;
}
const columns = [
  { title: '规则包编号', dataIndex: 'id', width: 150, className: 'technical', ellipsis: true },
  { title: '规则包名称', key: 'name', width: 180, ellipsis: true },
  { title: '规则条数', key: 'rules', width: 96, align: 'right' as const },
  { title: '探针装载', key: 'loaded', width: 140 },
  { title: '修订', dataIndex: 'revision', width: 70 },
  { title: '最低引擎版本', dataIndex: 'engine_version', width: 110, optional: 3 },
  { title: '包摘要', key: 'hash', width: 210 },
  { title: '保存时间', key: 'time', width: 152 },
  { title: '操作', key: 'action', width: 290, fixed: 'right' as const },
];
onMounted(refresh);
watch(view, (next, previous) => {
  if (previous === 'applications' && next === 'packages') void refresh();
});
onScopeDispose(() => {
  stopped = true;
  controller?.abort();
  actionController?.abort();
  checkController?.abort();
});
</script>
<template>
  <RuleWorkspaceNavigation v-if="route.meta.navWorkspace === 'rules'" :can-manage="canEdit" />
  <WorkspaceTabs
    v-else
    :active="view"
    :items="
      session.current.value?.role === 'admin'
        ? views
        : views.filter(v => v.key === 'packages' || v.key === 'applications')
    "
    label="规则管理功能"
    @change="change"
  />
  <PageHeader
    :title="pageTitle"
    description="管理不可变规则包修订，核对原生装载检查、样本回放和发布条件。"
    :notice="syncMode === 'rollouts' && view === 'sync' ? notices.rollouts : notices[view]"
  >
    <a-space v-if="view === 'packages'"
      ><RefreshControl :loading="pending" @refresh="refresh" /><a-button @click="sourcesOpen = true">规则来源</a-button
      ><a-button @click="publishing = true">发布记录</a-button
      ><a-button type="primary" :disabled="saving" @click="edit()">创建规则包</a-button></a-space
    >
  </PageHeader>
  <template v-if="view === 'packages'">
    <section class="panel table-panel">
      <StatePanel
        :loading="pending"
        :error="error"
        :empty="items.length === 0"
        description="还没有规则包。可以新建，也可以导入 .rules 或 .tar.gz 规则集。"
        @retry="refresh"
      >
        <ListTable
          :columns="columns"
          :data-source="items"
          row-key="id"
          :pagination="tablePagination()"
          :scroll="{ x: 1390 }"
          ><template #bodyCell="{ column, record }">
            <span v-if="column.key === 'name' && record.builtin" :title="record.name"
              >{{ record.name }} <StatusTag value="平台内置" tone="info"
            /></span>
            <button
              v-else-if="column.key === 'name'"
              type="button"
              class="record-link"
              :title="record.name"
              @click="viewing = record as RulePackage"
            >
              {{ record.name }}
            </button>
            <strong v-else-if="column.key === 'rules'">{{ record.rules ? formatNumber(record.rules) : '—' }}</strong>
            <template v-else-if="column.key === 'loaded'">{{ loaded(record as RulePackage) }}</template>
            <span v-else-if="column.key === 'hash'" class="technical" :title="record.sha256"
              >{{ record.sha256.slice(0, 20) }}…</span
            >
            <template v-else-if="column.key === 'time'">{{ formatTime(record.created_at) }}</template>
            <div v-else-if="column.key === 'action'" class="table-row-actions">
              <a-button v-if="!record.builtin" type="link" size="small" :disabled="saving" @click="edit(record.id)"
                >编辑</a-button
              ><a-button type="link" size="small" @click="inspect(record.id)">装载检查</a-button
              ><a-button type="link" size="small" @click="publishing = record as RulePackage">发布</a-button>
              <a-button type="link" size="small" @click="exceptionPackage = record as RulePackage">告警例外</a-button>
            </div>
          </template></ListTable
        >
      </StatePanel>
    </section>
  </template>
  <RuleGenerationWorkspace v-else-if="view === 'generation'" @adopted="refresh" @samples="change('samples')" />
  <ApplicationRulesWorkspace v-else-if="view === 'applications'" />
  <section v-else-if="view === 'sync'">
    <WorkspaceTabs
      :active="syncMode"
      :items="[
        { key: 'plans', label: '单探针计划' },
        { key: 'rollouts', label: '分批发布' },
      ]"
      label="规则同步范围"
      nested
      @change="changeSyncMode"
    /><RuleRolloutsWorkspace v-if="syncMode === 'rollouts'" /><RuleSyncWorkspace v-else />
  </section>
  <ReplayWorkspace
    v-else
    :api="session.api"
    :principal="session.current.value"
    @tasks="change('tasks')"
    :view="view === 'tasks' ? 'tasks' : 'samples'"
  />
  <a-modal
    v-if="view === 'packages'"
    :title="editing ? '规则包修订' : '创建规则包'"
    :open="editor"
    :width="900"
    :confirm-loading="saving"
    :ok-text="file ? '导入并保存' : '保存修订'"
    cancel-text="取消"
    :cancel-button-props="{ disabled: saving }"
    :mask-closable="!saving"
    :closable="!saving"
    :keyboard="!saving"
    @ok="save"
    @cancel="editor = false"
  >
    <a-alert v-if="formError" type="error" show-icon :message="formError" class="section-gap" />
    <a-form layout="vertical" :model="form" name="rule-package"
      ><a-form-item label="规则包名称" name="name" required
        ><a-input
          v-model:value="form.name"
          :maxlength="128"
          :disabled="saving"
          placeholder="输入规则包名称" /></a-form-item
      ><a-form-item v-if="editing" label="当前修订"
        ><span>修订 {{ form.expected_revision }}，保存时生成下一修订并保留原内容。</span></a-form-item
      ><a-form-item label="规则文件" html-for="rule-package-file"
        ><input
          id="rule-package-file"
          ref="fileInput"
          type="file"
          accept=".rules,.gz,.tgz"
          hidden
          :disabled="saving"
          @change="chooseFile"
        />
        <div class="filter-actions">
          <a-button :disabled="saving" @click="fileInput?.click()">选择规则文件</a-button>
          <template v-if="file"
            ><span>{{ file.name }}（{{ formatQuantity(`${file.size} B`) }}）</span
            ><a-button type="link" size="small" :disabled="saving" @click="file = undefined">移除</a-button></template
          >
        </div>
        <template #extra
          >支持 .rules 和 .tar.gz，最大 64 MiB。只导入启用的规则，不适用的规则会略过并列出数量。</template
        ></a-form-item
      ><a-form-item v-if="large && !file" label="规则文本"
        ><p class="muted">
          共 {{ large.rules }} 条、{{ formatQuantity(`${large.bytes} B`) }}，超过在线编辑上限，以下为开头部分。
          <a-button type="link" size="small" :disabled="saving" @click="downloadText">下载全文</a-button>
        </p>
        <RuleEditorField :model-value="large.preview ?? ''" readonly /></a-form-item
      ><a-form-item v-else-if="!file" label="规则文本" name="text" required
        ><RuleEditorField v-model="form.text" :disabled="saving" /></a-form-item
    ></a-form>
  </a-modal>
  <a-modal
    v-if="view === 'packages'"
    title="规则装载检查"
    :open="selected !== null"
    :width="640"
    :footer="null"
    :closable="!checking"
    :mask-closable="!checking"
    :keyboard="!checking"
    @cancel="selected = null"
  >
    <template v-if="selected"
      ><p class="page-description section-gap">
        {{ selected.name }} · 修订 {{ selected.revision }} · Suricata {{ selected.engine_version }} 及以上
      </p>
      <a-alert v-if="checkError" type="error" show-icon :message="checkError" class="section-gap" /><a-alert
        v-if="checkResult"
        type="success"
        show-icon
        message="检查任务已受理"
        class="section-gap"
        ><template #description
          >任务 <span class="technical">{{ checkResult }}</span>，<router-link to="/sensors/tasks"
            >查看探针执行回执</router-link
          >。</template
        ></a-alert
      >
      <a-form layout="vertical"
        ><a-form-item label="目标探针" html-for="rule-target-sensor" required
          ><a-select
            id="rule-target-sensor"
            v-model:value="sensorID"
            :options="options"
            :loading="checking"
            :disabled="checking"
            style="width: 100%"
            placeholder="选择已配置检测引擎的探针"
            @change="
              taskKey = undefined;
              checkResult = '';
              checkError = '';
            " /></a-form-item></a-form
      ><a-button type="primary" :loading="checking" :disabled="!sensorID || !!checkResult" @click="check"
        >提交装载检查</a-button
      >
    </template>
  </a-modal>
  <RuleReleaseDialog v-if="view === 'packages'" :release="release" />
  <RulePublicationsDialog
    v-if="publishing && canEdit && view === 'packages'"
    :rule-package="publishing === true ? undefined : publishing"
    @single="publish"
    @close="publishing = undefined"
  />
  <RuleSourcesDialog
    v-if="sourcesOpen && canEdit && view === 'packages'"
    @close="sourcesOpen = false"
    @adopted="refresh"
  />
  <RuleEntriesDialog v-if="viewing" :rule-package="viewing" @close="viewing = undefined" />
  <RuleExceptionsDialog
    v-if="exceptionPackage && canEdit && view === 'packages'"
    :rule-package="exceptionPackage"
    @close="exceptionPackage = undefined"
    @saved="refresh"
  />
</template>
