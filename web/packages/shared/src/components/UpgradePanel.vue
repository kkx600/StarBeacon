<script setup lang="ts">
import { computed, h, onMounted, onScopeDispose, shallowRef } from 'vue';
import { Checkbox, Steps as ASteps } from 'ant-design-vue';
import { ApiError, type ApiClient } from '../api';
import { useConfirm } from '../composables/useFeedback';
import { formatTime } from '../types';
import {
  upgradeKinds,
  upgradeResult,
  upgradeSteps,
  upgradeVersions,
  validUpgradeView,
  type UpgradePackage,
  type UpgradeView,
} from '../upgrades';
import ListTable from './ListTable.vue';
import PackageSummary from './PackageSummary.vue';
import PackageUpload from './PackageUpload.vue';
import StatePanel from './StatePanel.vue';
import StatusTag from './StatusTag.vue';

// 平台与采集器共用。path 是接口前缀，product 用于说明文字。
const props = defineProps<{ api: Pick<ApiClient, 'request' | 'upload'>; path: string; product: '平台' | '采集器' }>();
const dialogs = useConfirm();
const view = shallowRef<UpgradeView>();
const loading = shallowRef(true);
const error = shallowRef('');
const submitting = shallowRef(false);
const problem = shallowRef('');
// 数据库由其他团队维护时，平台可能没有权限导出，由管理员自行备份。
const skipBackup = shallowRef(false);
// 升级期间服务会重启，这段时间读取失败属于正常情况。
type Action = 'apply' | 'rollback' | 'engine' | 'engine-rollback';
const watching = shallowRef<{ action: Action; version: string }>();
const reconnecting = shallowRef(false);
const finished = shallowRef<{ ok: boolean; text: string }>();
let controller: AbortController | undefined;
let timer: ReturnType<typeof setTimeout> | undefined;

const steps = computed(() =>
  upgradeSteps
    .filter(item => props.product === '平台' || !['backup', 'migrating'].includes(item.phase))
    .map(item => ({ title: item.title, key: item.phase })),
);
const step = computed(() => {
  const phase = view.value?.active?.phase;
  const position = upgradeSteps.findIndex(item => item.phase === phase);
  if (position < 0) return reconnecting.value ? steps.value.length - 1 : 0;
  const index = steps.value.findIndex(item => upgradeSteps.findIndex(known => known.phase === item.key) >= position);
  return index < 0 ? steps.value.length - 1 : index;
});
const running = computed(() => !!watching.value || !!view.value?.pending || !!view.value?.active);
const stuck = computed(() => view.value?.active?.phase === 'stuck');
const columns = computed(() => [
  { title: '时间', key: 'started', width: 158 },
  { title: '操作', key: 'kind', width: props.product === '采集器' ? 120 : 72 },
  { title: '版本变化', key: 'versions', width: 220 },
  { title: '操作人', dataIndex: 'actor', width: 120, ellipsis: true },
  { title: '结果', key: 'result', width: 130 },
  { title: '说明', dataIndex: 'message', ellipsis: true },
]);

async function load(quiet = false) {
  controller?.abort();
  clearTimeout(timer);
  const current = new AbortController();
  controller = current;
  if (!quiet) loading.value = true;
  try {
    const value = await props.api.request<unknown>(props.path, { signal: current.signal });
    if (current.signal.aborted) return;
    if (!validUpgradeView(value)) throw new Error('版本信息没有完整返回，请刷新后核对。');
    view.value = value;
    error.value = '';
    reconnecting.value = false;
    settle(value);
  } catch (cause) {
    if (current.signal.aborted) return;
    // 登录失效时由应用跳转到登录页，不再等待。
    if (watching.value && !(cause instanceof ApiError && cause.status === 401)) reconnecting.value = true;
    else error.value = cause instanceof Error ? cause.message : '读取版本信息失败。';
  } finally {
    if (!current.signal.aborted) {
      loading.value = false;
      if ((running.value && !stuck.value) || reconnecting.value) timer = setTimeout(() => load(true), 2000);
    }
  }
}
function settle(value: UpgradeView) {
  const target = watching.value;
  if (!target || value.pending || (value.active && value.active.phase !== 'stuck')) return;
  watching.value = undefined;
  const last = value.active ?? value.history[0];
  const engine = target.action.startsWith('engine');
  finished.value =
    last?.phase === 'done' && (engine || value.version === target.version)
      ? {
          ok: true,
          text: engine
            ? `检测引擎已经是 ${last.engine_to}。`
            : `${props.product}已经是 ${value.version}。刷新页面后使用新版本的界面。`,
        }
      : { ok: false, text: last?.message || '没有完成，请查看下面的记录。' };
}
async function submit(action: Action, version: string, options: { skip_backup?: true } = {}) {
  submitting.value = true;
  problem.value = '';
  finished.value = undefined;
  try {
    await props.api.request(`${props.path}/${action}`, { method: 'POST', body: { version, ...options } });
    watching.value = { action, version };
    await load(true);
  } catch (cause) {
    problem.value = cause instanceof Error ? cause.message : '提交失败，请重试。';
    await load(true);
  } finally {
    submitting.value = false;
  }
}
function confirmEngine(action: 'engine' | 'engine-rollback', version: string) {
  dialogs.confirm({
    title: action === 'engine' ? '升级检测引擎' : `检测引擎回退到 ${version}`,
    content:
      (action === 'engine' ? '从本机的软件源取得最新的 Suricata，没有更新的版本时不改动。' : '') +
      '检测会中断一到几分钟，新版本没有正常检测时自动恢复。',
    okText: action === 'engine' ? '开始升级' : '开始回退',
    cancelText: '取消',
    onOk: () => submit(action, version),
  });
}
function confirm(action: 'apply' | 'rollback', version: string) {
  const platform = props.product === '平台';
  const text = `服务会中断一到几分钟，期间页面不可用。${platform ? '开始前自动备份业务数据库，' : ''}失败时自动还原到当前版本。`;
  const skip = () =>
    h(
      Checkbox,
      { checked: skipBackup.value, 'onUpdate:checked': (value: boolean) => (skipBackup.value = value) },
      () => '已自行备份数据库，不再自动备份',
    );
  skipBackup.value = false;
  dialogs.confirm({
    title: action === 'apply' ? `升级到 ${version}` : `回退到 ${version}`,
    content: platform ? () => h('div', [h('p', text), skip()]) : text,
    okText: action === 'apply' ? '开始升级' : '开始回退',
    cancelText: '取消',
    onOk: () => submit(action, version, skipBackup.value ? { skip_backup: true } : {}),
  });
}
async function discard() {
  problem.value = '';
  try {
    await props.api.request(`${props.path}/package`, { method: 'DELETE' });
  } catch (cause) {
    problem.value = cause instanceof Error ? cause.message : '删除失败，请重试。';
  }
  await load(true);
}
function uploaded(value: UpgradePackage) {
  finished.value = undefined;
  if (view.value) view.value = { ...view.value, package: value };
}
const reload = () => location.reload();
onMounted(() => load());
onScopeDispose(() => {
  controller?.abort();
  clearTimeout(timer);
});
defineExpose({ refresh: () => load(true) });
</script>

<template>
  <StatePanel :loading="loading && !view" :error="view ? '' : error" @retry="load()">
    <template v-if="view">
      <section class="panel">
        <div class="panel-header">
          <h2>当前版本</h2>
          <a-button
            v-if="view.enabled && view.previous"
            :disabled="running || submitting"
            @click="confirm('rollback', view.previous.version)"
            >回退到 {{ view.previous.version }}</a-button
          >
        </div>
        <div class="panel-body version-line">
          <strong>{{ view.version }}</strong>
          <span class="technical">{{ view.commit.slice(0, 12) }}</span>
          <span v-if="view.mode">{{ view.mode === 'docker' ? 'Docker 部署' : '裸机部署' }}</span>
          <span v-if="view.key_id" class="technical">发布公钥 {{ view.key_id }}</span>
        </div>
      </section>
      <a-alert v-if="!view.enabled" type="info" show-icon :message="view.reason" class="section-gap" />
      <a-alert v-if="problem" type="error" show-icon :message="problem" class="section-gap" />
      <a-alert
        v-if="finished"
        :type="finished.ok ? 'success' : 'error'"
        show-icon
        :message="finished.text"
        class="section-gap"
      >
        <template v-if="finished.ok" #action><a-button size="small" @click="reload">刷新页面</a-button></template>
      </a-alert>
      <section v-if="running" class="panel">
        <div class="panel-header">
          <h2>{{ stuck ? '需要人工处理' : `正在${upgradeKinds[view.active?.kind ?? 'upgrade']}` }}</h2>
        </div>
        <div class="panel-body">
          <a-alert
            v-if="stuck"
            type="error"
            show-icon
            :message="view.active?.message"
            description="自动还原没有成功。请在主机上运行部署脚本，查看状态和日志后处理。"
          />
          <template v-else>
            <a-steps size="small" :current="step" :items="steps" />
            <p class="page-description upgrade-hint" role="status">
              {{ reconnecting ? '服务正在重启，恢复后自动继续显示。' : '请不要关闭主机，可以离开本页面。' }}
            </p>
          </template>
        </div>
      </section>
      <section v-else-if="view.enabled" class="panel">
        <div class="panel-header">
          <h2>{{ view.package ? '准备升级' : '升级' }}</h2>
        </div>
        <div class="panel-body">
          <template v-if="view.package">
            <PackageSummary :item="view.package" :schema="view.current?.database_schema" />
            <div class="filter-actions">
              <a-button type="primary" :loading="submitting" @click="confirm('apply', view.package.version)"
                >升级到 {{ view.package.version }}</a-button
              >
              <a-button :disabled="submitting" @click="discard">删除升级包</a-button>
            </div>
          </template>
          <PackageUpload v-else :api="api" :path="path + '/package'" :product="product" @uploaded="uploaded" />
        </div>
      </section>
      <section v-if="product === '采集器' && view.enabled && !running" class="panel">
        <div class="panel-header">
          <h2>检测引擎</h2>
          <div class="filter-actions">
            <a-button
              v-if="view.engine?.previous"
              :disabled="submitting"
              @click="confirmEngine('engine-rollback', view.engine.previous)"
              >回退到 {{ view.engine.previous }}</a-button
            >
            <a-button :disabled="submitting" @click="confirmEngine('engine', 'latest')">升级检测引擎</a-button>
          </div>
        </div>
      </section>
      <section class="panel table-panel">
        <div class="panel-header"><h2>升级记录</h2></div>
        <StatePanel :empty="!view.history.length" description="还没有升级记录。">
          <ListTable :columns="columns" :data-source="view.history" row-key="id" :scroll="{ x: 860 }">
            <template #bodyCell="{ column, record }">
              <template v-if="column.key === 'started'">{{ formatTime(record.started) }}</template>
              <template v-else-if="column.key === 'kind'">{{ upgradeKinds[record.kind] ?? '其他' }}</template>
              <span v-else-if="column.key === 'versions'" class="technical">{{ upgradeVersions(record) }}</span>
              <StatusTag
                v-else-if="column.key === 'result'"
                :value="upgradeResult(record).text"
                :tone="upgradeResult(record).tone"
              />
            </template>
          </ListTable>
        </StatePanel>
      </section>
    </template>
  </StatePanel>
</template>

<style scoped>
.version-line {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: var(--related-gap) var(--panel-inset);
  color: var(--muted);
}
.version-line strong {
  color: var(--text);
  font-size: 22px;
  font-weight: 600;
}
.upgrade-hint {
  margin: var(--panel-inset) 0 0;
}
</style>
