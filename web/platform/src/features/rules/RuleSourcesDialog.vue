<script setup lang="ts">
import { computed, onMounted, onScopeDispose, reactive, shallowRef, watch } from 'vue';
import {
  Descriptions as ADescriptions,
  DescriptionsItem as ADescriptionsItem,
  InputNumber as AInputNumber,
  Modal as AModal,
  Select as ASelect,
} from 'ant-design-vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { tablePagination } from '@starbeacon/shared/pagination.ts';
import { statusTerms } from '@starbeacon/shared/terms.ts';
import { formatTime, type RulePackage } from '@starbeacon/shared/types.ts';
import { session } from '../../session';

interface Channel {
  name: string;
  license: string;
  mode: 'online' | 'offline';
  metadata_url?: string;
  targets_url?: string;
  target: string;
  refresh_minutes: number;
}
interface Source {
  id: string;
  revision: number;
  enabled: boolean;
  channel: Channel;
  root_sha256: string;
  last_state: 'idle' | 'verified' | 'failed';
  last_checked_at?: string;
  next_at?: string;
}
interface Snapshot {
  id: string;
  created_at: string;
  rules_sha256: string;
  rules_text?: string;
  proof: {
    root_version: number;
    targets_version: number;
    timestamp_version: number;
    snapshot_version: number;
    expires_at: string;
    sha256: string;
  };
}

const emit = defineEmits<{ close: []; adopted: [] }>();
const view = shallowRef<'list' | 'create' | 'history' | 'detail'>('list'),
  sources = shallowRef<Source[]>([]),
  snapshots = shallowRef<Snapshot[]>([]),
  source = shallowRef<Source>(),
  snapshot = shallowRef<Snapshot>(),
  packages = shallowRef<RulePackage[]>([]),
  busy = shallowRef(false),
  error = shallowRef(''),
  notice = shallowRef(''),
  archive = shallowRef<File>(),
  bootstrap = shallowRef(''),
  createKey = shallowRef(''),
  name = shallowRef(''),
  packageID = shallowRef(''),
  suggestedID = shallowRef('');
const draft = reactive<Channel>({
  name: '',
  license: '',
  mode: 'online',
  metadata_url: '',
  targets_url: '',
  target: '',
  refresh_minutes: 0,
});
const controller = new AbortController();
const states = { idle: '待验证', verified: '已验证', failed: '验证失败' } as const;
const modes = [
  { label: '在线订阅', value: 'online' },
  { label: '离线导入', value: 'offline' },
];
const sourceColumns = [
  { title: '来源编号', dataIndex: 'id', width: 136, ellipsis: true, className: 'technical' },
  { title: '来源名称', dataIndex: ['channel', 'name'], width: 130, ellipsis: true },
  { title: '渠道', key: 'mode', width: 90 },
  { title: '启停状态', key: 'enabled', width: 82 },
  { title: '验证状态', key: 'state', width: 100 },
  { title: '最近验证', key: 'checked', width: 154 },
  { title: '操作', key: 'action', width: 150 },
];
const snapshotColumns = [
  { title: '快照编号', dataIndex: 'id', width: 162, ellipsis: true, className: 'technical' },
  { title: '元数据版本', dataIndex: ['proof', 'targets_version'], width: 114 },
  { title: '验证时间', key: 'created', width: 180 },
  { title: '可信期限', key: 'expires', width: 180 },
  { title: '操作', key: 'action', width: 75 },
];
const packageOptions = computed(() => [
  { label: '新建规则包', value: '' },
  ...packages.value
    .filter(item => item.source_id === source.value?.id)
    .map(item => ({
      label: `${item.name} · 修订 ${item.revision}`,
      value: item.id,
    })),
]);
const canAdopt = computed(
  () =>
    !!source.value?.enabled &&
    source.value.last_state === 'verified' &&
    !!snapshot.value &&
    snapshot.value.id === snapshots.value[0]?.id &&
    Date.parse(snapshot.value.proof.expires_at) > Date.now(),
);
function close() {
  controller.abort();
  emit('close');
}
watch(
  () => session.current.value,
  (current, previous) => {
    if (
      !current ||
      current.id !== previous?.id ||
      current.tenant_id !== previous?.tenant_id ||
      current.role !== 'admin'
    )
      close();
  },
);
onScopeDispose(() => controller.abort());

const sourcePath = (id: string) => '/rule-sources/' + encodeURIComponent(id);
const snapshotPath = (id: string, selected: string) => sourcePath(id) + '/snapshots/' + encodeURIComponent(selected);
async function task(work: () => Promise<void>) {
  if (busy.value || controller.signal.aborted) return;
  busy.value = true;
  error.value = '';
  notice.value = '';
  try {
    await work();
  } catch (cause) {
    if (!controller.signal.aborted) error.value = cause instanceof Error ? cause.message : '规则来源操作失败';
  } finally {
    busy.value = false;
  }
}
async function readCatalog() {
  const result = await session.api.request<{ items: Source[] }>('/rule-sources', { signal: controller.signal });
  if (!controller.signal.aborted) sources.value = result.items;
}
async function readHistory(id: string) {
  const result = await session.api.request<{ items: Snapshot[] }>(sourcePath(id) + '/snapshots', {
    signal: controller.signal,
  });
  if (!controller.signal.aborted) snapshots.value = result.items;
}
function openCreate() {
  Object.assign(draft, {
    name: '',
    license: '',
    mode: 'online',
    metadata_url: '',
    targets_url: '',
    target: '',
    refresh_minutes: 0,
  });
  bootstrap.value = '';
  createKey.value = 'source_' + crypto.randomUUID().replaceAll('-', '');
  error.value = '';
  notice.value = '';
  view.value = 'create';
}
function create() {
  void task(async () => {
    let root: unknown;
    try {
      root = JSON.parse(bootstrap.value);
    } catch {
      throw new Error('受信根必须是一个有效的 JSON 对象');
    }
    if (!root || typeof root !== 'object' || Array.isArray(root)) throw new Error('受信根必须是一个有效的 JSON 对象');
    const channel =
      draft.mode === 'online'
        ? { ...draft }
        : {
            name: draft.name,
            license: draft.license,
            mode: draft.mode,
            target: draft.target,
            refresh_minutes: 0,
          };
    await session.api.request('/rule-sources', {
      method: 'POST',
      headers: { 'Idempotency-Key': createKey.value },
      body: { channel, root_metadata: root },
      signal: controller.signal,
    });
    await readCatalog();
    view.value = 'list';
    notice.value = '规则来源已登记';
  });
}
function toggle(item: Source) {
  void task(async () => {
    const result = await session.api.request<Source>(sourcePath(item.id), {
      method: 'PATCH',
      body: { enabled: !item.enabled, expected_revision: item.revision },
      signal: controller.signal,
    });
    sources.value = sources.value.map(current => (current.id === item.id ? result : current));
    notice.value = result.enabled ? '规则来源已启用' : '规则来源已停用';
  });
}
function openHistory(item: Source) {
  source.value = item;
  archive.value = undefined;
  snapshots.value = [];
  view.value = 'history';
  void task(() => readHistory(item.id));
}
function validateSource() {
  const item = source.value;
  if (!item?.enabled) return;
  const file = archive.value;
  void task(async () => {
    if (item.channel.mode === 'offline' && (!file || file.size > 16 * 1024 * 1024))
      throw new Error('请选择不超过 16 MiB 的 ZIP 文件');
    const offline = item.channel.mode === 'offline';
    try {
      await session.api.request<Snapshot>(sourcePath(item.id) + (offline ? '/import' : '/sync'), {
        method: 'POST',
        file: offline ? file : undefined,
        signal: controller.signal,
      });
    } catch (cause) {
      await refreshSource(item.id).catch(() => undefined);
      throw cause;
    }
    await refreshSource(item.id);
    await readHistory(item.id);
    notice.value = '已验证并保存规则快照';
  });
}
async function refreshSource(id: string) {
  if (controller.signal.aborted) return;
  await readCatalog();
  if (!controller.signal.aborted) source.value = sources.value.find(current => current.id === id);
}
function openSnapshot(id: string) {
  const item = source.value;
  if (!item) return;
  void task(async () => {
    const [record, catalog] = await Promise.all([
      session.api.request<Snapshot>(snapshotPath(item.id, id), { signal: controller.signal }),
      session.api.request<{ items: RulePackage[] }>('/rule-packages', { signal: controller.signal }),
    ]);
    snapshot.value = record;
    packages.value = catalog.items;
    name.value = item.channel.name;
    packageID.value = '';
    suggestedID.value = 'pkg_' + crypto.randomUUID().replaceAll('-', '');
    view.value = 'detail';
  });
}
function adopt() {
  const item = source.value,
    record = snapshot.value;
  if (!item || !record || !canAdopt.value) return;
  const prior = packages.value.find(rule => rule.id === packageID.value);
  void task(async () => {
    await session.api.request(snapshotPath(item.id, record.id) + '/adopt', {
      method: 'POST',
      body: {
        package_id: prior?.id ?? suggestedID.value,
        name: prior?.name ?? name.value,
        expected_revision: prior?.revision ?? 0,
      },
      signal: controller.signal,
    });
    emit('adopted');
    view.value = 'history';
    notice.value = '规则包修订已保存，发布前仍须完成装载检查和样本验证';
  });
}
function selectArchive(event: Event) {
  archive.value = (event.target as HTMLInputElement).files?.[0];
}
onMounted(() => {
  void task(readCatalog);
});
</script>

<template>
  <a-modal :open="true" title="规则来源" :width="900" :footer="null" :mask-closable="false" @cancel="close">
    <a-alert v-if="error" type="error" show-icon :message="error" class="section-gap" />
    <a-alert v-if="notice" type="success" show-icon :message="notice" class="section-gap" />
    <template v-if="view === 'list'">
      <div class="table-toolbar section-gap">
        <a-space>
          <a-button :loading="busy" @click="task(readCatalog)">刷新</a-button>
          <a-button type="primary" :disabled="busy" @click="openCreate">登记规则来源</a-button>
        </a-space>
      </div>
      <StatePanel :loading="busy" :empty="sources.length === 0" description="暂无规则来源">
        <ListTable :columns="sourceColumns" :data-source="sources" :pagination="tablePagination()">
          <template #bodyCell="{ column, record }">
            <span v-if="column.key === 'mode'">{{ record.channel.mode === 'online' ? '在线订阅' : '离线导入' }}</span>
            <StatusTag
              v-else-if="column.key === 'enabled'"
              :value="record.enabled ? '启用' : '停用'"
              :tone="record.enabled ? statusTerms.启用 : statusTerms.停用"
            />
            <StatusTag
              v-else-if="column.key === 'state'"
              :value="states[record.last_state as keyof typeof states]"
              :tone="statusTerms[states[record.last_state as keyof typeof states]]"
            />
            <span v-else-if="column.key === 'checked'">{{ formatTime(record.last_checked_at) }}</span>
            <a-space v-else-if="column.key === 'action'">
              <a-button type="link" size="small" :disabled="busy" @click="openHistory(record as Source)">查看</a-button>
              <a-button type="link" size="small" :disabled="busy" @click="toggle(record as Source)">{{
                record.enabled ? '停用' : '启用'
              }}</a-button>
            </a-space>
          </template>
        </ListTable>
      </StatePanel>
    </template>
    <template v-else-if="view === 'create'">
      <a-form layout="vertical" :model="draft" @finish="create">
        <a-form-item label="来源名称" required
          ><a-input v-model:value="draft.name" :maxlength="160" aria-label="来源名称"
        /></a-form-item>
        <a-form-item label="许可" required
          ><a-input v-model:value="draft.license" :maxlength="256" aria-label="许可"
        /></a-form-item>
        <a-form-item label="渠道"
          ><a-select v-model:value="draft.mode" :options="modes" aria-label="渠道"
        /></a-form-item>
        <template v-if="draft.mode === 'online'">
          <a-form-item label="元数据目录" required
            ><a-input v-model:value="draft.metadata_url" aria-label="元数据目录"
          /></a-form-item>
          <a-form-item label="制品目录" required
            ><a-input v-model:value="draft.targets_url" aria-label="制品目录"
          /></a-form-item>
          <a-form-item label="同步周期（分钟）" extra="0 表示仅手动核验，自动同步最短 15 分钟。">
            <a-input-number
              :value="draft.refresh_minutes"
              :min="0"
              :max="10080"
              aria-label="同步周期"
              @update:value="draft.refresh_minutes = Number($event ?? 0)"
            />
          </a-form-item>
        </template>
        <a-form-item label="目标文件" required
          ><a-input v-model:value="draft.target" placeholder="stable.rules" aria-label="目标文件"
        /></a-form-item>
        <a-form-item label="初始受信根" required
          ><a-textarea v-model:value="bootstrap" :rows="5" aria-label="初始受信根"
        /></a-form-item>
        <a-space
          ><a-button :disabled="busy" @click="view = 'list'">返回</a-button
          ><a-button
            type="primary"
            html-type="submit"
            :loading="busy"
            :disabled="!draft.name.trim() || !draft.license.trim() || !draft.target.trim() || !bootstrap.trim()"
            >登记</a-button
          ></a-space
        >
      </a-form>
    </template>
    <template v-else-if="view === 'history' && source">
      <div class="table-toolbar section-gap">
        <div>
          <h3>{{ source.channel.name }}</h3>
          <span class="technical">{{ source.channel.target }}</span>
        </div>
        <a-space>
          <a-button :disabled="busy" @click="view = 'list'">返回来源</a-button>
          <a-button
            v-if="source.enabled"
            type="primary"
            :loading="busy"
            :disabled="source.channel.mode === 'offline' && !archive"
            @click="validateSource"
            >{{ source.channel.mode === 'online' ? '立即验证' : '验证签名包' }}</a-button
          >
        </a-space>
      </div>
      <a-descriptions :column="1" size="small" class="section-gap">
        <a-descriptions-item label="许可">{{ source.channel.license }}</a-descriptions-item>
        <a-descriptions-item label="初始受信根摘要"
          ><span class="technical">{{ source.root_sha256 }}</span></a-descriptions-item
        >
        <a-descriptions-item v-if="source.next_at" label="下次同步">{{
          formatTime(source.next_at)
        }}</a-descriptions-item>
      </a-descriptions>
      <a-form-item
        v-if="source.enabled && source.channel.mode === 'offline'"
        label="离线签名包"
        class="section-gap"
        extra="ZIP 内的 metadata 和 targets 目录分别保存签名元数据及制品。"
      >
        <input
          type="file"
          aria-label="离线签名包"
          accept=".zip,application/zip"
          :disabled="busy"
          @change="selectArchive"
        />
      </a-form-item>
      <StatePanel :loading="busy" :empty="snapshots.length === 0" description="暂无已验证的快照">
        <ListTable :columns="snapshotColumns" :data-source="snapshots" :pagination="tablePagination()">
          <template #bodyCell="{ column, record }">
            <span v-if="column.key === 'created'">{{ formatTime(record.created_at) }}</span>
            <span v-else-if="column.key === 'expires'">{{ formatTime(record.proof.expires_at) }}</span>
            <a-button
              v-else-if="column.key === 'action'"
              type="link"
              size="small"
              :disabled="busy"
              @click="openSnapshot(record.id)"
              >查看</a-button
            >
          </template>
        </ListTable>
      </StatePanel>
    </template>
    <template v-else-if="view === 'detail' && snapshot">
      <a-descriptions :column="1" size="small" class="section-gap">
        <a-descriptions-item label="快照编号"
          ><span class="technical">{{ snapshot.id }}</span></a-descriptions-item
        >
        <a-descriptions-item label="制品摘要"
          ><span class="technical">{{ snapshot.proof.sha256 }}</span></a-descriptions-item
        >
        <a-descriptions-item label="可信期限">{{ formatTime(snapshot.proof.expires_at) }}</a-descriptions-item>
      </a-descriptions>
      <a-form layout="vertical" :model="{ packageID, name }" @finish="adopt">
        <a-form-item label="上游规则"
          ><a-textarea :value="snapshot.rules_text" :rows="7" readonly aria-label="上游规则"
        /></a-form-item>
        <template v-if="canAdopt">
          <a-form-item label="目标规则包"
            ><a-select v-model:value="packageID" :options="packageOptions" aria-label="目标规则包"
          /></a-form-item>
          <a-form-item v-if="!packageID" label="规则包名称" required
            ><a-input v-model:value="name" :maxlength="160" aria-label="规则包名称"
          /></a-form-item>
        </template>
        <a-space>
          <a-button :disabled="busy" @click="view = 'history'">返回快照</a-button>
          <a-button
            v-if="canAdopt"
            type="primary"
            html-type="submit"
            :loading="busy"
            :disabled="!packageID && !name.trim()"
            >保存规则包修订</a-button
          >
        </a-space>
      </a-form>
    </template>
  </a-modal>
</template>
