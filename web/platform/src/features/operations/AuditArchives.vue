<script setup lang="ts">
import { computed, onScopeDispose, reactive, ref } from 'vue';
import { Modal, Popconfirm, Select } from 'ant-design-vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { defaultPageSize } from '@starbeacon/shared/pagination.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { session } from '../../session';
import { useGovernance } from '../governance/governance';

type Category = 'operations' | 'logins';
interface Archive {
  id: string;
  category: Category;
  record_count: number;
  created_at: string;
  expires_at: string;
  held: boolean;
  hold_revision: number;
  last_id: string;
  more?: boolean;
}
interface Directory {
  items: Archive[];
  next_cursor: string;
  available: boolean;
}

const emit = defineEmits<{ close: [] }>();
const categories = { operations: '操作日志', logins: '登录日志' };
const columns = [
  { title: '归档编号', dataIndex: 'id', width: 180, className: 'technical', ellipsis: true },
  { title: '类别', key: 'category', width: 100 },
  { title: '记录数', dataIndex: 'record_count', width: 80 },
  { title: '归档时间', key: 'created', width: 165 },
  { title: '到期时间', key: 'expires', width: 165 },
  { title: '保全状态', key: 'hold', width: 100 },
  { title: '操作', key: 'action', width: 175, fixed: 'right' as const },
];
const admin = computed(() => session.current.value?.role === 'admin');
const before = ref(['']);
const pageSize = ref(defaultPageSize);
const { data, pending, saving, error, refresh, write } = useGovernance(signal => {
  const query = new URLSearchParams({ limit: String(pageSize.value), before: before.value.at(-1) ?? '' });
  return session.api.request<Directory>(`/governance/audit-archives?${query}`, { signal });
});
const form = reactive({ category: 'operations' as Category, start: '', end: '' });
const after = ref('');
const creating = ref(false);
const downloading = ref('');
let transfer: AbortController | undefined;
onScopeDispose(() => transfer?.abort());
const validWindow = computed(() => {
  const start = Date.parse(form.start),
    end = Date.parse(form.end);
  return end > start && end - start <= 31 * 86400000 && end <= Date.now();
});
function move(cursor?: string) {
  if (cursor) before.value = [...before.value, cursor];
  else if (before.value.length > 1) before.value = before.value.slice(0, -1);
  void refresh();
}
function changeSize(size: number) {
  pageSize.value = size;
  before.value = [''];
  void refresh();
}
async function create() {
  if (!validWindow.value || saving.value) return;
  const result = await write<Archive>({
    path: '/governance/audit-archives',
    body: {
      category: form.category,
      start: new Date(form.start).toISOString(),
      end: new Date(form.end).toISOString(),
      after: after.value || undefined,
    },
  });
  if (!result) return;
  after.value = result.more ? result.last_id : '';
  creating.value = !!result.more;
}
function changeHold(row: Archive) {
  return write({
    path: `/governance/audit-archives/${encodeURIComponent(row.id)}/hold`,
    body: { held: !row.held, expected_revision: row.hold_revision },
  });
}
async function download(row: Archive) {
  if (downloading.value) return;
  const controller = new AbortController();
  transfer = controller;
  downloading.value = row.id;
  error.value = '';
  try {
    const body = await session.api.downloadAuditArchive(row.id, controller.signal);
    if (controller.signal.aborted) return;
    const url = URL.createObjectURL(body);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `starbeacon-${row.id}.json`;
    anchor.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (err) {
    if (!controller.signal.aborted) error.value = err instanceof Error ? err.message : '审计归档下载失败';
  } finally {
    downloading.value = '';
    transfer = undefined;
  }
}
</script>

<template>
  <Modal open title="审计归档" :width="900" :footer="null" @cancel="emit('close')">
    <a-button v-if="admin && data?.available && !creating" class="section-gap" @click="creating = true"
      >生成归档</a-button
    >
    <a-form v-if="creating" :model="form" class="section-gap" layout="vertical" @finish="create">
      <a-form-item label="类别" html-for="archive-category">
        <Select
          id="archive-category"
          v-model:value="form.category"
          :disabled="saving || !!after"
          :options="[
            { label: categories.operations, value: 'operations' },
            { label: categories.logins, value: 'logins' },
          ]"
        />
      </a-form-item>
      <a-space>
        <a-form-item label="开始时间" html-for="archive-start">
          <a-input id="archive-start" v-model:value="form.start" type="datetime-local" :disabled="saving || !!after" />
        </a-form-item>
        <a-form-item label="结束时间" html-for="archive-end">
          <a-input id="archive-end" v-model:value="form.end" type="datetime-local" :disabled="saving || !!after" />
        </a-form-item>
      </a-space>
      <a-space>
        <a-button type="primary" html-type="submit" :loading="saving" :disabled="!validWindow">{{
          after ? '生成下一批' : '生成归档'
        }}</a-button>
        <a-button
          :disabled="saving"
          @click="
            creating = false;
            after = '';
          "
          >关闭表单</a-button
        >
      </a-space>
    </a-form>
    <a-alert v-if="data && !data.available" type="info" show-icon class="section-gap" message="审计归档存储未配置。" />
    <a-alert v-if="error && data" type="error" :message="error" show-icon class="section-gap" />
    <StatePanel
      :loading="pending"
      :error="data ? '' : error"
      :empty="!data?.items.length"
      description="暂无审计归档。"
      @retry="refresh"
    >
      <ListTable :columns="columns" :data-source="data?.items ?? []" :scroll="{ x: 965 }">
        <template #bodyCell="{ column, record }">
          <span v-if="column.key === 'category'">{{ categories[record.category as Category] }}</span>
          <span v-else-if="column.key === 'created'">{{ formatTime(record.created_at) }}</span>
          <span v-else-if="column.key === 'expires'">{{ formatTime(record.expires_at) }}</span>
          <StatusTag
            v-else-if="column.key === 'hold'"
            :value="record.held ? '已保全' : '无保全'"
            :tone="record.held ? 'warning' : 'neutral'"
          />
          <div v-else-if="column.key === 'action'" class="table-row-actions">
            <a-button
              type="link"
              size="small"
              :loading="downloading === record.id"
              :disabled="!data?.available"
              @click="download(record)"
              >下载</a-button
            >
            <Popconfirm
              v-if="admin"
              :title="record.held ? '解除此归档的保全？' : '保全此审计归档？'"
              ok-text="确认"
              cancel-text="取消"
              @confirm="changeHold(record)"
            >
              <a-button type="link" size="small" :disabled="saving || !data?.available">{{
                record.held ? '解除保全' : '保全'
              }}</a-button>
            </Popconfirm>
          </div>
        </template>
      </ListTable>
    </StatePanel>
    <ListPager
      mode="cursor"
      :page="before.length"
      :page-size="pageSize"
      :count="data?.items.length"
      :has-previous="before.length > 1"
      :has-next="!!data?.next_cursor"
      :disabled="pending"
      @previous="move()"
      @next="move(data?.next_cursor)"
      @update:page-size="changeSize"
    />
  </Modal>
</template>
