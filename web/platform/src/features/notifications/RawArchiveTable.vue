<script setup lang="ts">
import PageActions from '@starbeacon/shared/components/PageActions.vue';
import RefreshControl from '@starbeacon/shared/components/RefreshControl.vue';
import { onScopeDispose, shallowRef, watch } from 'vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { statusTerms } from '@starbeacon/shared/terms.ts';
import { tablePagination } from '@starbeacon/shared/pagination.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { session } from '../../session';
import { receiptNames } from './notifications';
import RawArchiveReconcile from './RawArchiveReconcile.vue';

interface Archive {
  channel_id: string;
  channel_name: string;
  enabled: boolean;
  state: string;
  code?: string;
  starts_at: string;
  last_sequence: string;
  last_written_at: string | null;
  gap_possible: boolean;
}
const pending = shallowRef(false);
const error = shallowRef('');
const rows = shallowRef<Archive[]>([]);
const reconciling = shallowRef<Archive>();
const columns = [
  { title: '渠道编号', dataIndex: 'channel_id', width: 138, className: 'technical', ellipsis: true },
  { title: '渠道名称', dataIndex: 'channel_name', width: 118, ellipsis: true },
  { title: '归档状态', key: 'state', width: 110 },
  { title: '传输序号', dataIndex: 'last_sequence', width: 100, className: 'technical', ellipsis: true },
  { title: '最近写入时间', key: 'written', width: 160 },
  { title: '说明', key: 'reason', width: 200, ellipsis: true },
  { title: '操作', key: 'action', width: 110, fixed: 'right' as const },
];
const labels: Record<string, keyof typeof statusTerms> = {
  pending: '待处理',
  idle: '正常',
  transport_written: '正常',
  retry: '重试中',
  uncertain: '结果未知',
  failed: '失败',
};
const label = (item: Archive) => (item.enabled ? (labels[item.state] ?? '无数据') : '停用');
const reason = (item: Archive) =>
  item.gap_possible
    ? '积压超出缓冲，正在从平台保存的原文补发'
    : (receiptNames[item.code ?? ''] ?? (item.code ? '归档服务异常' : '—'));
let controller: AbortController | undefined;
async function load() {
  controller?.abort();
  const call = new AbortController();
  controller = call;
  error.value = '';
  pending.value = true;
  try {
    const value = await session.api.request<{ items: Archive[] }>('/notifications/raw-archives', {
      signal: call.signal,
    });
    if (!call.signal.aborted) rows.value = value.items;
  } catch (e) {
    if (!call.signal.aborted) error.value = e instanceof Error ? e.message : '原始日志归档状态读取失败';
  } finally {
    if (controller === call) pending.value = false;
  }
}
watch(
  () => session.current.value?.tenant_id,
  () => {
    rows.value = [];
    void load();
  },
  { immediate: true },
);
onScopeDispose(() => controller?.abort());
</script>
<template>
  <section class="panel table-panel">
    <PageActions><RefreshControl :loading="pending" @refresh="load" /></PageActions>
    <StatePanel
      :loading="pending"
      :error="error"
      :empty="!rows.length"
      description="还没有渠道订阅原始日志。在通知渠道中新建 Syslog 渠道并勾选“原始日志归档”后，这里显示归档情况。"
      @retry="load"
    >
      <ListTable
        :columns="columns"
        :data-source="rows"
        row-key="channel_id"
        :scroll="{ x: 936 }"
        :pagination="tablePagination()"
      >
        <template #bodyCell="{ column, record }">
          <StatusTag v-if="column.key === 'state'" :value="label(record)" :tone="statusTerms[label(record)]" />
          <span v-else-if="column.key === 'written'">{{ formatTime(record.last_written_at) }}</span>
          <span v-else-if="column.key === 'reason'" :title="reason(record)">{{ reason(record) }}</span>
          <a-button
            v-else-if="column.key === 'action'"
            type="link"
            size="small"
            @click="reconciling = record as Archive"
            >核对与补发</a-button
          >
        </template>
      </ListTable>
    </StatePanel>
    <RawArchiveReconcile v-if="reconciling" :channel="reconciling" @close="reconciling = undefined" />
  </section>
</template>
