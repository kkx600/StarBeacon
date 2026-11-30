<script setup lang="ts">
import { computed, shallowRef } from 'vue';
import { Modal as AModal } from 'ant-design-vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { formatTime } from '@starbeacon/shared/types.ts';
import { useInvestigationPages } from './useInvestigationPages';
import { assessmentVerdicts } from '../alerts/assessment';

interface Entry {
  at: string;
  kind: string;
  id: string;
  actor?: string;
  state?: string;
  event_id?: string;
  raw_sha256?: string;
  detail?: string;
}
const props = defineProps<{ id: string }>();
const { page, size, pending, error, index, reload, previous, next, changeSize } = useInvestigationPages<Entry>(
  computed(() => '/incidents/' + encodeURIComponent(props.id) + '/timeline'),
);
const selected = shallowRef<Entry>();
const kinds: Record<string, string> = {
  alert: '关联告警',
  case_revision: '调查修订',
  automatic_case: '自动建案',
  assignment: '告警分派',
  assessment: '人工研判',
  task: '协作任务',
  note: '调查笔记',
  model_triage: '模型研判',
  model_result: '模型结果',
  strategy: '策略评估',
  playbook: '编排运行',
  gateway_request: '连接阻断申请',
  response_authorized: '响应授权',
  response_receipt: '设备回读',
  postmortem: '复盘审核',
};
const states: Record<string, string> = {
  ...assessmentVerdicts,
  open: '待处理',
  investigating: '处理中',
  closed: '已关闭',
  in_progress: '处理中',
  completed: '已完成',
  cancelled: '已取消',
  succeeded: '已完成',
  failed: '失败',
  unknown: '结果未知',
  expired: '已过期',
  queued: '排队中',
  active: '启用',
  create: '记录',
  change: '更新',
  withdrawn: '已撤销',
  authorized: '已确认',
  draft: '草稿',
  pending: '待复核',
  approved: '已确认',
  rejected: '已驳回',
  matched: '匹配',
  not_matched: '未匹配',
  protected: '受保护',
  abstained: '证据不足',
  refused: '已驳回',
  incomplete: '不完整',
  uncertain: '结果未知',
};
function stateLabel(row: Entry) {
  if (row.kind === 'response_receipt' && row.state === 'succeeded') return '已验证';
  if (row.kind === 'gateway_request' && row.state === 'pending') return '待处理';
  return row.state ? (states[row.state] ?? '未提供') : '—';
}
const columns = [
  { title: '记录编号', dataIndex: 'id', width: 128, ellipsis: true, className: 'technical' },
  { title: '活动', key: 'kind', width: 110 },
  { title: '状态', key: 'state', width: 82 },
  { title: '记录来源', dataIndex: 'actor', width: 115, ellipsis: true },
  { title: '时间', key: 'at', width: 168 },
  { title: '操作', key: 'action', width: 62, fixed: 'right' as const },
];
</script>

<template>
  <section class="panel table-panel">
    <StatePanel
      :loading="pending"
      :error="error"
      :empty="!page.items.length"
      description="暂无可读取的调查活动。"
      @retry="reload"
    >
      <ListTable
        :columns="columns"
        :data-source="page.items"
        :row-key="row => [row.kind, row.id, row.at].join('/')"
        :scroll="{ x: 665 }"
      >
        <template #bodyCell="{ column, record }">
          <template v-if="column.key === 'kind'">{{ kinds[record.kind] || '调查活动' }}</template>
          <template v-else-if="column.key === 'state'">{{ stateLabel(record) }}</template>
          <template v-else-if="column.key === 'at'">{{ formatTime(record.at) }}</template>
          <button v-else-if="column.key === 'action'" class="record-link" @click="selected = record">查看</button>
        </template>
      </ListTable>
    </StatePanel>
    <ListPager
      mode="cursor"
      :page="index"
      :page-size="size"
      :count="pending || error ? undefined : page.items.length"
      :has-previous="index > 1"
      :has-next="!error && !!page.next_cursor"
      :disabled="pending"
      @previous="previous"
      @next="next"
      @update:page-size="changeSize"
    />
  </section>
  <a-modal :open="!!selected" title="调查活动详情" :width="620" :footer="null" @cancel="selected = undefined">
    <dl v-if="selected" class="timeline-details">
      <dt>活动</dt>
      <dd>{{ kinds[selected.kind] || '调查活动' }}</dd>
      <dt>记录编号</dt>
      <dd class="technical">{{ selected.id }}</dd>
      <dt>时间</dt>
      <dd>{{ formatTime(selected.at) }}</dd>
      <dt>状态</dt>
      <dd>{{ stateLabel(selected) }}</dd>
      <template v-if="selected.actor"
        ><dt>记录来源</dt>
        <dd>{{ selected.actor }}</dd></template
      >
      <template v-if="selected.event_id"
        ><dt>告警编号</dt>
        <dd class="technical">{{ selected.event_id }}</dd></template
      >
      <template v-if="selected.raw_sha256"
        ><dt>原始摘要</dt>
        <dd class="technical">{{ selected.raw_sha256 }}</dd></template
      >
      <template v-if="selected.detail"
        ><dt>活动说明</dt>
        <dd>{{ selected.detail }}</dd></template
      >
    </dl>
  </a-modal>
</template>

<style scoped>
.timeline-details {
  display: grid;
  grid-template-columns: max-content minmax(0, 1fr);
  gap: var(--related-gap);
}
.timeline-details dt {
  color: var(--muted);
}
.timeline-details dd {
  margin: 0;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
</style>
