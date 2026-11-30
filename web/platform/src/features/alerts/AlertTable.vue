<script setup lang="ts">
import { computed } from 'vue';
import type { TableColumnType, TableProps } from 'ant-design-vue';
import { formatTime, type Alert, type SearchResult } from '@starbeacon/shared/types.ts';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { alertSeverityTones, statusTone } from '@starbeacon/shared/statusTones.ts';
import { assessmentStatuses, assessmentStatusTones } from './assessment';
const props = defineProps<{ result: SearchResult; assignable?: boolean; checked?: string[] }>();
const emit = defineEmits<{ view: [alert: Alert]; page: [value: number, size: number]; checked: [ids: string[]] }>();
const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', unknown: '未知' };
const baseColumns = [
  { title: '告警编号', dataIndex: 'event_id', width: 132, ellipsis: true, className: 'technical' },
  { title: '告警名称', key: 'name', width: 190, ellipsis: true },
  { title: '规则编号', dataIndex: ['rule', 'id'], width: 100, ellipsis: true, className: 'technical' },
  { title: '严重级别', key: 'severity', width: 92 },
  { title: '源 IP', dataIndex: ['source', 'ip'], width: 128, ellipsis: true, className: 'technical' },
  { title: '目的 IP', dataIndex: ['destination', 'ip'], width: 128, ellipsis: true, className: 'technical' },
  { title: '协议', key: 'protocol', width: 78, ellipsis: true },
  { title: '发生时间', key: 'time', width: 180, className: 'technical' },
  { title: '操作', key: 'action', width: 68, fixed: 'right' as const },
];
const columns = computed<TableColumnType<Alert>[]>(() =>
  props.assignable
    ? [
        ...baseColumns.slice(0, 4),
        { title: '处理状态', key: 'workflow', width: 92 },
        { title: '责任人', dataIndex: ['workflow', 'owner_name'], width: 96, ellipsis: true },
        ...baseColumns.slice(4),
      ]
    : baseColumns,
);
const selection = computed<TableProps<Alert>['rowSelection']>(() =>
  props.assignable
    ? {
        selectedRowKeys: props.checked ?? [],
        getCheckboxProps: alert => ({
          disabled: !alert.workflow || alert.workflow.status === 'expired' || alert.workflow.status === 'closed',
          'aria-label': '选择告警 ' + alert.event_id,
        }),
        onChange: keys => emit('checked', keys.map(String).slice(0, 50)),
      }
    : undefined,
);
</script>
<template>
  <ListTable
    :columns="columns"
    :data-source="result.items"
    row-key="event_id"
    :row-selection="selection"
    :scroll="{ x: assignable ? 1320 : 1096 }"
  >
    <template #bodyCell="{ column, record }">
      <button
        v-if="column.key === 'name'"
        type="button"
        class="record-link"
        :title="record.rule.name || '未命名检测规则'"
        @click="emit('view', record)"
      >
        {{ record.rule.name || '未命名检测规则' }}
      </button>
      <StatusTag
        v-else-if="column.key === 'severity'"
        :tone="statusTone(alertSeverityTones, record.severity)"
        :value="labels[record.severity] || labels.unknown"
      />
      <StatusTag
        v-else-if="column.key === 'workflow' && record.workflow"
        :tone="record.workflow.status === 'expired' ? 'neutral' : assessmentStatusTones[record.workflow.status]"
        :value="record.workflow.status === 'expired' ? '已过期' : assessmentStatuses[record.workflow.status]"
      />
      <template v-else-if="column.key === 'protocol'">{{
        record.network.protocol || record.network.transport || '未提供'
      }}</template>
      <template v-else-if="column.key === 'time'">{{ formatTime(record['@timestamp']) }}</template>
      <button v-else-if="column.key === 'action'" type="button" class="record-link" @click="emit('view', record)">
        查看
      </button>
    </template>
  </ListTable>
  <ListPager
    :page="result.page"
    :page-size="result.page_size"
    :total="Math.min(result.total, 10000)"
    @change="(page, size) => emit('page', page, size)"
  />
</template>
