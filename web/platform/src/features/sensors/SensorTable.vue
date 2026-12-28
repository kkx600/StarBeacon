<script setup lang="ts">
import { Popconfirm as APopconfirm } from 'ant-design-vue';
import type { Sensor } from '@starbeacon/shared/types.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { interfaceTotal, mirrorInterfaces } from '@starbeacon/shared/hostMetrics.ts';
import { formatBitRate } from '@starbeacon/shared/utils/format.ts';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { sensorConnectionTones, statusTone } from '@starbeacon/shared/statusTones.ts';
import { LockOutlined } from '@ant-design/icons-vue';
import { connectionTitle, consoleHint, openCollector } from './connection';
import SensorHealthTag from './SensorHealthTag.vue';
const props = defineProps<{ items: readonly Sensor[]; admin: boolean; saving: boolean }>();
const emit = defineEmits<{ view: [sensor: Sensor]; toggle: [sensor: Sensor]; edit: [sensor: Sensor] }>();
function action(kind: 'view' | 'toggle' | 'edit', id: string) {
  const sensor = props.items.find(item => item.id === id);
  if (sensor) {
    if (kind === 'view') emit('view', sensor);
    else if (kind === 'edit') emit('edit', sensor);
    else emit('toggle', sensor);
  }
}
const labels = { online: '在线', offline: '离线', disabled: '停用' };
// 离线探针的数值是断开前的旧观测，不作为当前运行数据显示。
function mirrorRate(sensor: Sensor) {
  const rate = interfaceTotal(sensor.health.metrics, mirrorInterfaces(sensor.health.capture));
  return sensor.status === 'online' && rate ? formatBitRate(rate.rx_bps) : '—';
}
const percent = (sensor: Sensor, value?: number | null, digits = 0) =>
  sensor.status === 'online' && typeof value === 'number' ? value.toFixed(digits) + '%' : '—';
const columns = [
  { title: '探针编号', dataIndex: 'id', width: 145, className: 'technical', ellipsis: true },
  { title: '探针名称', key: 'name', width: 130, ellipsis: true },
  { title: '连接状态', key: 'status', width: 78 },
  { title: '健康状态', key: 'health', width: 100 },
  { title: '通信加密', key: 'connection', width: 92 },
  { title: '镜像流量', key: 'mirror', width: 106, align: 'right' as const },
  { title: '丢包率', key: 'drop', width: 70, align: 'right' as const },
  { title: 'CPU', key: 'cpu', width: 54, align: 'right' as const },
  { title: '内存', key: 'memory', width: 54, align: 'right' as const },
  { title: '磁盘', key: 'disk', width: 54, align: 'right' as const },
  { title: '分组', key: 'group', width: 100, ellipsis: true, optional: 1 },
  { title: '站点', key: 'site', width: 98, ellipsis: true, optional: 1 },
  { title: '版本', key: 'version', width: 110, ellipsis: true, optional: 1 },
  { title: '最后观测时间', key: 'seen', width: 150 },
  { title: '操作', key: 'action', width: 250, fixed: 'right' as const },
];
</script>
<template>
  <ListTable :columns="columns" :data-source="[...items]" :scroll="{ x: 1591 }">
    <template #bodyCell="{ column, record }">
      <button
        v-if="column.key === 'name'"
        type="button"
        class="record-link"
        :title="record.name"
        @click="action('view', record.id)"
      >
        {{ record.name }}
      </button>
      <StatusTag
        v-else-if="column.key === 'status'"
        :tone="statusTone(sensorConnectionTones, record.status)"
        :value="labels[record.status]"
      />
      <span v-else-if="column.key === 'connection'" :title="connectionTitle(record)">
        <span v-if="record.connection" class="sensor-secure"><LockOutlined /> {{ record.connection.tls_version }}</span
        ><template v-else>—</template>
      </span>
      <strong v-else-if="column.key === 'mirror'" class="sensor-rate">{{ mirrorRate(record) }}</strong>
      <span v-else-if="column.key === 'group'" :title="record.group_name">{{
        record.group_name || (record.group_id ? '分组名称待核查' : '未分组')
      }}</span>
      <span v-else-if="column.key === 'site'" :title="record.site">{{ record.site || '未填写站点' }}</span>
      <template v-else-if="column.key === 'version'">{{ record.health.version || '无数据' }}</template>
      <template v-else-if="column.key === 'drop'">{{
        percent(record, record.health_summary?.drop_percent, 2)
      }}</template>
      <template v-else-if="column.key === 'cpu'">{{ percent(record, record.health.cpu_percent) }}</template>
      <template v-else-if="column.key === 'memory'">{{ percent(record, record.health.memory_percent) }}</template>
      <template v-else-if="column.key === 'disk'">{{ percent(record, record.health.disk_percent) }}</template>
      <SensorHealthTag v-else-if="column.key === 'health'" :summary="record.health_summary" />
      <template v-else-if="column.key === 'seen'">{{ formatTime(record.last_seen) }}</template>
      <div v-else-if="column.key === 'action'" class="table-row-actions">
        <a-button
          v-if="admin"
          type="link"
          size="small"
          :disabled="!record.console"
          :title="consoleHint(record)"
          @click="openCollector(record)"
          >进入采集器</a-button
        ><a-button type="link" size="small" @click="action('view', record.id)">查看</a-button
        ><a-button
          v-if="admin"
          type="link"
          size="small"
          :disabled="saving || !record.metadata_revision"
          @click="action('edit', record.id)"
          >编辑</a-button
        ><a-popconfirm
          v-if="admin && !record.lifecycle_state"
          ok-text="确定"
          cancel-text="取消"
          :title="record.active ? '停用后将拒绝探针上报和控制连接，确认停用？' : '确认启用此探针？'"
          @confirm="action('toggle', record.id)"
          ><a-button type="link" size="small" :disabled="saving">{{
            record.active ? '停用' : '启用'
          }}</a-button></a-popconfirm
        >
      </div>
    </template>
  </ListTable>
</template>
<style scoped>
.sensor-secure {
  color: var(--success);
  white-space: nowrap;
}
.sensor-rate {
  font-weight: 600;
}
</style>
