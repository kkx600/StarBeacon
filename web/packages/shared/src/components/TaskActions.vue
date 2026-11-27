<script setup lang="ts">
import { Popconfirm as APopconfirm } from 'ant-design-vue';
import type { SensorTask } from '../types';
import { createsResponseLease, type LeaseFollowUp } from '../response';
defineProps<{
  task: SensorTask;
  cancellable?: boolean;
  reconcilable?: boolean;
  responseable?: boolean;
  saving?: boolean;
  local?: boolean;
}>();
const emit = defineEmits<{
  cancel: [task: SensorTask];
  reconcile: [task: SensorTask];
  response: [task: SensorTask, kind: LeaseFollowUp];
}>();
</script>
<template>
  <div class="table-row-actions">
    <template
      v-if="
        responseable &&
        !local &&
        createsResponseLease(task.kind) &&
        task.response_action &&
        task.delivery_count > 0 &&
        ['succeeded', 'unknown', 'failed'].includes(task.state)
      "
    >
      <a-button
        type="link"
        size="small"
        :disabled="saving"
        @click="emit('response', task, task.response_action.host ? 'response.isolation.read' : 'response.read')"
        >回读</a-button
      >
      <a-popconfirm
        :title="
          task.response_action.host
            ? `解除终端 ${task.response_action.host.host_id} 的原隔离租约？`
            : `解除原封禁任务的独立租约？目标 ${task.response_action.target_ip}；其他租约保持有效。`
        "
        ok-text="提交解除"
        cancel-text="取消"
        @confirm="emit('response', task, task.response_action.host ? 'response.release' : 'response.revoke')"
        ><a-button type="link" size="small" :disabled="saving">{{
          task.response_action.host ? '解除隔离' : '解除'
        }}</a-button></a-popconfirm
      >
    </template>
    <a-popconfirm
      v-if="cancellable && task.state === 'queued' && task.delivery_count === 0"
      title="取消尚未投递的任务？已投递任务需等待设备回执。"
      ok-text="确定"
      cancel-text="取消"
      @confirm="emit('cancel', task)"
      ><a-button type="link" size="small" :disabled="saving">取消</a-button></a-popconfirm
    >
    <a-popconfirm
      v-if="reconcilable && !local && task.kind === 'rules.apply' && task.state === 'unknown' && !task.rule_resolution"
      title="重新装载当前登记规则，回读引擎后保存核实结果。"
      ok-text="提交核实"
      cancel-text="取消"
      @confirm="emit('reconcile', task)"
      ><a-button type="link" size="small" :disabled="saving">核实规则</a-button></a-popconfirm
    >
  </div>
</template>
