<script setup lang="ts">
import { onMounted, onScopeDispose, shallowRef } from 'vue';
import { Alert, Button, type TableColumnType } from 'ant-design-vue';
import { useConfirm, useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { formatTime } from '@starbeacon/shared/types.ts';
import {
  readCalibrations,
  resumeCalibration,
  type CalibrationDirectory,
  type ModelCalibration,
} from '../decisions/automation';

defineProps<{ admin: boolean }>();
const feedback = useFeedback();
const dialogs = useConfirm();
const directory = shallowRef<CalibrationDirectory>();
const loading = shallowRef(true);
const error = shallowRef('');
const actionError = shallowRef('');
let reader: AbortController | undefined;
const columns: TableColumnType<ModelCalibration>[] = [
  { key: 'model', title: '模型', width: 190 },
  { key: 'state', title: '状态', width: 130 },
  { key: 'samples', title: '人工结论', width: 130 },
  { key: 'bands', title: '自报分数与实际准确率', width: 250 },
  { key: 'recent', title: '最近表现', width: 190 },
  { key: 'action', title: '操作', width: 118, fixed: 'right' },
];
const percent = (value: number) => (value * 100).toFixed(0) + '%';
const state = (item: ModelCalibration) =>
  item.suspended_at
    ? ({ value: '已改为人工确认', tone: 'danger' } as const)
    : item.report.qualified
      ? ({ value: '已按结论换算', tone: 'success' } as const)
      : ({ value: '结论不足', tone: 'neutral' } as const);

async function load() {
  reader?.abort();
  const request = new AbortController();
  reader = request;
  loading.value = true;
  error.value = '';
  try {
    const data = await readCalibrations(request.signal);
    if (!request.signal.aborted) directory.value = data;
  } catch (cause) {
    if (!request.signal.aborted) error.value = cause instanceof Error ? cause.message : '研判准确率读取失败。';
  } finally {
    if (reader === request) loading.value = false;
  }
}
function resume(item: ModelCalibration) {
  dialogs.confirm({
    title: `恢复 ${item.provider_name} 的自动处置？`,
    content: '最近的判断明显不如此前准确。恢复后，场景重新按有效级别自动执行，新的人工结论仍然变差时会再次停用。',
    okText: '恢复',
    cancelText: '取消',
    onOk: async () => {
      actionError.value = '';
      try {
        await resumeCalibration(item);
        feedback.success('已恢复自动处置');
      } catch (cause) {
        actionError.value = cause instanceof Error ? cause.message : '提交结果待核对，请刷新。';
      }
      await load();
    },
  });
}
onMounted(load);
onScopeDispose(() => reader?.abort());
</script>

<template>
  <section class="panel table-panel">
    <div class="table-toolbar">
      <h2>研判准确率</h2>
      <Button :loading="loading" @click="load">刷新准确率</Button>
    </div>
    <p class="muted calibration-note">
      模型判为真实攻击、随后由人工确认或判为误报的告警用来核实准确率。达到
      {{ directory?.required_samples ?? 50 }}
      条后，置信度按实际准确率换算；最近的判断明显变差时，自动处置改为人工确认。
    </p>
    <Alert v-if="actionError" show-icon type="error" :message="actionError" class="calibration-error" />
    <StatePanel
      :loading="loading && !directory"
      :error="error"
      :empty="!directory?.items.length"
      description="还没有可用于核实准确率的人工结论。"
      @retry="load"
    >
      <ListTable
        :columns="columns"
        :data-source="directory?.items ?? []"
        :row-key="item => item.provider_id + '/' + item.provider_revision"
        :scroll="{ x: 1008 }"
      >
        <template #bodyCell="{ column, record }">
          <template v-if="column.key === 'model'">
            <div>{{ record.provider_name }}</div>
            <small class="muted">修订 {{ record.provider_revision }}{{ record.current ? ' · 正在使用' : '' }}</small>
          </template>
          <StatusTag v-else-if="column.key === 'state'" v-bind="state(record)" />
          <template v-else-if="column.key === 'samples'">
            {{ record.report.correct }} / {{ record.report.samples }} 条正确
          </template>
          <template v-else-if="column.key === 'bands'">
            <span v-if="!record.report.bands.length" class="muted">
              还差 {{ Math.max(0, (directory?.required_samples ?? 50) - record.report.samples) }} 条
            </span>
            <div v-for="band in record.report.bands" :key="band.from">
              {{ percent(band.from) }}–{{ percent(band.to) }} → {{ percent(band.accuracy) }}
              <small class="muted">{{ band.samples }} 条</small>
            </div>
          </template>
          <template v-else-if="column.key === 'recent'">
            <template v-if="record.report.recent_samples">
              <div>
                {{ percent(record.report.recent_accuracy) }}，预期 {{ percent(record.report.expected_accuracy) }}
              </div>
              <small class="muted">
                {{
                  record.suspended_at
                    ? formatTime(record.suspended_at) + ' 停用'
                    : '最近 ' + record.report.recent_samples + ' 条'
                }}
              </small>
            </template>
            <span v-else class="muted">结论不足</span>
          </template>
          <template v-else-if="column.key === 'action'">
            <Button v-if="admin && record.suspended_at" type="link" size="small" @click="resume(record)"
              >恢复自动处置</Button
            >
          </template>
        </template>
      </ListTable>
    </StatePanel>
  </section>
</template>

<style scoped>
.calibration-note {
  margin: 0;
  padding: 0 var(--panel-inset) var(--related-gap);
}
.calibration-error {
  margin: 0 var(--panel-inset) var(--related-gap);
}
</style>
