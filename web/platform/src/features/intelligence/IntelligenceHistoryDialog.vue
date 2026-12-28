<script setup lang="ts">
import { computed, reactive, ref } from 'vue';
import { Modal as AModal, Select as ASelect } from 'ant-design-vue';
import SensorField from '@starbeacon/shared/components/SensorField.vue';
import TimeRangeField from '@starbeacon/shared/components/TimeRangeField.vue';
import { datasets, useIntelAction, type Hunt, type Source } from './intelligence';

const props = defineProps<{ sources: Source[]; sourceId?: string }>();
const emit = defineEmits<{ close: []; created: [hunt: Hunt] }>();
const action = useIntelAction();
const { busy, error } = action;
function localDate(date: Date) {
  return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 19);
}
const now = Date.now();
const form = reactive({
  start: localDate(new Date(now - 3600000)),
  end: localDate(new Date(now - 1000)),
  dataset: 'alerts' as Hunt['dataset'],
  source: props.sourceId ?? '',
  sensor: '',
});
const invalid = ref('');
const datasetsOptions = Object.entries(datasets).map(([value, label]) => ({ value, label }));
const sourcesOptions = computed(() => [
  { value: '', label: '全部启用的情报源' },
  ...props.sources
    .filter(source => source.state === 'active')
    .map(source => ({ value: source.id, label: source.name })),
]);
async function create() {
  const start = new Date(form.start),
    end = new Date(form.end);
  invalid.value = '';
  if (
    !Number.isFinite(start.getTime()) ||
    !Number.isFinite(end.getTime()) ||
    end <= start ||
    end.getTime() > Date.now() ||
    end.getTime() - start.getTime() > 7 * 86400000
  ) {
    invalid.value = '请选择已经结束的时间范围，最长为 7 天';
    return;
  }
  const hunt = await action.submit<Hunt>('/history', {
    start: start.toISOString(),
    end: end.toISOString(),
    dataset: form.dataset,
    ...(form.source ? { source_id: form.source } : {}),
    ...(form.dataset === 'context' && form.sensor.trim() ? { sensor_id: form.sensor.trim() } : {}),
  });
  if (hunt) emit('created', hunt);
}
function close() {
  if (!busy.value) emit('close');
}
</script>

<template>
  <a-modal
    :open="true"
    title="创建回溯"
    :width="600"
    :closable="!busy"
    :mask-closable="!busy"
    :keyboard="!busy"
    @cancel="close"
  >
    <a-alert v-if="error || invalid" type="error" show-icon :message="error || invalid" class="form-feedback" />
    <a-form layout="vertical" class="intelligence-scope">
      <a-form-item label="数据集" html-for="intel-history-dataset">
        <a-select id="intel-history-dataset" v-model:value="form.dataset" :options="datasetsOptions" :disabled="busy" />
      </a-form-item>
      <a-form-item label="情报源" html-for="intel-history-source">
        <a-select id="intel-history-source" v-model:value="form.source" :options="sourcesOptions" :disabled="busy" />
      </a-form-item>
      <TimeRangeField
        v-model:start="form.start"
        v-model:end="form.end"
        id-prefix="intel-window"
        :disabled="busy"
        required
      />
      <a-form-item v-if="form.dataset === 'context'" class="wide" label="探针（可选）" html-for="intel-history-sensor">
        <SensorField id="intel-history-sensor" v-model="form.sensor" label="回溯探针" :disabled="busy" />
      </a-form-item>
    </a-form>
    <div class="scope-limit">提交时固定情报版本。每项任务最多扫描 5,000 条已索引记录。</div>
    <template #footer>
      <a-button :disabled="busy" @click="close">关闭</a-button>
      <a-button type="primary" :loading="busy" @click="create">创建回溯</a-button>
    </template>
  </a-modal>
</template>

<style scoped>
.intelligence-scope {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  column-gap: var(--field-gap);
}
.wide {
  grid-column: 1 / -1;
}
.scope-limit {
  color: var(--muted);
}
.form-feedback {
  margin-bottom: var(--field-gap);
}
</style>
