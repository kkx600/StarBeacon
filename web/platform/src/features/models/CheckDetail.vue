<script setup lang="ts">
import { statusTerms } from '@starbeacon/shared/terms.ts';
import { Modal, Descriptions, DescriptionsItem, Select, Checkbox, Input } from 'ant-design-vue';
import { computed, reactive, shallowRef, watch } from 'vue';
import { formatTime } from '@starbeacon/shared/types.ts';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import PageHelp from '@starbeacon/shared/components/PageHelp.vue';
import { statusTone } from '@starbeacon/shared/statusTones.ts';
import {
  checkNames,
  checkTones,
  evaluationLabels,
  formatModelCost,
  generativeProvider,
  modelProbes,
  resultNames,
  type ModelProvider,
  type ModelProbe,
  type ModelEvaluationInput,
} from './models';
const props = defineProps<{ record: ModelProvider | null; pending?: boolean; error?: string }>();
const emit = defineEmits<{
  close: [];
  probe: [record: ModelProvider, purpose: ModelProbe, evaluation?: ModelEvaluationInput];
}>();
const domainOpen = shallowRef(false);
const evaluation = reactive<ModelEvaluationInput>({
  sample_id: '',
  observation: '',
  expected: '',
  allow_context: false,
});
// 图片识别和联网只在配置中开启后才能验证。
const capabilities = computed(() => {
  const list: ModelProbe[] = ['structured', 'stream', 'tool'];
  if (props.record?.vision) list.push('vision');
  if (props.record?.web_search) list.push('search');
  return list;
});
watch(
  () => props.record?.id,
  () => {
    domainOpen.value = false;
    Object.assign(evaluation, { sample_id: '', observation: '', expected: '', allow_context: false });
  },
);
function evaluate() {
  if (
    !props.record ||
    !evaluation.allow_context ||
    !evaluation.expected ||
    !evaluation.sample_id.trim() ||
    !evaluation.observation.trim()
  )
    return;
  emit('probe', props.record, 'domain', {
    ...evaluation,
    sample_id: evaluation.sample_id.trim(),
    observation: evaluation.observation.trim(),
  });
}
const count = (value: number | undefined) =>
  value === undefined ? '无数据' : new Intl.NumberFormat('zh-CN').format(value);
</script>
<template>
  <Modal
    :open="!!record"
    :width="680"
    :footer="null"
    :closable="!pending"
    :keyboard="!pending"
    :mask-closable="!pending"
    @cancel="emit('close')"
  >
    <template #title>
      <span class="heading-with-help"
        >能力验证与结果
        <PageHelp title="模型连接验证">
          <p>验证以固定文本检查接口响应。安全研判评测另行执行。</p>
          <p>结果未知时，请先核对提供方调用记录再发起验证。</p>
        </PageHelp>
      </span>
    </template>
    <template v-if="record">
      <a-alert v-if="error" type="error" class="section-gap" show-icon :message="error" />
      <a-alert
        v-if="record.check && record.check.provider_revision !== record.revision"
        type="warning"
        message="验证结果对应历史配置，当前配置待验证。"
        show-icon
        class="section-gap"
      />
      <Descriptions bordered :column="1" size="small"
        ><DescriptionsItem label="提供方">{{ record.name }}</DescriptionsItem
        ><DescriptionsItem label="当前配置修订">{{ record.revision }}</DescriptionsItem
        ><DescriptionsItem label="验证状态">
          <StatusTag
            :tone="record.check ? statusTone(checkTones, record.check.state) : statusTerms.待验证"
            :value="record.check ? (checkNames[record.check.state] ?? '其他处理状态') : '待验证'"
          /> </DescriptionsItem
        ><template v-if="record.check"
          ><DescriptionsItem label="验证配置修订">{{ record.check.provider_revision }}</DescriptionsItem
          ><DescriptionsItem label="处理说明">{{
            resultNames[record.check.result.code] ?? '未提供处理说明'
          }}</DescriptionsItem
          ><DescriptionsItem label="返回模型">{{ record.check.result.returned_model ?? '无数据' }}</DescriptionsItem
          ><DescriptionsItem label="请求开始">{{ formatTime(record.check.created_at) }}</DescriptionsItem
          ><DescriptionsItem label="请求结束">{{ formatTime(record.check.finished_at) }}</DescriptionsItem
          ><DescriptionsItem label="请求耗时">{{
            record.check.result.duration_ms == null ? '无数据' : count(record.check.result.duration_ms) + ' ms'
          }}</DescriptionsItem
          ><DescriptionsItem label="HTTP 状态">{{ record.check.result.http_status ?? '无数据' }}</DescriptionsItem
          ><DescriptionsItem label="输入 / 输出 / 总 Token">{{
            record.check.result.usage
              ? [
                  record.check.result.usage.input_tokens,
                  record.check.result.usage.output_tokens,
                  record.check.result.usage.total_tokens,
                ]
                  .map(count)
                  .join(' / ')
              : '无数据'
          }}</DescriptionsItem
          ><DescriptionsItem v-if="record.check.result.cost" label="计量费用">{{
            formatModelCost(record.check.result.cost)
          }}</DescriptionsItem>
        </template></Descriptions
      >
      <div class="filter-actions section-gap">
        <a-button
          v-for="purpose in generativeProvider(record) ? capabilities : []"
          :key="purpose"
          :disabled="pending"
          @click="emit('probe', record, purpose)"
          >{{ modelProbes[purpose] }}</a-button
        >
        <a-button :disabled="pending || !record.enabled" @click="domainOpen = !domainOpen">领域评测</a-button>
      </div>
      <dl v-if="record.probes?.length" class="probe-results section-gap">
        <template v-for="probe in record.probes" :key="probe.id">
          <dt>{{ modelProbes[probe.purpose ?? 'connection'] }}</dt>
          <dd>
            <StatusTag :tone="statusTone(checkTones, probe.state)" :value="checkNames[probe.state] ?? '其他处理状态'" />
            {{ resultNames[probe.result.code] }}
            <template v-if="probe.result.evaluation">
              · {{ probe.result.evaluation.sample_id }} · 应为
              {{ evaluationLabels[probe.result.evaluation.expected] }} · 结果
              {{ evaluationLabels[probe.result.evaluation.observed] ?? '无数据' }}
            </template>
            <template v-if="probe.result.cost"> · {{ formatModelCost(probe.result.cost) }}</template>
          </dd>
        </template>
      </dl>
      <a-form v-if="domainOpen" :model="evaluation" layout="vertical" :disabled="pending" @finish="evaluate">
        <a-form-item label="样本编号" html-for="model-probe-sample"
          ><a-input id="model-probe-sample" v-model:value="evaluation.sample_id" :maxlength="64"
        /></a-form-item>
        <a-form-item label="已核验标签" html-for="model-probe-label"
          ><Select
            id="model-probe-label"
            v-model:value="evaluation.expected"
            :options="Object.entries(evaluationLabels).map(([value, label]) => ({ value, label }))"
        /></a-form-item>
        <a-form-item label="样本观测" html-for="model-probe-content"
          ><Input.TextArea id="model-probe-content" v-model:value="evaluation.observation" :rows="3" :maxlength="4000"
        /></a-form-item>
        <Checkbox v-model:checked="evaluation.allow_context">同意将样本观测发送给所选模型</Checkbox>
        <div class="filter-actions section-gap">
          <a-button type="primary" html-type="submit" :disabled="!evaluation.allow_context" :loading="pending"
            >提交评测</a-button
          >
        </div>
      </a-form>
    </template></Modal
  >
</template>
<style scoped>
.probe-results {
  display: grid;
  grid-template-columns: max-content minmax(0, 1fr);
  gap: var(--field-gap);
}
.probe-results dd {
  margin: 0;
}
</style>
