<script setup lang="ts">
import { computed } from 'vue';
import { Modal } from 'ant-design-vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import PageHelp from '@starbeacon/shared/components/PageHelp.vue';
import MetricBar from '@starbeacon/shared/components/MetricBar.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { tablePagination } from '@starbeacon/shared/pagination.ts';
import { modelJobTones, statusTone } from '@starbeacon/shared/statusTones.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { formatModelCost, resultNames } from '../models/models';
import { countText } from '../overview/overview';
import AnswerText from './AnswerText.vue';
import {
  analysisCodes,
  analysisFacts,
  draftStepNames,
  kindNames,
  stateNames,
  totalAlerts,
  working,
  type AnalysisJob,
} from './analysis';
const props = defineProps<{ open: boolean; job: AnalysisJob | null; loading: boolean; error: string; busy: boolean }>();
const emit = defineEmits<{ close: []; retry: []; cancel: [id: string] }>();
const facts = computed(() => (props.job ? analysisFacts(props.job) : []));
const draft = computed(() => props.job?.request.purpose === 'playbook_draft');
const factColumns = [
  { title: '来源编号', dataIndex: 'id', width: 192, className: 'technical', ellipsis: true },
  { title: '统计项', dataIndex: 'label', width: 218, ellipsis: true },
  { title: '统计值', dataIndex: 'value', width: 300, ellipsis: true },
];
const metrics = computed(() => {
  const job = props.job;
  if (!job) return [];
  const inventory = job.evidence.segments.at(-1)?.inventory;
  return [
    { label: '已索引告警', value: countText(totalAlerts(job)) },
    { label: '登记资产（生成时）', value: inventory ? countText(inventory.assets) : '—' },
    { label: '在线探针（生成时）', value: inventory ? countText(inventory.online) : '—' },
  ];
});
</script>
<template>
  <Modal
    :open="open"
    :title="
      job
        ? `${kindNames[job.request.kind]} · ${job.request.kind === 'chat' ? '分析记录' : job.request.period}`
        : '分析结果'
    "
    :width="880"
    :footer="null"
    @cancel="emit('close')"
  >
    <StatePanel :loading="loading && !job" :error="!job ? error : ''" :empty="false" @retry="emit('retry')"
      ><template v-if="job">
        <a-alert
          v-if="error"
          type="error"
          :message="`${error}。当前显示上次成功读取的结果。`"
          show-icon
          class="section-gap"
        />
        <div class="filter-actions section-gap">
          <StatusTag
            :tone="statusTone(modelJobTones, job.state)"
            :value="stateNames[job.state] ?? '其他处理状态'"
          /><span class="muted">修订 {{ job.revision }} · {{ formatTime(job.created_at) }}</span
          ><a-button :loading="loading" :disabled="busy || loading" @click="emit('retry')">刷新结果</a-button
          ><a-button
            v-if="working(job.state)"
            danger
            :disabled="busy || job.cancel_requested"
            @click="emit('cancel', job.id)"
            >{{ job.cancel_requested ? '取消请求已提交' : '取消分析' }}</a-button
          >
        </div>
        <p class="page-description section-gap">
          {{
            analysisCodes[job.result.code] ?? resultNames[job.result.code] ?? '未提供处理说明'
          }}。提供方受理和用量以实际返回为准。
        </p>
        <a-alert
          v-if="job.state === 'uncertain' || (job.cancel_requested && working(job.state))"
          type="warning"
          message="请求可能已由提供方执行，取消不保证停止计费；未确认结果不会自动重试。"
          show-icon
          class="section-gap"
        />
        <MetricBar v-if="!draft" :items="metrics" />
        <p v-if="!draft" class="muted">
          统计范围：{{ formatTime(job.evidence.window.start) }} — {{ formatTime(job.evidence.window.end) }} ·
          {{ job.request.timezone || 'UTC' }}
        </p>
        <section v-if="job.answer" class="analysis-narrative">
          <h2>{{ draft ? '处置编排草稿' : job.answer.text ? '模型回答' : '模型概述' }}</h2>
          <AnswerText v-if="job.answer.text" :text="job.answer.text" :sources="facts" />
          <p v-else>{{ job.answer.summary }}</p>
          <ol v-if="job.answer.steps">
            <li v-for="(item, index) in job.answer.steps" :key="index">
              <strong>{{ draftStepNames[item.kind] }}</strong> {{ item.description }}
            </li>
          </ol>
          <template
            v-else-if="!job.answer.text"
            v-for="group in [
              { label: '统计观察', items: job.answer.observations },
              { label: '调查建议', items: job.answer.recommendations },
            ]"
            :key="group.label"
            ><h2>{{ group.label }}</h2>
            <p v-if="!group.items.length" class="muted">暂无内容</p>
            <div v-for="(item, index) in group.items" :key="index">
              <p>{{ item.text }}</p>
              <small class="muted">来源：{{ item.sources.join('、') }}</small>
            </div></template
          >
        </section>
        <a-alert
          v-else-if="!working(job.state)"
          type="info"
          :message="draft ? '模型未生成编排草稿。' : '智能总结未返回，完整统计来源仍可复核。'"
          show-icon
          class="section-gap"
        />
        <div v-if="!draft" class="heading-with-help">
          <h2>统计来源</h2>
          <PageHelp title="统计来源">
            <p>统计快照仅记录已索引告警。检测结论与周期覆盖率需独立核对，模型建议需人工复核。</p>
          </PageHelp>
        </div>
        <ListTable
          v-if="!draft"
          :data-source="facts"
          :columns="factColumns"
          :pagination="tablePagination()"
          :scroll="{ x: 710 }"
        />
        <dl class="analysis-metadata">
          <dt>分析标识</dt>
          <dd>{{ job.id }}</dd>
          <dt>输入 Token / 输出 Token / 总 Token</dt>
          <dd>
            {{
              job.result.usage
                ? `${job.result.usage.input_tokens} / ${job.result.usage.output_tokens} / ${job.result.usage.total_tokens}`
                : '无数据'
            }}
          </dd>
          <dt>模型处理耗时</dt>
          <dd>{{ job.result.duration_ms == null ? '无数据' : `${job.result.duration_ms} ms` }}</dd>
          <template v-if="job.result.cost">
            <dt>计量费用</dt>
            <dd>{{ formatModelCost(job.result.cost) }}</dd>
          </template>
          <dt>模型标识</dt>
          <dd>{{ job.result.returned_model ?? (job.request.provider_id || '未调用模型') }}</dd>
          <dt>快照 SHA-256</dt>
          <dd>{{ job.evidence.sha256 }}</dd>
          <dt>保留至</dt>
          <dd>{{ formatTime(job.expires_at) }}</dd>
        </dl>
        <p v-for="limit in job.evidence.segments[0]?.limitations ?? []" :key="limit" class="muted">{{ limit }}</p>
      </template></StatePanel
    >
  </Modal>
</template>
<style scoped>
.analysis-narrative p {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
.analysis-narrative > div {
  padding: 8px 0;
  border-bottom: 1px solid var(--line);
}
h2 {
  font-size: 16px;
  margin: 12px 0 8px;
}
.analysis-metadata {
  display: grid;
  grid-template-columns: minmax(150px, 1fr) minmax(0, 2fr);
  gap: 8px;
  margin: 12px 0;
}
.analysis-metadata dt {
  color: var(--muted);
}
.analysis-metadata dd {
  margin: 0;
  overflow-wrap: anywhere;
}
</style>
