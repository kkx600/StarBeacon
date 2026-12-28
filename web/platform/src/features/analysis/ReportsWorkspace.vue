<script setup lang="ts">
import RefreshControl from '@starbeacon/shared/components/RefreshControl.vue';
import { usePageTitle } from '@starbeacon/shared/utils/usePageTitle.ts';
const pageTitle = usePageTitle('报告中心');
import { computed, inject, ref, watch } from 'vue';
import { routeLocationKey } from 'vue-router';
import { Modal, Select, Checkbox, Popconfirm } from 'ant-design-vue';
import { useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { modelJobTones, statusTone } from '@starbeacon/shared/statusTones.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { useModels } from '../models/useModels';
import { generativeProvider, defaultProvider } from '../models/models';
import { blankRequest, kindNames, stateNames, publicationLabels, validPublication, working } from './analysis';
import type { AnalysisSummary, ReportPublicationAction, ReportPublicationState } from './analysis';
import { useAnalysis } from './useAnalysis';
import ReportDownload from './ReportDownload.vue';
import { session } from '../../session';
const message = useFeedback();
const route = inject(routeLocationKey, undefined);
const linkedReport = computed(() => {
  const id = route?.query.download;
  return typeof id === 'string' && /^[a-z0-9][a-z0-9_-]{0,63}$/.test(id) ? id : '';
});
const readOnly = computed(() => !!session.current.value?.access && session.current.value.role !== 'admin');
const models = useModels(() => !readOnly.value),
  state = useAnalysis('reports'),
  { items, next, cursors, pageSize, pending, error, busy, actionError, unconfirmed } = state;
const open = ref(false),
  kind = ref<'daily' | 'weekly' | 'monthly' | 'topic'>('daily'),
  period = ref(new Date(Date.now() - 86400000).toLocaleDateString('en-CA', { timeZone: 'Asia/Shanghai' })),
  timezone = ref('Asia/Shanghai'),
  title = ref(''),
  start = ref(''),
  end = ref(''),
  provider = ref(''),
  allowed = ref(false);
const changing = ref('');
const topic = computed(() => kind.value === 'topic');
const validWindow = computed(
  () => Date.parse(end.value) > Date.parse(start.value) && Date.parse(end.value) <= Date.now(),
);
const validFields = computed(() =>
  topic.value ? !!title.value.trim() && validWindow.value : !!period.value && !!timezone.value,
);
const publicationTones = { draft: 'neutral', pending: 'warning', approved: 'success', published: 'success' } as const;
const providers = computed(() => models.items.value.filter(generativeProvider));
watch(
  () => defaultProvider(models.routes.value, 'report', providers.value)?.id,
  id => {
    if (id && !provider.value) provider.value = id;
  },
);
watch(
  () => [
    kind.value,
    period.value,
    timezone.value,
    title.value,
    start.value,
    end.value,
    provider.value,
    providers.value.find(p => p.id === provider.value)?.revision,
  ],
  () => {
    allowed.value = false;
  },
);
const columns = [
  { title: '报告编号', dataIndex: 'id', width: 150, className: 'technical', ellipsis: true },
  { title: '报告类型', key: 'kind', width: 108 },
  { title: '报告名称', key: 'name', width: 180, ellipsis: true },
  { title: '修订', dataIndex: 'revision', width: 62 },
  { title: '状态', key: 'state', width: 122 },
  { title: '发布状态', key: 'publication', width: 100 },
  { title: '统计开始时间', key: 'start', width: 172, optional: 3 },
  { title: '统计结束时间', key: 'end', width: 172, optional: 3 },
  { title: '生成时间', key: 'time', width: 172 },
  { title: '操作', key: 'action', width: 198, fixed: 'right' as const },
];
async function generate() {
  if (busy.value) return;
  let job;
  if (unconfirmed.value) job = await state.confirm();
  else {
    const r = blankRequest(kind.value);
    if (!validFields.value) return;
    if (topic.value) {
      r.title = title.value.trim();
      r.window = { start: new Date(start.value).toISOString(), end: new Date(end.value).toISOString() };
      r.timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'Asia/Shanghai';
    } else {
      r.period = period.value;
      r.timezone = timezone.value;
    }
    if (provider.value) {
      const p = providers.value.find(row => row.id === provider.value);
      if (!p) return;
      r.provider_id = p.id;
      r.provider_revision = p.revision;
      r.allow_context = allowed.value;
    }
    job = await state.submit(r);
  }
  if (job) {
    open.value = false;
    allowed.value = false;
    message.success('报告已开始生成');
  }
}
function publication(row: AnalysisSummary): ReportPublicationState {
  return row.publication_state ?? 'draft';
}
async function changePublication(row: AnalysisSummary, action: ReportPublicationAction) {
  if (changing.value) return;
  changing.value = row.id;
  try {
    const reply = await session.api.request<{ state: string }>(
      `/analysis/jobs/${encodeURIComponent(row.id)}/publication`,
      {
        method: 'POST',
        body: { action, expected_revision: row.publication_revision ?? 0 },
      },
    );
    if (!validPublication(reply.state)) throw new Error('报告发布状态未能完整返回，请刷新核对');
    state.refresh();
  } catch (error) {
    message.error(error instanceof Error ? error.message : '报告发布状态更新失败');
  } finally {
    changing.value = '';
  }
}
</script>
<template>
  <PageHeader
    :title="pageTitle"
    :description="readOnly ? '查看已发布的安全报告。' : '生成、审批和发布安全报告。下载的 PDF 保留本次统计与引用来源。'"
  >
    <ReportDownload v-if="linkedReport" :key="linkedReport" :id="linkedReport" auto-start />
    <RefreshControl :loading="pending" @refresh="state.refresh" />
    <a-button v-if="!readOnly" type="primary" :disabled="busy" @click="open = true">生成报告</a-button>
  </PageHeader>
  <a-alert
    v-if="models.error.value"
    type="warning"
    :message="`${models.error.value}。可生成统计报告。`"
    show-icon
    class="section-gap"
  />
  <section class="panel table-panel report-records" aria-label="报告记录">
    <a-alert
      v-if="error && items.length"
      type="error"
      :message="error + '。当前显示上次成功读取的报告。'"
      show-icon
      class="section-gap"
      ><template #action><a-button @click="state.refresh">重试</a-button></template></a-alert
    >
    <StatePanel
      :loading="pending && !items.length"
      :error="items.length ? '' : error"
      :empty="items.length === 0"
      :description="readOnly ? '暂无已发布的报告。' : '还没有报告。可以按日、周、月或自选时间生成。'"
      @retry="state.refresh"
    >
      <ListTable :columns="columns" :data-source="[...items]" :scroll="{ x: 1436 }">
        <template #bodyCell="{ column, record }">
          <template v-if="column.key === 'kind'">{{ kindNames[record.kind] }}</template>
          <span v-else-if="column.key === 'name'" :title="record.title">{{ record.title }}</span>
          <StatusTag
            v-else-if="column.key === 'state'"
            :tone="statusTone(modelJobTones, record.state)"
            :value="stateNames[record.state] ?? '其他处理状态'"
          />
          <StatusTag
            v-else-if="column.key === 'publication'"
            :tone="publicationTones[publication(record)]"
            :value="publicationLabels[publication(record)]"
          />
          <template v-else-if="column.key === 'start'">{{ formatTime(record.window.start) }}</template>
          <template v-else-if="column.key === 'end'">{{ formatTime(record.window.end) }}</template>
          <template v-else-if="column.key === 'time'">{{ formatTime(record.created_at) }}</template>
          <div v-else-if="column.key === 'action'" class="table-row-actions">
            <a-button
              v-if="working(record.state)"
              type="link"
              size="small"
              :disabled="busy || record.cancel_requested"
              @click="state.cancel(record.id)"
              >{{ record.cancel_requested ? '已申请取消' : '取消生成' }}</a-button
            >
            <template v-else>
              <ReportDownload :id="record.id" />
              <a-button
                v-if="publication(record) === 'draft' && record.report_owner"
                type="link"
                size="small"
                :disabled="!!changing"
                @click="changePublication(record, 'submit')"
                >送审</a-button
              >
              <template v-else-if="publication(record) === 'pending'">
                <a-button type="link" size="small" :disabled="!!changing" @click="changePublication(record, 'approve')"
                  >通过</a-button
                >
                <a-button type="link" size="small" :disabled="!!changing" @click="changePublication(record, 'return')"
                  >退回</a-button
                >
              </template>
              <Popconfirm
                v-else-if="publication(record) === 'approved'"
                title="发布此报告？"
                description="已订阅报告发布的渠道将收到下载链接。"
                ok-text="发布报告"
                cancel-text="取消"
                :disabled="!!changing"
                @confirm="changePublication(record, 'publish')"
                ><a-button type="link" size="small" :disabled="!!changing">发布</a-button></Popconfirm
              >
            </template>
          </div>
        </template>
      </ListTable>
    </StatePanel>
    <ListPager
      mode="cursor"
      :page="cursors.length"
      :page-size="pageSize"
      :count="pending || error ? undefined : items.length"
      :has-previous="cursors.length > 1"
      :has-next="!error && !!next"
      :disabled="pending"
      @previous="state.previousPage"
      @next="state.nextPage"
      @update:page-size="state.changePageSize"
    />
  </section>
  <Modal
    :open="open"
    title="生成安全报告"
    :width="640"
    :footer="null"
    :mask-closable="false"
    :closable="!busy && !unconfirmed"
    :keyboard="!busy && !unconfirmed"
    @cancel="open = false"
    ><a-alert v-if="actionError" type="error" :message="actionError" show-icon class="section-gap" /><a-alert
      v-if="unconfirmed"
      type="warning"
      message="提交结果尚未确认，请确认原请求后继续。"
      show-icon
      class="section-gap"
    /><a-form
      :model="{ kind, period, timezone, provider, allowed }"
      layout="vertical"
      :disabled="busy || unconfirmed"
      @finish="generate"
      ><div class="report-fields">
        <a-form-item label="报告类型"
          ><Select
            v-model:value="kind"
            aria-label="报告类型"
            :options="[
              { value: 'daily', label: '安全日报' },
              { value: 'weekly', label: '安全周报' },
              { value: 'monthly', label: '安全月报' },
              { value: 'topic', label: '安全专题报告' },
            ]" /></a-form-item
        ><a-form-item v-if="!topic" label="周期内日期"
          ><input
            v-model="period"
            type="date"
            class="report-date"
            aria-label="周期内日期"
            required
            :disabled="busy || unconfirmed"
        /></a-form-item>
      </div>
      <template v-if="topic">
        <a-form-item label="专题名称"
          ><a-input v-model:value="title" aria-label="专题名称" :maxlength="80"
        /></a-form-item>
        <div class="report-fields">
          <a-form-item label="开始时间">
            <input v-model="start" type="datetime-local" aria-label="开始时间" class="report-date" required />
          </a-form-item>
          <a-form-item label="结束时间">
            <input v-model="end" type="datetime-local" aria-label="结束时间" class="report-date" required />
          </a-form-item>
        </div>
        <p class="muted section-gap">统计时间按浏览器时区输入。结束时间不计入统计范围。</p>
      </template>
      <a-form-item v-if="!topic" label="报告时区"
        ><a-input v-model:value="timezone" aria-label="报告时区" :maxlength="128" placeholder="Asia/Shanghai"
      /></a-form-item>
      <p v-if="!topic" class="muted section-gap">
        日报使用所选自然日；周报使用该日期所在的完整周（周一至周日）；月报使用该日期所在自然月。仅生成已经结束的周期，夏令时按报告时区计算。
      </p>
      <a-form-item label="智能总结" html-for="report-model"
        ><Select
          id="report-model"
          v-model:value="provider"
          aria-label="报告模型"
          :options="[
            { value: '', label: '仅生成统计报告' },
            ...providers.map(p => ({ value: p.id, label: `${p.name} · ${p.model}`, disabled: !state.available.value })),
          ]" /></a-form-item
      ><Checkbox v-if="provider" v-model:checked="allowed">允许本次模型调用使用周期统计</Checkbox>
      <p class="muted section-gap">
        模型调用可能计费。未启用智能总结或模型失败时，统计来源仍可复核；生成报告不会自动发布或通知他人。
      </p></a-form
    >
    <div class="filter-actions report-actions">
      <a-button :disabled="busy || unconfirmed" @click="open = false">取消</a-button
      ><a-button
        type="primary"
        :loading="busy"
        :disabled="busy || (!unconfirmed && (!validFields || (!!provider && !allowed)))"
        @click="generate"
        >{{ unconfirmed ? '确认提交结果' : '开始生成' }}</a-button
      >
    </div></Modal
  >
</template>
<style scoped>
@media (min-width: 1024px) {
  :global(body:has(.report-records)),
  :global(.app-shell:has(.report-records)) {
    min-width: 0;
  }
}

.report-fields {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}
.report-date {
  width: 100%;
  min-height: 32px;
  border: 1px solid var(--line);
  border-radius: 6px;
  padding: 4px 10px;
  background: var(--surface);
  color: var(--text);
  font: inherit;
}
.report-date:focus {
  outline: 2px solid var(--primary);
  outline-offset: 2px;
}
.report-date:disabled {
  background: var(--control-disabled);
  color: var(--muted);
}
.report-actions {
  justify-content: flex-end;
  margin-top: 12px;
}
</style>
