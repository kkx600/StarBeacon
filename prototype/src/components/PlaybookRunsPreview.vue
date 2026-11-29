<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { PlusOutlined } from '@ant-design/icons-vue';
import ListTable from '../../../web/packages/shared/src/components/ListTable.vue';
import PageHeader from '../../../web/packages/shared/src/components/PageHeader.vue';
import StatePanel from '../../../web/packages/shared/src/components/StatePanel.vue';
import StatusTag from '../../../web/packages/shared/src/components/StatusTag.vue';
import { tablePagination } from '../../../web/packages/shared/src/pagination';
import { statusTerms } from '../../../web/packages/shared/src/terms';
import { useFeedback } from '../../../web/packages/shared/src/composables/useFeedback';
import { helpEntries } from '../composables/pageHelp';
import { playbookRuns as runs, type RunMode } from '../composables/playbookPreview';
import type { PageSpec, PreviewState } from '../models';

const props = defineProps<{ page: PageSpec; state: PreviewState }>();
const emit = defineEmits<{ state: [value: PreviewState] }>();
const feedback = useFeedback();

const columns = [
  { title: '编号', dataIndex: 'id', key: 'id', width: 86 },
  { title: '触发方式', dataIndex: 'mode', key: 'mode', width: 92 },
  { title: '来源', dataIndex: 'source', key: 'source', width: 100, ellipsis: true },
  { title: '修订', dataIndex: 'revision', key: 'revision', width: 56 },
  { title: '当前阶段', dataIndex: 'step', key: 'step', ellipsis: true },
  { title: '运行状态', key: 'status', width: 88 },
  { title: '开始时间', dataIndex: 'time', key: 'time', width: 106 },
  { title: '操作', key: 'actions', width: 60, fixed: 'right' as const },
];
const mode = ref<'全部' | RunMode>('全部');
const visible = computed(() => {
  if (props.state === 'empty') return [];
  return mode.value === '全部' ? runs.value : runs.value.filter(row => row.mode === mode.value);
});
const selectedID = ref<string>();
const selected = computed(() => runs.value.find(row => row.id === selectedID.value));
const pending = computed(() => selected.value?.reviews.find(review => review.status === '待确认'));
const canCancel = computed(() => selected.value?.status === '待确认' || selected.value?.status === '运行中');
const createOpen = ref(false);
const exerciseSource = ref('');

watch(
  () => props.state,
  state => {
    selectedID.value = state === 'detail' ? 'RUN-105' : undefined;
    createOpen.value = state === 'action';
  },
  { immediate: true },
);

function close() {
  selectedID.value = undefined;
  createOpen.value = false;
  if (props.state === 'detail' || props.state === 'action') emit('state', 'data');
}
function review(decision: '已确认' | '已驳回') {
  const run = selected.value;
  const current = pending.value;
  if (!run || !current || run.status !== '待确认') return;
  current.status = decision;
  current.time = '本次演示';
  if (decision === '已驳回') {
    run.status = '已驳回';
    run.step = '结束并记录';
    run.receipt = '确认被驳回，未执行受控动作。';
    run.observation = '未安排效果观察。';
    return;
  }
  const next = run.reviews.find(item => item.status === '未执行');
  if (next) {
    next.status = '待确认';
    next.time = '等待确认';
    run.step = '等待第二人确认';
    return;
  }
  if (run.mode === '演练') {
    run.status = '已完成';
    run.step = '演练归档';
    run.receipt = '两级确认已记录。演练未执行受控动作。';
    return;
  }
  run.status = '运行中';
  run.step = '等待示例回读';
  run.receipt = '已完成全部确认，等待合成回读记录。';
}
function cancelRun() {
  const run = selected.value;
  if (!run || !canCancel.value) return;
  if (pending.value) {
    pending.value.status = '未执行';
    pending.value.time = '运行已取消';
  }
  run.status = '已取消';
  run.step = '结束并记录';
  run.receipt = '已取消示例运行，当前没有已回读的动作需要补偿。';
  run.observation = '未安排效果观察。';
}
function openExercise() {
  exerciseSource.value = '';
  createOpen.value = true;
}
function createExercise() {
  const source = exerciseSource.value.trim();
  if (!source) {
    feedback.error('请输入演练说明。');
    return;
  }
  const id = `RUN-${runs.value.length + 101}`;
  runs.value.unshift({
    id,
    mode: '演练',
    revision: 3,
    source,
    time: '本次演示',
    branch: '人工演练，依次确认流程',
    step: '等待第一人确认',
    status: '待确认',
    reviews: [
      { role: '安全分析员', reviewer: '林悦', status: '待确认', time: '等待确认' },
      { role: '响应审批员', reviewer: '陈宁', status: '未执行', time: '第一人确认后开始' },
    ],
    compensation: [],
    receipt: '演练仅记录确认步骤。',
    observation: '未安排效果观察。',
  });
  close();
  mode.value = '演练';
  if (props.state === 'empty') emit('state', 'data');
  feedback.success('演练实例已创建。');
}
</script>

<template>
  <PageHeader
    :title="page.title"
    :description="page.description"
    :help-entries="helpEntries"
    notice="运行记录固定引用启动时的发布修订。所有记录与操作都使用合成数据。"
  >
    <a-button type="primary" @click="openExercise"><PlusOutlined />创建演练实例</a-button>
  </PageHeader>
  <StatePanel
    v-if="state === 'loading' || state === 'error'"
    :loading="state === 'loading'"
    :error="state === 'error'"
    @retry="emit('state', 'data')"
  />
  <section v-else class="panel table-panel" aria-label="剧本运行列表">
    <div class="run-filters">
      <a-radio-group v-model:value="mode" aria-label="筛选触发方式">
        <a-radio-button value="全部">全部</a-radio-button>
        <a-radio-button value="自动运行">自动运行</a-radio-button>
        <a-radio-button value="人工启动">人工启动</a-radio-button>
        <a-radio-button value="演练">演练</a-radio-button>
      </a-radio-group>
    </div>
    <ListTable v-if="visible.length" :columns="columns" :data-source="visible" :pagination="tablePagination()">
      <template #bodyCell="{ column, record, text }">
        <span v-if="column.key === 'id' || column.key === 'time'" class="tabular">{{ text }}</span>
        <StatusTag v-else-if="column.key === 'status'" :value="record.status" :tone="statusTerms[record.status]" />
        <a-button v-else-if="column.key === 'actions'" type="link" size="small" @click="selectedID = record.id"
          >详情</a-button
        >
      </template>
    </ListTable>
    <StatePanel v-else empty title="暂无运行记录" description="当前筛选没有可查看的合成记录。" />
  </section>

  <a-modal :open="!!selected" title="运行详情" :width="680" :footer="null" @cancel="close">
    <div v-if="selected" class="run-detail">
      <div class="run-title">
        <div>
          <h3>高危访问响应</h3>
          <p class="muted">{{ selected.id }} · {{ selected.mode }} · 已发布修订 {{ selected.revision }}</p>
        </div>
        <StatusTag :value="selected.status" :tone="statusTerms[selected.status]" />
      </div>
      <dl class="run-facts">
        <div>
          <dt>触发来源</dt>
          <dd>{{ selected.source }}</dd>
        </div>
        <div>
          <dt>选择分支</dt>
          <dd>{{ selected.branch }}</dd>
        </div>
      </dl>

      <section v-if="selected.reviews.length">
        <h3>确认顺序</h3>
        <ol class="run-reviews">
          <li v-for="item in selected.reviews" :key="item.role">
            <div>
              <b>{{ item.role }}</b>
              <span class="muted">{{ item.reviewer }} · {{ item.time }}</span>
            </div>
            <StatusTag :value="item.status" :tone="statusTerms[item.status]" />
          </li>
        </ol>
      </section>
      <section v-if="!pending">
        <h3>结果证据</h3>
        <dl class="run-facts">
          <div>
            <dt>执行回执</dt>
            <dd>{{ selected.receipt }}</dd>
          </div>
          <div>
            <dt>流量观察</dt>
            <dd>{{ selected.observation }}</dd>
          </div>
        </dl>
      </section>
      <section v-if="selected.compensation.length">
        <h3>补偿记录</h3>
        <ol class="run-reviews">
          <li v-for="item in selected.compensation" :key="item.name">
            <div>
              <b>{{ item.name }}</b><span class="muted">{{ item.note }}</span>
            </div>
            <StatusTag :value="item.status" :tone="statusTerms[item.status]" />
          </li>
        </ol>
      </section>
      <footer v-if="canCancel" class="run-controls">
        <span class="muted">合成操作演示</span>
        <a-space>
          <a-button @click="cancelRun">取消运行</a-button>
          <a-button v-if="pending" danger @click="review('已驳回')">驳回</a-button>
          <a-button v-if="pending" type="primary" @click="review('已确认')">确认当前步骤</a-button>
        </a-space>
      </footer>
    </div>
  </a-modal>

  <a-modal
    :open="createOpen"
    title="创建演练实例"
    ok-text="创建演练"
    cancel-text="取消"
    @cancel="close"
    @ok="createExercise"
  >
    <a-form layout="vertical">
      <a-form-item label="演练说明" html-for="run-exercise-source" required>
        <a-input id="run-exercise-source" v-model:value="exerciseSource" :maxlength="80" />
      </a-form-item>
    </a-form>
  </a-modal>
</template>

<style scoped>
.run-filters {
  padding: var(--panel-inset);
}
.run-detail h3 {
  margin: 0 0 4px;
  font-size: 14px;
}
.run-title,
.run-controls {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: var(--field-gap);
}
.run-title h3 {
  font-size: 16px;
}
.run-title p {
  margin: 0;
}
.run-facts {
  margin: var(--related-gap) 0 0;
}
.run-facts > div {
  display: grid;
  grid-template-columns: 68px minmax(0, 1fr);
  gap: var(--related-gap);
  padding: 3px 0;
}
.run-facts dt {
  color: var(--muted);
}
.run-facts dd {
  margin: 0;
  overflow-wrap: anywhere;
}
.run-detail section,
.run-controls {
  border-top: 1px solid var(--line);
  padding-top: var(--related-gap);
  margin-top: var(--related-gap);
}
.run-reviews {
  margin: 0;
  padding-inline-start: 20px;
}
.run-reviews li {
  position: relative;
  padding: 5px 106px 5px 0;
}
.run-reviews li .status-tag {
  position: absolute;
  right: 0;
  top: 5px;
}
.run-reviews b,
.run-reviews li .muted {
  display: block;
}
.run-reviews li .muted {
  font-size: 12px;
}
</style>
