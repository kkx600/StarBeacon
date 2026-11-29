<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue';
import {
  ApartmentOutlined,
  BellOutlined,
  CheckOutlined,
  RollbackOutlined,
  SafetyCertificateOutlined,
  SaveOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons-vue';
import StatusTag from '../../../web/packages/shared/src/components/StatusTag.vue';
import { useFeedback } from '../../../web/packages/shared/src/composables/useFeedback';
import { statusTerms } from '../../../web/packages/shared/src/terms';
import type { PreviewState } from '../models';
import { blockingChannelOptions, blockingScopes } from '../composables/connectionBlocking';
import { automationDraft, reviewRoles } from '../composables/playbookPreview';

const props = defineProps<{ state: PreviewState }>();
const feedback = useFeedback();
const draft = reactive({ ...automationDraft.value });
const active = ref<Stage>('trigger');
const validation = ref<'草稿' | '已验证' | '验证失败'>('草稿');
const issue = ref('');
const options = (values: readonly string[]) => values.map(value => ({ label: value, value }));

const stageLabels = {
  trigger: '告警触发条件',
  branch: '保护名单与分支',
  approval: '多人顺序确认',
  action: '受控动作与回读',
  compensation: '取消后的补偿',
} as const;
type Stage = keyof typeof stageLabels;

const stages = computed(() => [
  {
    key: 'trigger' as const,
    icon: BellOutlined,
    detail: `${draft.severity}及以上 · ${draft.assetGroup} · ${draft.network}`,
  },
  {
    key: 'branch' as const,
    icon: ApartmentOutlined,
    detail: `保护对象或证据不足：${draft.unmatchedBranch}`,
  },
  {
    key: 'approval' as const,
    icon: SafetyCertificateOutlined,
    detail: `${draft.firstRole}确认后，交由${draft.secondRole}确认`,
  },
  {
    key: 'action' as const,
    icon: ThunderboltOutlined,
    detail: `${blockingChannelOptions.find(option => option.value === draft.channel)?.label} · 提交后核对回执和流量`,
  },
  {
    key: 'compensation' as const,
    icon: RollbackOutlined,
    detail: '撤销通知安排，再核对已执行的租约是否解除',
  },
]);

const numericFields = [
  { key: 'confidence', label: '置信度下限', min: 1, max: 100 },
  { key: 'cooldown', label: '冷却间隔', min: 1, max: 120 },
  { key: 'perHour', label: '每小时启动上限', min: 1, max: 60 },
  { key: 'approvalMinutes', label: '每人确认时限', min: 1, max: 60 },
  { key: 'actionMinutes', label: '回读等待', min: 1, max: 30 },
] as const;
function validate() {
  const invalid = numericFields.find(({ key, min, max }) => {
    const value = draft[key];
    return value === null || !Number.isInteger(value) || value < min || value > max;
  });
  issue.value = invalid
    ? `${invalid.label}需为 ${invalid.min}–${invalid.max} 的整数。`
    : draft.firstRole === draft.secondRole
      ? '两级确认须使用不同角色。请调整确认顺序。'
      : '';
  validation.value = issue.value ? '验证失败' : '已验证';
  if (issue.value) feedback.error(issue.value);
  return !issue.value;
}
function save() {
  if (!validate()) return;
  automationDraft.value = { ...draft };
  feedback.success('草稿已保存到当前原型会话。');
}
watch(draft, () => {
  validation.value = '草稿';
  issue.value = '';
});
watch(
  () => props.state,
  state => {
    if (state === 'detail' || state === 'action') active.value = 'approval';
  },
  { immediate: true },
);
</script>

<template>
  <section class="panel automation-editor" aria-label="自动编排编辑">
    <header class="panel-heading editor-heading">
      <div>
        <h2>高危访问响应</h2>
        <p class="muted editor-subtitle">PB-DEMO-001 · 已发布修订 3 · 当前编辑修订 4</p>
      </div>
      <a-space size="small">
        <StatusTag :value="validation" :tone="statusTerms[validation]" />
        <a-button @click="validate"><CheckOutlined />校验</a-button>
        <a-button type="primary" @click="save"><SaveOutlined />保存草稿</a-button>
      </a-space>
    </header>

    <div class="editor-layout">
      <div class="path-panel">
        <h3>编排路径</h3>
        <ol class="stages">
          <li v-for="(stage, index) in stages" :key="stage.key">
            <button
              type="button"
              class="stage"
              :aria-current="active === stage.key ? 'step' : undefined"
              @click="active = stage.key"
            >
              <span class="stage-index">{{ index + 1 }}</span>
              <component :is="stage.icon" aria-hidden="true" />
              <span class="stage-label">
                <strong>{{ stageLabels[stage.key] }}</strong>
                <small>{{ stage.detail }}</small>
              </span>
            </button>
            <dl v-if="stage.key === 'branch'" class="branch-summary">
              <div>
                <dt>条件满足</dt>
                <dd>多人顺序确认</dd>
              </div>
              <div>
                <dt>条件不满足</dt>
                <dd>{{ draft.unmatchedBranch }}</dd>
              </div>
            </dl>
          </li>
        </ol>
        <p class="muted guard-note">自动运行使用已发布修订，受全局自动化上限、暂停和应急停止控制。</p>
      </div>

      <div class="stage-settings">
        <h3>{{ stageLabels[active] }}</h3>
        <a-alert v-if="issue" type="error" :message="issue" show-icon class="page-notice" />
        <a-form v-if="active === 'trigger'" layout="vertical" class="trigger-fields">
          <a-form-item label="最低严重级别" html-for="auto-severity">
            <a-select
              id="auto-severity"
              v-model:value="draft.severity"
              :options="options(['严重', '高危', '中危', '低危'])"
            />
          </a-form-item>
          <a-form-item label="规则族或编号" html-for="auto-rule">
            <a-select
              id="auto-rule"
              v-model:value="draft.rule"
              :options="options(['H-001 高危访问', '规则族 异常访问', '任意规则'])"
            />
          </a-form-item>
          <a-form-item label="资产组" html-for="auto-asset-group">
            <a-select id="auto-asset-group" v-model:value="draft.assetGroup" :options="options(blockingScopes)" />
          </a-form-item>
          <a-form-item label="网络域" html-for="auto-network">
            <a-select
              id="auto-network"
              v-model:value="draft.network"
              :options="options(['业务网络', '办公网络', '测试网络'])"
            />
          </a-form-item>
          <a-form-item label="AI 研判结论" html-for="auto-verdict">
            <a-select id="auto-verdict" v-model:value="draft.verdict" :options="options(['真实攻击', '可疑'])" />
          </a-form-item>
          <a-form-item label="置信度下限" html-for="auto-confidence">
            <a-input-number
              id="auto-confidence"
              v-model:value="draft.confidence"
              :min="1"
              :max="100"
              class="full-width"
            >
              <template #addonAfter>%</template>
            </a-input-number>
          </a-form-item>
          <a-form-item label="冷却间隔" html-for="auto-cooldown">
            <a-input-number id="auto-cooldown" v-model:value="draft.cooldown" :min="1" :max="120" class="full-width">
              <template #addonAfter>分钟</template>
            </a-input-number>
          </a-form-item>
          <a-form-item label="每小时启动上限" html-for="auto-per-hour">
            <a-input-number id="auto-per-hour" v-model:value="draft.perHour" :min="1" :max="60" class="full-width">
              <template #addonAfter>次</template>
            </a-input-number>
          </a-form-item>
          <p class="muted full-row">同一告警与剧本修订只启动一次。同一目标的重复告警在冷却间隔内合并。</p>
        </a-form>
        <a-form v-else-if="active === 'branch'" layout="vertical">
          <p>连接已核对、对象在保护名单之外，且研判达到触发条件时，进入多人确认。</p>
          <a-form-item label="满足条件后的步骤"><b>多人顺序确认</b></a-form-item>
          <a-form-item label="不满足条件后的步骤" html-for="auto-branch">
            <a-select
              id="auto-branch"
              v-model:value="draft.unmatchedBranch"
              :options="options(['转人工复核', '结束并记录'])"
            />
          </a-form-item>
        </a-form>
        <a-form v-else-if="active === 'approval'" layout="vertical">
          <a-form-item label="第一确认角色" html-for="auto-first-role">
            <a-select id="auto-first-role" v-model:value="draft.firstRole" :options="options(reviewRoles)" />
          </a-form-item>
          <a-form-item label="第二确认角色" html-for="auto-second-role" extra="第一人确认后，才向第二人发出待办。">
            <a-select id="auto-second-role" v-model:value="draft.secondRole" :options="options(reviewRoles)" />
          </a-form-item>
          <a-form-item label="每人确认时限" html-for="auto-approval-minutes">
            <a-input-number
              id="auto-approval-minutes"
              v-model:value="draft.approvalMinutes"
              :min="1"
              :max="60"
              class="full-width"
            >
              <template #addonAfter>分钟</template>
            </a-input-number>
          </a-form-item>
          <a-form-item label="确认超时后的步骤" html-for="auto-timeout-branch">
            <a-select
              id="auto-timeout-branch"
              v-model:value="draft.timeoutBranch"
              :options="options(['结束并通知', '转人工复核'])"
            />
          </a-form-item>
          <p class="muted">任一级驳回，结束该分支并通知值班组。</p>
        </a-form>
        <a-form v-else-if="active === 'action'" layout="vertical">
          <a-form-item label="示例通道" html-for="auto-channel">
            <a-select id="auto-channel" v-model:value="draft.channel" :options="blockingChannelOptions" />
          </a-form-item>
          <a-form-item label="回读等待" html-for="auto-action-minutes">
            <a-input-number
              id="auto-action-minutes"
              v-model:value="draft.actionMinutes"
              :min="1"
              :max="30"
              class="full-width"
            >
              <template #addonAfter>分钟</template>
            </a-input-number>
          </a-form-item>
          <p>确认授权与租约后查看执行回执。流量效果由独立观察记录；结果未知时转人工复核。</p>
        </a-form>
        <template v-else>
          <p>按已完成步骤的反向顺序补偿，分别记录恢复依据。</p>
          <ol class="compensation-order">
            <li>撤销后续通知安排并登记结果。</li>
            <li>核对网关限时租约是否解除。旁路通道只核对后续观察和可撤销的联动。</li>
          </ol>
          <a-form layout="vertical">
            <a-form-item label="结果未知后的处理" html-for="auto-compensation">
              <a-select
                id="auto-compensation"
                v-model:value="draft.compensation"
                :options="options(['通知值班组复核', '交响应审批员复核'])"
              />
            </a-form-item>
          </a-form>
        </template>
      </div>
    </div>
  </section>
</template>

<style scoped>
.editor-heading {
  align-items: flex-start;
  border-bottom: 1px solid var(--line);
}
.editor-subtitle,
.guard-note,
.full-row {
  margin: 4px 0 0;
  font-size: 12px;
}
.editor-layout {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 0.9fr);
}
.path-panel,
.stage-settings {
  min-width: 0;
  padding: var(--panel-inset);
}
.stage-settings {
  border-inline-start: 1px solid var(--line);
}
.editor-layout h3 {
  margin: 0 0 var(--related-gap);
  font-size: 14px;
}
.stages {
  display: grid;
  gap: var(--related-gap);
  list-style: none;
  padding: 0;
  margin: 0;
}
.stage {
  display: flex;
  align-items: center;
  gap: var(--related-gap);
  width: 100%;
  min-width: 0;
  padding: 8px 10px;
  border: 1px solid var(--line);
  border-radius: 6px;
  background: var(--surface);
  color: var(--text);
  text-align: left;
  cursor: pointer;
}
.stage:hover,
.stage[aria-current='step'] {
  border-color: var(--primary);
}
.stage:focus-visible {
  outline: 2px solid var(--primary);
  outline-offset: 2px;
}
.stage-index {
  flex: none;
  width: 23px;
  border-radius: 4px;
  background: var(--status-surface);
  color: var(--status-text);
  font-size: 12px;
  text-align: center;
}
.stage-label {
  min-width: 0;
  display: grid;
  gap: 2px;
}
.stage-label strong {
  font-size: 13px;
  font-weight: 600;
}
.stage-label small {
  color: var(--muted);
  font-size: 12px;
}
.branch-summary {
  margin: 0 0 0 21px;
  padding: 4px 0 2px 12px;
  border-inline-start: 1px solid var(--line);
  font-size: 12px;
}
.branch-summary > div {
  display: flex;
  align-items: baseline;
  gap: var(--field-gap);
  margin: 2px 0;
}
.branch-summary dt {
  min-width: 60px;
  color: var(--muted);
}
.branch-summary dd {
  margin: 0;
}
.guard-note {
  margin-top: var(--related-gap);
}
.trigger-fields {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  column-gap: var(--field-gap);
}
.trigger-fields :deep(.ant-form-item) {
  margin-bottom: var(--section-gap);
}
.full-width {
  width: 100%;
}
.full-row {
  grid-column: 1 / -1;
}
.compensation-order {
  padding-inline-start: 20px;
}
.compensation-order li + li {
  margin-top: var(--related-gap);
}
@media (max-width: 1180px) {
  .editor-layout {
    grid-template-columns: minmax(0, 1fr) minmax(0, 1.07fr);
  }
}
</style>
