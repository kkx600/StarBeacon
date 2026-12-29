<script setup lang="ts">
import { computed, onScopeDispose, ref } from 'vue';
import { Alert, Button, Input, Modal } from 'ant-design-vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { toneOf } from '@starbeacon/shared/terms.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { session } from '../../session';
import { approverNames } from '../approvals/approvers';
import {
  automaticOutcomes,
  automaticRunStates,
  canConfirmPlaybook,
  errorText,
  request,
  verdictNames,
  type PlaybookExecution,
  type PlaybookRun,
} from './playbooks';

const props = defineProps<{ run: PlaybookRun; execution: PlaybookExecution }>();
const emit = defineEmits<{ updated: [value: PlaybookRun] }>();
const action = ref<'approve' | 'reject' | 'cancel'>();
const reason = ref('');
const busy = ref(false);
const error = ref('');
let active: AbortController | undefined;
const pending = computed(() => props.execution.approval);
const steps = computed(() => new Map(props.run.definition.steps.map(step => [step.flow?.id, step])));
const frozenAction = computed(() => steps.value.get(pending.value?.action_id));
const approvalPosition = computed(() => pending.value?.decisions.length ?? 0);
const nextReviewer = computed(() => pending.value?.approver_ids?.[approvalPosition.value]);
const confirmable = computed(() => canConfirmPlaybook(props.run, session.current.value?.id));
const cancellable = computed(() => ['queued', 'running', 'awaiting_confirmation'].includes(props.execution.state));
const status = computed(() => automaticRunStates[props.execution.state]);
const effectLabels: Record<string, string> = {
  pending: '等待设备回读',
  verified: '设备已回读',
  not_applied: '未执行',
  undone: '已回读解除结果',
  unknown: '结果未知',
};
let approvalDigest = '';
function open(next: NonNullable<typeof action.value>) {
  approvalDigest = pending.value?.sha256 ?? '';
  action.value = next;
  reason.value = '';
  error.value = '';
}
async function submit() {
  const decision = action.value;
  if (busy.value || !decision) return;
  const cancel = decision === 'cancel';
  if (
    !cancel &&
    (approvalDigest !== pending.value?.sha256 || !canConfirmPlaybook(props.run, session.current.value?.id))
  ) {
    error.value = '当前确认已变化，请关闭后重新核对。';
    return;
  }
  const control = new AbortController();
  active = control;
  busy.value = true;
  error.value = '';
  try {
    const result = await request<PlaybookRun>(
      '/playbook-runs/' + props.run.id + (cancel ? '/cancel' : '/approval'),
      'POST',
      cancel ? {} : { decision, sha256: approvalDigest, reason: reason.value.trim() },
      undefined,
      control.signal,
    );
    if (!control.signal.aborted) {
      action.value = undefined;
      emit('updated', result);
    }
  } catch (cause) {
    if (!control.signal.aborted) error.value = errorText(cause);
  } finally {
    if (active === control) busy.value = false;
  }
}
onScopeDispose(() => active?.abort());
</script>

<template>
  <section class="panel automatic-run">
    <header>
      <h2>{{ run.definition.name }}</h2>
      <StatusTag :value="status" :tone="toneOf(status) ?? 'neutral'" />
      <Button v-if="cancellable" danger :disabled="busy" @click="open('cancel')">取消运行</Button>
    </header>
    <div class="run-source">
      <span>发布修订 {{ run.revision }}</span>
      <span>{{ run.alert.source_ip || '—' }} → {{ run.alert.destination_ip || '—' }}</span>
      <span v-if="execution.merged_count">已合并 {{ execution.merged_count }} 条重复告警</span>
      <span class="technical">告警 {{ run.alert.event_id }}</span>
    </div>
    <p v-if="execution.step_id || execution.code" class="run-source">
      <span v-if="execution.step_id">当前步骤 {{ steps.get(execution.step_id)?.name }}</span>
      <span v-if="execution.code">{{ automaticOutcomes[execution.code] ?? execution.code }}</span>
      <span v-if="execution.deadline">时限 {{ formatTime(execution.deadline) }}</span>
    </p>
    <p v-if="execution.cancelled_at">已登记取消请求 · {{ formatTime(execution.cancelled_at) }}</p>
    <section v-if="pending" class="approval-block" aria-label="当前确认">
      <h3>顺序确认 {{ approvalPosition }} / {{ pending.required }}</h3>
      <p v-if="nextReviewer" class="technical">当前确认人 {{ approverNames(nextReviewer, []) }}</p>
      <p v-for="item in pending.decisions" :key="item.actor_id">
        <span class="technical">{{ item.actor_id }}</span> 已确认 · {{ formatTime(item.at) }}
      </p>
      <template v-if="frozenAction">
        <p>{{ frozenAction.name }}</p>
        <p v-if="frozenAction.plugin" class="technical">
          {{ frozenAction.plugin.sensor_id }} / {{ frozenAction.plugin.connector_id }} ·
          {{ frozenAction.plugin.ttl_seconds }} 秒
        </p>
        <p v-if="frozenAction.gateway" class="technical">
          网关策略 {{ frozenAction.gateway.id }} · 修订 {{ frozenAction.gateway.revision }}
        </p>
        <p v-if="frozenAction.flow?.scope" class="technical">
          {{ frozenAction.flow.scope.sources.join('、') }} → {{ frozenAction.flow.scope.destinations.join('、') }}
        </p>
      </template>
      <div v-if="confirmable" class="approval-actions">
        <Button type="primary" :disabled="busy" @click="open('approve')">确认</Button>
        <Button danger :disabled="busy" @click="open('reject')">驳回</Button>
      </div>
    </section>
    <section v-if="execution.effects?.length" class="approval-block" aria-label="设备动作和补偿">
      <h3>设备动作与补偿</h3>
      <p v-if="execution.state === 'compensating'">正在核对设备回读和解除结果。</p>
      <ul class="run-list">
        <li v-for="effect in execution.effects" :key="effect.step_id">
          <strong>{{ steps.get(effect.step_id)?.name }}</strong>
          <span>{{ effectLabels[effect.state] ?? '等待解除回读' }}</span>
          <span v-if="effect.lease_until">租约到期 {{ formatTime(effect.lease_until) }}</span>
          <span v-if="effect.undo_task_id" class="technical">补偿任务 {{ effect.undo_task_id }}</span>
        </li>
      </ul>
    </section>
    <ol class="run-list" aria-label="已记录的步骤">
      <li v-for="(result, i) in run.results" :key="i">
        <strong>{{ steps.get(result.step_id)?.name }}</strong>
        <span>{{ automaticOutcomes[result.outcome] ?? result.outcome }}</span>
        <span v-if="result.attempt && result.attempt > 1">第 {{ result.attempt }} 次尝试</span>
        <span v-if="result.verdict">{{ verdictNames[result.verdict] }} · {{ result.confidence ?? 0 }}</span>
        <span v-if="result.note">{{ result.note }}</span>
        <span class="muted">{{ formatTime(result.at) }}</span>
      </li>
    </ol>
  </section>
  <Modal
    :open="!!action"
    wrap-class-name="playbook-action-confirmation"
    :title="{ approve: '确认编排步骤', reject: '驳回编排步骤', cancel: '取消编排运行' }[action ?? 'cancel']"
    :ok-text="action === 'reject' ? '确认驳回' : '确认'"
    cancel-text="返回"
    :confirm-loading="busy"
    :ok-button-props="{ disabled: action === 'reject' && !reason.trim() }"
    :closable="!busy"
    :mask-closable="!busy"
    @ok="submit"
    @cancel="!busy && (action = undefined)"
  >
    <p v-if="action === 'cancel'">停止后续步骤。已执行的设备动作将单独核对补偿结果。</p>
    <p v-else>{{ steps.get(pending?.step_id)?.name }} · 发布修订 {{ run.revision }}</p>
    <template v-if="action === 'reject'">
      <label for="automatic-reject-reason">驳回原因</label>
      <Input id="automatic-reject-reason" v-model:value="reason" :maxlength="240" :disabled="busy" />
    </template>
    <Alert v-if="error" type="error" show-icon :message="error" />
  </Modal>
</template>

<style scoped>
.automatic-run {
  display: grid;
  gap: var(--related-gap);
  overflow-wrap: anywhere;
  padding: var(--section-gap) var(--panel-inset);
}
.automatic-run header,
.run-source,
.approval-actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--related-gap);
}
.automatic-run :is(h2, h3, p) {
  margin: 0;
}
.approval-block {
  display: grid;
  gap: var(--related-gap);
  border: 1px solid var(--line);
  border-radius: 8px;
  padding: 12px;
}
.run-list {
  list-style: none;
  margin: 0;
  padding: 0;
}
.run-list li {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  column-gap: var(--related-gap);
  padding: 8px 0;
  border-top: 1px solid var(--line);
}
</style>
