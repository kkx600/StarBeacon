<script setup lang="ts">
import { useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import { computed, onScopeDispose, reactive, ref, shallowRef, watch } from 'vue';
import { Modal as AModal, Select as ASelect, InputNumber as AInputNumber, Checkbox as ACheckbox } from 'ant-design-vue';
import { useRouter } from 'vue-router';
import type { Sensor } from '@starbeacon/shared/types.ts';
import { canManageDecisionPolicies, formatTime } from '@starbeacon/shared/types.ts';
import { readyConnector, supportsConnector } from '@starbeacon/shared/response.ts';
import { readSensorDirectory } from '@starbeacon/shared/sensors.ts';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { session } from '../../session';
import { confidenceText } from '../alerts/triage';
import { isResponseChannel } from './decisionPolicies';
import { approverNames, mayApprove, readApprovers, type Approver } from '../approvals/approvers';
import { validEvaluation, type EvaluationRecord } from './decisionEvaluations';
import { validContinuousRecord, type ContinuousRecord } from './continuousDecisions';
import {
  eligibleDecisionResponse,
  eligibleResponseSensor,
  validDecisionResponse,
  validResponseApprovals,
  type ApprovalProgress,
  type DecisionResponseRecord,
  type DecisionResponseRequest,
} from './decisionResponses';
const message = useFeedback();
const props = defineProps<{ record: EvaluationRecord; plan?: ContinuousRecord }>();
const emit = defineEmits<{ close: []; saved: [] }>(),
  router = useRouter();
const sensors = shallowRef<Sensor[]>([]),
  existing = shallowRef<DecisionResponseRecord | null>(null),
  approval = shallowRef<ApprovalProgress>(),
  approvers = shallowRef<Approver[]>([]),
  pending = ref(false),
  saving = ref(false),
  error = ref(''),
  unconfirmed = ref(false),
  now = ref(Date.now());
const form = reactive({ sensor_id: '', connector_id: '', ttl_seconds: 300, reason: '', confirmed: false });
const binding = computed(() => props.plan?.config.automatic);
const isolation = computed(() => props.record.isolation);
const channel = computed(() => {
  const action = props.record.result.candidate_action;
  return isResponseChannel(action) ? action : undefined;
});
const executionKind = computed(() => (isolation.value ? ('isolate' as const) : ('block' as const)));
const sensor = computed(() => sensors.value.find(v => v.id === form.sensor_id));
const connectors = computed(() =>
  (sensor.value?.health.response_connectors ?? []).filter(
    v =>
      readyConnector(v, now.value) &&
      supportsConnector(v, executionKind.value) &&
      (!isolation.value ||
        (v.connector_id === isolation.value.connector_id &&
          v.device_id === isolation.value.device_id &&
          v.config_sha256 === isolation.value.config_sha256)) &&
      (!binding.value ||
        (v.connector_id === binding.value.connector_id &&
          v.config_sha256 === binding.value.config_sha256 &&
          v.max_ttl_seconds >= binding.value.ttl_seconds)),
  ),
);
const connector = computed(() => connectors.value.find(v => v.connector_id === form.connector_id));
const locked = computed(() => saving.value || unconfirmed.value);
const approvedRequest = computed(() => approval.value?.request);
const approvedByUser = computed(() =>
  approval.value?.approvals.some(item => item.actor_id === session.current.value?.id),
);
const levels = computed(() => props.record.policy.definition.approver_ids);
const notAssigned = computed(
  () =>
    !!approval.value &&
    !approvedByUser.value &&
    !mayApprove(
      levels.value,
      approval.value.approvals.map(item => item.actor_id),
      session.current.value?.id,
    ),
);
const approvalBlocked = computed(
  () => !!approval.value?.revoked || !!approvedByUser.value || (notAssigned.value && !unconfirmed.value),
);
const eligible = computed(
  () =>
    canManageDecisionPolicies(session.current.value) &&
    eligibleDecisionResponse(props.record, now.value, props.plan) &&
    (channel.value
      ? !approvedRequest.value || approvedRequest.value.channel === channel.value
      : !!sensor.value &&
        eligibleResponseSensor(sensor.value, now.value, executionKind.value) &&
        !!connector.value &&
        (!approvedRequest.value ||
          (approvedRequest.value.registration_id === sensor.value.registration_id &&
            approvedRequest.value.config_sha256 === connector.value.config_sha256))),
);
let controller: AbortController | undefined,
  stopped = false,
  attempt: { key: string; body: DecisionResponseRequest; tenant: string; owner: string } | undefined;
async function load() {
  if (locked.value || stopped) return;
  controller?.abort();
  const read = new AbortController();
  controller = read;
  pending.value = true;
  error.value = '';
  existing.value = null;
  approval.value = undefined;
  sensors.value = [];
  form.sensor_id = '';
  form.connector_id = '';
  form.confirmed = false;
  const u = session.current.value;
  try {
    if (
      !u ||
      !canManageDecisionPolicies(u) ||
      !(await validEvaluation(props.record, u.tenant_id, u.decision_policy_access ? undefined : u.id))
    )
      throw new Error('评估记录与当前账号不一致，请刷新后核对评估记录。');
    if (props.plan && !(await validContinuousRecord(props.plan, props.record, u.tenant_id, props.record.created_by)))
      throw new Error('处置方案与评估证据的摘要不一致，请刷新原方案。');
    const result = await session.api.request<unknown>(
      '/decision-evaluations/' + encodeURIComponent(props.record.id) + '/response',
      { signal: read.signal },
    );
    if (read.signal.aborted) return;
    if (!result || typeof result !== 'object' || !('item' in result)) throw new Error('处置记录读取不完整，请重试。');
    if ((props.record.policy.definition.approval_count ?? 1) > 1 || levels.value) {
      const [progress, people] = await Promise.all([
        session.api.request<unknown>(
          '/decision-evaluations/' + encodeURIComponent(props.record.id) + '/response/approvals',
          { signal: read.signal },
        ),
        readApprovers(read.signal),
      ]);
      if (read.signal.aborted) return;
      if (!validResponseApprovals(progress, props.record)) throw new Error('审批记录与原评估不一致。');
      approval.value = progress;
      approvers.value = people;
    }
    if (result.item !== null) {
      if (!(await validDecisionResponse(result.item, props.record, u.tenant_id)))
        throw new Error('处置档案与原评估或内容摘要不一致。');
      if (!read.signal.aborted) existing.value = result.item as DecisionResponseRecord;
      return;
    }
    if (!eligibleDecisionResponse(props.record, Date.now(), props.plan))
      throw new Error('该评估没有可确认的处置候选，请核对目标绑定、研判和策略。');
    if (channel.value) {
      form.reason = approvedRequest.value?.reason ?? '';
      return;
    }
    const rows = await readSensorDirectory(session.api, read.signal);
    if (read.signal.aborted) return;
    sensors.value = rows.filter(
      v =>
        eligibleResponseSensor(v, Date.now(), executionKind.value) &&
        (!isolation.value ||
          (v.id === isolation.value.sensor_id && v.registration_id === isolation.value.registration_id)) &&
        (!binding.value || (v.id === binding.value.sensor_id && v.registration_id === binding.value.registration_id)),
    );
    if (!sensors.value.length) throw new Error('没有具备就绪联动设备的在线探针，请核对采集器配置与设备身份。');
    if (approvedRequest.value) {
      const { sensor_id, connector_id, ttl_seconds, reason } = approvedRequest.value;
      Object.assign(form, { sensor_id, connector_id, ttl_seconds, reason });
      return;
    }
    if (sensors.value.length === 1) form.sensor_id = sensors.value[0]!.id;
    const fixed = binding.value ?? isolation.value;
    if (fixed) {
      form.connector_id = fixed.connector_id;
      if (!connector.value) {
        sensors.value = [];
        throw new Error('原方案绑定的设备配置或期限已失效，请核对设备回报。');
      }
      form.ttl_seconds = binding.value?.ttl_seconds ?? Math.min(300, connector.value.max_ttl_seconds);
    }
  } catch (cause) {
    if (!read.signal.aborted) error.value = cause instanceof Error ? cause.message : '处置材料读取失败，请重试。';
  } finally {
    if (controller === read) pending.value = false;
  }
}
async function submit() {
  const u = session.current.value;
  if (!u || stopped || saving.value || approvalBlocked.value || !canManageDecisionPolicies(u)) return;
  if (!attempt) {
    if (
      !eligible.value ||
      !form.confirmed ||
      !form.reason.trim() ||
      form.reason !== form.reason.trim() ||
      [...form.reason].length > 500 ||
      /\p{Cc}/u.test(form.reason)
    ) {
      error.value = '请核对候选动作，填写操作依据并明确确认提交。';
      return;
    }
    const s = sensor.value,
      c = connector.value;
    if (
      !channel.value &&
      (!s ||
        !c ||
        !Number.isSafeInteger(form.ttl_seconds) ||
        form.ttl_seconds < 30 ||
        form.ttl_seconds > c.max_ttl_seconds ||
        (binding.value && form.ttl_seconds !== binding.value.ttl_seconds))
    ) {
      error.value = '请选择就绪探针和设备，核对有效期限。';
      return;
    }
    attempt = {
      key: crypto.randomUUID(),
      tenant: u.tenant_id,
      owner: u.id,
      body: {
        evaluation_sha256: props.record.sha256,
        sensor_id: s?.id ?? '',
        registration_id: s?.registration_id ?? '',
        connector_id: c?.connector_id ?? '',
        config_sha256: c?.config_sha256 ?? '',
        ttl_seconds: channel.value ? 0 : form.ttl_seconds,
        reason: form.reason,
        confirmed: true,
        ...(isolation.value
          ? { asset: { asset_id: isolation.value.asset_id, asset_revision: isolation.value.asset_revision } }
          : {}),
        ...(channel.value ? { channel: channel.value } : {}),
      },
    };
  }
  const frozen = attempt,
    request = new AbortController();
  controller?.abort();
  controller = request;
  saving.value = true;
  error.value = '';
  try {
    const result = await session.api.request<unknown>(
      '/decision-evaluations/' + encodeURIComponent(props.record.id) + '/response',
      { method: 'POST', headers: { 'Idempotency-Key': frozen.key }, body: frozen.body, signal: request.signal },
    );
    if (request.signal.aborted) return;
    if (
      result &&
      typeof result === 'object' &&
      'approval' in result &&
      validResponseApprovals(result.approval, props.record)
    ) {
      if (
        !result.approval.approvals.some(item => item.actor_id === frozen.owner) ||
        result.approval.approvals.length >= result.approval.required
      )
        throw new Error('审批回执与本次操作不一致。');
      approval.value = result.approval;
      attempt = undefined;
      unconfirmed.value = false;
      form.confirmed = false;
      message.success('确认已登记，等待下一位确认人');
      emit('saved');
      return;
    }
    if (!(await validDecisionResponse(result, props.record, frozen.tenant, frozen.owner, frozen.body)))
      throw new Error('平台授权回执与原评估或输入不一致，请核对原提交。');
    if (request.signal.aborted) return;
    existing.value = result as DecisionResponseRecord;
    attempt = undefined;
    unconfirmed.value = false;
    message.success(
      channel.value
        ? '处置请求已受理'
        : isolation.value
          ? '隔离任务已受理，请核对设备回执'
          : '处置任务已受理，请核对设备配置回执与实际流量效果',
    );
    emit('saved');
  } catch (cause) {
    if (!request.signal.aborted) {
      error.value = cause instanceof Error ? cause.message : '处置提交结果未确认，请核对原提交。';
      const status = typeof cause === 'object' && cause !== null && 'status' in cause ? Number(cause.status) : 0;
      if (status >= 400 && status < 500 && status !== 408) {
        attempt = undefined;
        unconfirmed.value = false;
      } else unconfirmed.value = true;
    }
  } finally {
    if (controller === request) saving.value = false;
  }
}
watch(
  () => form.sensor_id,
  () => {
    if (approvedRequest.value) return;
    form.connector_id = connectors.value[0]?.connector_id ?? '';
    form.confirmed = false;
  },
);
watch(
  () => form.connector_id,
  () => {
    if (connector.value && !locked.value && !approvedRequest.value) {
      form.ttl_seconds = Math.min(form.ttl_seconds, connector.value.max_ttl_seconds);
      form.confirmed = false;
    }
  },
);
watch(
  () => [
    props.record.id,
    props.record.sha256,
    props.plan?.sha256,
    session.current.value?.tenant_id,
    session.current.value?.id,
    session.current.value?.role,
    session.current.value?.decision_policy_access,
  ],
  () => {
    controller?.abort();
    attempt = undefined;
    unconfirmed.value = false;
    saving.value = false;
    load();
  },
  { immediate: true },
);
const timer = setInterval(() => {
  now.value = Date.now();
}, 5000);
onScopeDispose(() => {
  stopped = true;
  clearInterval(timer);
  controller?.abort();
});
</script>
<template>
  <a-modal
    :open="true"
    title="处置确认"
    :width="720"
    :footer="null"
    :closable="!locked"
    :mask-closable="!locked"
    :keyboard="!locked"
    @cancel="emit('close')"
  >
    <a-alert
      type="warning"
      show-icon
      :message="
        channel
          ? '请核对冻结告警与策略修订。授权回执记录受理时间，实际结果由通道后续回报。'
          : plan
            ? '核对原方案的执行通道、期限与材料。提交后请查看实际设备回读。'
            : '具备决策策略权限的用户确认后，平台会按策略提交限时任务。'
      "
      class="section-gap"
    />
    <dl class="decision-response-context">
      <dt>原评估</dt>
      <dd class="technical">{{ record.id }}</dd>
      <dt>策略 / 修订</dt>
      <dd>{{ record.policy.name }} / {{ record.policy.revision }}</dd>
      <dt>{{ isolation ? 'EDR 终端 / 置信度' : '源 IP / 置信度' }}</dt>
      <dd>
        {{ isolation?.host_id ?? (record.result.target_ip || '无') }} /
        {{ confidenceText(record.result.confidence, record.result.confidence_kind) }}
      </dd>
      <template v-if="isolation">
        <dt>资产 / 修订</dt>
        <dd class="technical">{{ isolation.asset_id }} / {{ isolation.asset_revision }}</dd>
      </template>
    </dl>
    <section v-if="approval" class="section-gap" aria-label="顺序确认">
      <p>已确认 {{ approval.approvals.length }} / {{ approval.required }}</p>
      <ol class="approval-progress">
        <li v-for="step in approval.required" :key="step">
          <template v-if="approval.approvals[step - 1]"
            >{{ approverNames(approval.approvals[step - 1]!.actor_id, approvers) }} 已确认 ·
            {{ formatTime(approval.approvals[step - 1]!.created_at) }}</template
          >
          <span v-else class="muted">等待 {{ approverNames(levels?.[step - 1], approvers) }}</span>
        </li>
      </ol>
      <a-alert
        v-if="approval.revoked && !existing"
        type="warning"
        show-icon
        message="已有审批权限或账号修订变化，请重新评估。"
      />
      <a-alert
        v-else-if="approvedByUser && !existing"
        type="info"
        show-icon
        message="你的确认已登记，等待下一级审批人确认。"
      />
      <a-alert
        v-else-if="notAssigned && !existing"
        type="info"
        show-icon
        message="当前级别由指定的审批人确认，你可以查看方案。"
      />
    </section>
    <StatePanel
      :loading="pending"
      :error="!sensors.length && !existing && (!channel || !eligible) ? error : undefined"
      @retry="load"
    >
      <template v-if="existing">
        <a-alert
          type="info"
          show-icon
          :message="
            existing.channel
              ? '本评估的处置请求已受理，请按记录标识核对实际结果。'
              : '本评估已确认处置，请按任务记录核对设备回读和执行效果。'
          "
          class="section-gap"
        />
        <dl class="decision-response-context">
          <template v-if="existing.channel">
            <dt>{{ existing.channel.action === 'notify' ? '通知事件' : '网关请求' }}</dt>
            <dd class="technical">{{ existing.channel.record_id }}</dd>
          </template>
          <template v-else>
            <dt>签名任务</dt>
            <dd class="technical">{{ existing.task_id }}</dd>
            <dt>探针 / 注册代次</dt>
            <dd>{{ existing.request.sensor_id }} / {{ existing.request.registration_id }}</dd>
            <dt>联动连接器</dt>
            <dd>{{ existing.request.connector_id }}</dd>
            <dt>{{ isolation ? '隔离期限' : '封禁期限' }}</dt>
            <dd>{{ existing.request.ttl_seconds }} 秒，从任务签发时起计</dd>
          </template>
          <dt>确认 / 保留截止</dt>
          <dd>{{ formatTime(existing.created_at) }} / {{ formatTime(existing.expires_at) }}</dd>
          <dt>操作依据</dt>
          <dd>{{ existing.request.reason }}</dd>
          <dt>授权 SHA-256</dt>
          <dd class="technical">{{ existing.sha256 }}</dd>
        </dl>
        <div class="dialog-actions">
          <a-button @click="emit('close')">返回</a-button>
          <a-button
            v-if="existing.task_id && session.current.value?.role === 'admin'"
            type="primary"
            @click="
              router.push({
                path: isolation ? '/response/actions' : '/sensors/tasks',
                query: { task: existing.task_id },
              })
            "
            >查看任务记录</a-button
          >
        </div>
      </template>
      <a-form v-else-if="sensors.length || channel" :model="form" layout="vertical" @finish="submit">
        <a-alert v-if="error" type="error" show-icon :message="error" class="section-gap" />
        <a-alert
          v-if="unconfirmed"
          type="warning"
          show-icon
          message="提交结果未确认，请用已保留的输入和请求键核对原提交。"
          class="section-gap"
        />
        <a-alert
          v-else-if="!eligible && !channel"
          type="info"
          show-icon
          message="请选择探针；已选观测过期时，请刷新后重新确认设备。"
          class="section-gap"
        />
        <template v-if="!channel">
          <a-form-item label="执行探针" required
            ><a-select
              v-model:value="form.sensor_id"
              aria-label="处置执行探针"
              show-search
              :option-filter-prop="'label'"
              :disabled="locked || !!binding || !!isolation || !!approvedRequest"
              :options="sensors.map(v => ({ value: v.id, label: v.name + ' · ' + v.id }))"
              placeholder="选择可访问联动设备的在线探针"
          /></a-form-item>
          <div class="decision-response-grid">
            <a-form-item label="联动设备" required
              ><a-select
                v-model:value="form.connector_id"
                aria-label="处置联动设备"
                :disabled="locked || !sensor || !!binding || !!isolation || !!approvedRequest"
                :options="
                  connectors.map(v => ({ value: v.connector_id, label: v.device_id + ' · ' + v.version }))
                " /></a-form-item
            ><a-form-item :label="isolation ? '隔离期限（秒）' : '封禁期限（秒）'" required
              ><a-input-number
                v-model:value="form.ttl_seconds"
                :aria-label="isolation ? '处置隔离期限' : '处置封禁期限'"
                :min="30"
                :max="connector?.max_ttl_seconds ?? 30"
                :precision="0"
                :disabled="locked || !!binding || !!approvedRequest"
            /></a-form-item>
          </div>
        </template>
        <a-form-item label="操作依据" required
          ><a-textarea
            v-model:value="form.reason"
            aria-label="处置操作依据"
            :auto-size="{ minRows: 2, maxRows: 4 }"
            :maxlength="500"
            :disabled="locked || !!approvedRequest"
        /></a-form-item>
        <a-checkbox v-model:checked="form.confirmed" :disabled="locked || approvalBlocked">{{
          channel === 'notify'
            ? '确认发送处置通知'
            : channel === 'block_connection'
              ? '确认按原策略提交受控网关处置'
              : isolation
                ? '确认对已核对资产的 EDR 终端执行限时隔离'
                : '确认提交原评估源 IP 的限时封禁配置'
        }}</a-checkbox>
        <p v-if="!isolation && !channel" class="page-description section-gap">
          提交时重新核对当前策略、原研判、告警来源、探针注册与设备配置。保护地址由采集器核验。
        </p>
        <div class="dialog-actions">
          <a-button :disabled="locked" @click="load">{{ channel ? '刷新处置记录' : '刷新探针' }}</a-button><a-button
            :disabled="locked"
            @click="emit('close')"
            >返回</a-button
          >
          <a-button type="primary" html-type="submit" :loading="saving" :disabled="approvalBlocked">{{
            unconfirmed ? '核对原提交' : '确认并提交'
          }}</a-button>
        </div>
      </a-form>
    </StatePanel>
  </a-modal>
</template>
<style scoped>
.decision-response-context {
  display: grid;
  grid-template-columns: 140px minmax(0, 1fr);
  gap: 8px;
  margin: 12px 0;
}
.decision-response-context dt {
  color: var(--muted);
}
.decision-response-context dd {
  margin: 0;
  overflow-wrap: anywhere;
}
.approval-progress {
  margin: 0 0 var(--related-gap);
  padding-left: 20px;
}
.decision-response-grid {
  display: grid;
  grid-template-columns: 1fr 170px;
  gap: var(--related-gap);
}
.decision-response-grid .ant-input-number {
  width: 100%;
}
</style>
