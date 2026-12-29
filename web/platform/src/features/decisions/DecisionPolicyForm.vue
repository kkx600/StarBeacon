<script setup lang="ts">
import { computed, nextTick, onScopeDispose, reactive, ref, shallowRef, watch } from 'vue';
import { Modal as AModal, Select as ASelect, InputNumber as AInputNumber, Checkbox as ACheckbox } from 'ant-design-vue';
import { readSensorDirectory } from '@starbeacon/shared/sensors.ts';
import { readyConnector, supportsConnector } from '@starbeacon/shared/response.ts';
import type { Sensor } from '@starbeacon/shared/types.ts';
import type { ModelProvider } from '../models/models';
import { eligibleResponseSensor } from './decisionResponses';
import { session } from '../../session';
import ApprovalLevels from '../approvals/ApprovalLevels.vue';
import { approvalLevels, encodeLevels, readApprovers, type Approver } from '../approvals/approvers';
import {
  policyActions,
  policyModes,
  policyChangeError,
  automationLevels,
  isResponseChannel,
  modeLevels,
  type AutomationLevel,
  policyID,
  validPolicyValidation,
  type PolicyChange,
  type PolicyRecord,
} from './decisionPolicies';
const props = defineProps<{
  record: PolicyRecord | null;
  draft?: PolicyChange;
  busy: boolean;
  unconfirmed: boolean;
  error: string;
  automation?: boolean;
}>();
const emit = defineEmits<{ save: [input: PolicyChange]; confirm: []; close: [] }>();
const draft = props.draft,
  record = props.record,
  d = draft?.definition ?? record?.definition,
  id = draft?.id ?? record?.id ?? 'policy_' + crypto.randomUUID().replaceAll('-', '');
const form = reactive({
  name: draft?.name ?? record?.name ?? '',
  description: draft?.description ?? record?.description ?? '',
  active: String(draft?.active ?? record?.active ?? true),
  expression: d?.expression ?? 'confidence >= threshold && verdict == "confirmed"',
  threshold: d?.threshold ?? 0.8,
  action: d?.candidate_action ?? 'investigate',
  age: d?.max_age_seconds ?? 3600,
  levels: approvalLevels(d?.approval_count ?? 1, d?.approver_ids),
  prefixes: d?.protected_prefixes.join('\n') ?? '',
});
const continuous = reactive({
  mode: d?.mode ?? 'shadow',
  provider_id: d?.continuous?.provider_id ?? '',
  provider_revision: d?.continuous?.provider_revision ?? 0,
  gateway: d?.continuous?.gateway,
  sensor_id: d?.continuous?.automatic?.sensor_id ?? '',
  registration_id: d?.continuous?.automatic?.registration_id ?? '',
  connector_id: d?.continuous?.automatic?.connector_id ?? '',
  config_sha256: d?.continuous?.automatic?.config_sha256 ?? '',
  ttl_seconds: d?.continuous?.automatic?.ttl_seconds ?? 300,
  cooldown_seconds: d?.continuous?.automatic?.cooldown_seconds ?? 3600,
  max_hourly_actions: d?.continuous?.automatic?.max_hourly_actions ?? 10,
  accept_uncalibrated_score: d?.continuous?.automatic?.accept_uncalibrated_score ?? false,
});
const level = ref<AutomationLevel>(d?.automation_level ?? modeLevels[d?.mode ?? 'shadow'].at(-1) ?? 'observe');
const smallBlock = ref(d?.small_block_max_seconds ?? 7200);
const allowedLevels = computed(() => modeLevels[continuous.mode]);
const trigger = reactive({
  enabled: !!d?.continuous?.trigger,
  severities: d?.continuous?.trigger?.severities.slice() ?? ['critical', 'high'],
  max_daily_jobs: d?.continuous?.trigger?.max_daily_jobs ?? 100,
  allow_model_context: d?.continuous?.trigger?.allow_model_context ?? false,
});
type ProviderOption = Pick<ModelProvider, 'id' | 'name' | 'revision' | 'enabled'>;
type GatewayOption = NonNullable<NonNullable<PolicyRecord['definition']['continuous']>['gateway']> & {
  sensor_id: string;
  registration_id: string;
};
const providers = shallowRef<ProviderOption[]>([]),
  sensors = shallowRef<Sensor[]>([]),
  gateways = shallowRef<GatewayOption[]>([]),
  approvers = shallowRef<Approver[]>([]),
  bindingsPending = ref(false),
  bindingsError = ref('');
const channel = computed(() => isResponseChannel(form.action));
const gateway = computed(() => form.action === 'block_connection');
const executionKind = computed(() => (form.action === 'isolate_host' ? ('isolate' as const) : ('block' as const)));
const eligibleSensors = computed(() =>
  sensors.value.filter(v =>
    channel.value
      ? v.active && v.status === 'online' && policyID(v.registration_id)
      : eligibleResponseSensor(v, Date.now(), executionKind.value),
  ),
);
const selectedSensor = computed(() => eligibleSensors.value.find(v => v.id === continuous.sensor_id)),
  connectors = computed(() =>
    (selectedSensor.value?.health.response_connectors ?? []).filter(
      v => readyConnector(v) && supportsConnector(v, executionKind.value),
    ),
  );
let bindingRead: AbortController | undefined;
const localError = ref(''),
  validation = ref(''),
  checking = ref(false),
  errorPanel = ref<HTMLDivElement | null>(null),
  locked = computed(() => props.busy || props.unconfirmed || checking.value);
let stopped = false,
  read: AbortController | undefined;
function input(): PolicyChange {
  const approverIDs = encodeLevels(form.levels);
  const changedMode = d?.mode !== continuous.mode;
  const levelChange =
    props.automation &&
    (changedMode || level.value !== (d?.automation_level ?? modeLevels[d?.mode ?? 'shadow'].at(-1)));
  const requestedLevel = levelChange
    ? level.value
    : changedMode && continuous.mode !== 'shadow'
      ? 'observe'
      : changedMode
        ? undefined
        : d?.automation_level;
  const limit =
    props.automation && smallBlock.value !== (d?.small_block_max_seconds ?? 7200)
      ? smallBlock.value
      : d?.small_block_max_seconds;
  return {
    id,
    expected_revision: draft?.expected_revision ?? record?.revision ?? 0,
    name: form.name.trim(),
    description: form.description.trim(),
    active: form.active === 'true',
    definition: {
      schema_version: 'decision-policy.v1',
      mode: continuous.mode,
      expression: form.expression.trim(),
      threshold: form.threshold,
      candidate_action: form.action,
      max_age_seconds: form.age,
      protected_prefixes: form.prefixes
        .split('\n')
        .map(p => p.trim())
        .filter(Boolean),
      ...(continuous.mode === 'shadow' && !(d?.mode === 'shadow' && d.continuous)
        ? {}
        : {
            continuous: {
              provider_id: continuous.provider_id,
              provider_revision: continuous.provider_revision,
              ...(gateway.value && continuous.mode !== 'shadow' && continuous.gateway
                ? { gateway: continuous.gateway }
                : {}),
              ...(continuous.mode === 'automatic'
                ? {
                    automatic: {
                      sensor_id: continuous.sensor_id,
                      registration_id: continuous.registration_id,
                      connector_id: channel.value ? '' : continuous.connector_id,
                      config_sha256: channel.value ? '' : continuous.config_sha256,
                      ttl_seconds: channel.value ? 0 : continuous.ttl_seconds,
                      cooldown_seconds: continuous.cooldown_seconds,
                      max_hourly_actions: continuous.max_hourly_actions,
                      accept_uncalibrated_score: continuous.accept_uncalibrated_score,
                    },
                    ...(trigger.enabled
                      ? {
                          trigger: {
                            severities: [...trigger.severities],
                            max_daily_jobs: trigger.max_daily_jobs,
                            allow_model_context: trigger.allow_model_context as true,
                          },
                        }
                      : {}),
                  }
                : {}),
            },
          }),
      ...(requestedLevel ? { automation_level: requestedLevel } : {}),
      ...(limit !== undefined ? { small_block_max_seconds: limit } : {}),
      ...(form.levels.length > 1 ? { approval_count: form.levels.length } : {}),
      ...(approverIDs ? { approver_ids: approverIDs } : {}),
    },
  };
}
async function readBindings() {
  if (locked.value || stopped) return;
  bindingRead?.abort();
  const c = new AbortController();
  bindingRead = c;
  bindingsPending.value = true;
  bindingsError.value = '';
  try {
    const path = session.current.value?.role === 'admin' ? '/models/providers' : '/decision-policies/providers';
    const [value, people, rows, gatewayOptions] = await Promise.all([
      session.api.request<{ items: ProviderOption[] }>(path, { signal: c.signal }),
      readApprovers(c.signal),
      continuous.mode === 'automatic' && !gateway.value ? readSensorDirectory(session.api, c.signal) : [],
      gateway.value
        ? session.api.request<{ items: GatewayOption[] }>('/decision-policies/gateways', { signal: c.signal })
        : { items: [] },
    ]);
    if (c.signal.aborted) return;
    if (
      !Array.isArray(value.items) ||
      value.items.length > 100 ||
      !value.items.every(
        v =>
          policyID(v.id) &&
          Number.isSafeInteger(v.revision) &&
          v.revision > 0 &&
          typeof v.enabled === 'boolean' &&
          typeof v.name === 'string',
      )
    )
      throw new Error('模型目录不完整，请刷新后核对。');
    providers.value = value.items.filter(v => v.enabled);
    if (
      !Array.isArray(gatewayOptions.items) ||
      !gatewayOptions.items.every(
        v =>
          policyID(v.id) &&
          Number.isSafeInteger(v.revision) &&
          v.revision > 0 &&
          policyID(v.sensor_id) &&
          policyID(v.registration_id),
      )
    )
      throw new Error('网关策略目录不完整，请刷新后核对。');
    approvers.value = people.filter(v => v.plan_access);
    sensors.value = rows;
    gateways.value = gatewayOptions.items;
  } catch (e) {
    if (!c.signal.aborted) bindingsError.value = e instanceof Error ? e.message : '模型与探针目录读取失败。';
  } finally {
    if (bindingRead === c) bindingsPending.value = false;
  }
}
function chooseProvider(value: unknown) {
  const id = typeof value === 'string' ? value : '';
  continuous.provider_id = id;
  continuous.provider_revision = providers.value.find(v => v.id === id)?.revision ?? 0;
  continuous.accept_uncalibrated_score = false;
  trigger.allow_model_context = false;
}
function chooseSensor(value: unknown) {
  const id = typeof value === 'string' ? value : '';
  const s = sensors.value.find(v => v.id === id);
  continuous.sensor_id = id;
  continuous.registration_id = s?.registration_id ?? '';
  continuous.connector_id = '';
  continuous.config_sha256 = '';
  continuous.accept_uncalibrated_score = false;
  trigger.allow_model_context = false;
}
function chooseConnector(value: unknown) {
  const id = typeof value === 'string' ? value : '';
  const c = connectors.value.find(v => v.connector_id === id);
  continuous.connector_id = id;
  continuous.config_sha256 = c?.config_sha256 ?? '';
  continuous.accept_uncalibrated_score = false;
  trigger.allow_model_context = false;
  if (c) continuous.ttl_seconds = Math.min(continuous.ttl_seconds, c.max_ttl_seconds);
}
function chooseGateway(value: unknown) {
  const option = gateways.value.find(v => v.id === value);
  continuous.gateway = option ? { id: option.id, revision: option.revision } : undefined;
  continuous.sensor_id = option?.sensor_id ?? '';
  continuous.registration_id = option?.registration_id ?? '';
  continuous.accept_uncalibrated_score = false;
  trigger.allow_model_context = false;
}
function focusError() {
  void nextTick(() => errorPanel.value?.focus());
}
watch(
  () => props.error,
  value => {
    if (value) focusError();
  },
  { flush: 'post' },
);
watch(
  () => [form.expression, form.threshold, form.action, form.age, form.prefixes, form.levels],
  () => {
    validation.value = '';
    read?.abort();
  },
);
watch(continuous, () => {
  validation.value = '';
  read?.abort();
});
watch(trigger, () => {
  validation.value = '';
  read?.abort();
});
watch(
  () => form.action,
  () => {
    continuous.accept_uncalibrated_score = false;
    trigger.allow_model_context = false;
  },
);
watch(
  () => [continuous.mode, gateway.value] as const,
  ([mode]) => {
    if (mode === 'automatic' && form.action === 'investigate') form.action = 'block_source';
    if (mode !== 'shadow') {
      void readBindings();
    } else {
      bindingRead?.abort();
    }
    if (!allowedLevels.value.includes(level.value)) level.value = 'observe';
  },
  { immediate: true },
);
watch([level, smallBlock], () => {
  validation.value = '';
  read?.abort();
});
async function validate() {
  if (locked.value) return;
  const c = input();
  localError.value = policyChangeError(c);
  validation.value = '';
  if (localError.value) {
    focusError();
    return;
  }
  const controller = new AbortController();
  read = controller;
  checking.value = true;
  try {
    const value = await session.api.request<unknown>('/decision-policies/validate', {
      method: 'POST',
      body: { definition: c.definition },
      signal: controller.signal,
    });
    if (stopped || controller.signal.aborted) return;
    if (!(await validPolicyValidation(value, c.definition))) throw new Error('策略校验回执与当前定义不一致。');
    if (!stopped && !controller.signal.aborted) validation.value = '表达式与参数校验通过；尚未对研判材料执行评估。';
  } catch (e) {
    if (!stopped && !controller.signal.aborted) {
      localError.value = e instanceof Error ? e.message : '策略校验失败。';
      focusError();
    }
  } finally {
    if (read === controller) checking.value = false;
  }
}
function submit() {
  if (locked.value) return;
  const c = input();
  localError.value = policyChangeError(c);
  if (
    !localError.value &&
    record &&
    c.name === record.name &&
    c.description === record.description &&
    c.active === record.active &&
    JSON.stringify(c.definition) === JSON.stringify(record.definition)
  )
    localError.value = '没有可提交的策略变更。';
  if (localError.value) {
    focusError();
    return;
  }
  emit('save', c);
}
onScopeDispose(() => {
  stopped = true;
  read?.abort();
  bindingRead?.abort();
});
</script>
<template>
  <a-modal
    :open="true"
    :title="record || draft?.expected_revision ? '编辑决策策略' : '创建决策策略'"
    :width="820"
    :body-style="{ maxHeight: 'calc(100vh - 220px)', overflowY: 'auto' }"
    :mask-closable="false"
    :closable="!busy"
    :keyboard="!busy"
    @cancel="emit('close')"
  >
    <a-alert
      type="info"
      show-icon
      message="策略根据模型研判结果决定下一步。建议先用“影子评估”试运行，只记录会怎么做，不会真正处置。"
      class="section-gap"
    />
    <a-alert
      v-if="unconfirmed"
      type="warning"
      show-icon
      message="原提交结果尚未确认，请先核对；字段暂不可编辑。"
      class="section-gap"
    />
    <div
      v-if="localError || error"
      ref="errorPanel"
      role="region"
      aria-label="决策策略校验信息"
      tabindex="-1"
      class="section-gap"
    >
      <a-alert type="error" show-icon :message="error || localError" />
    </div>
    <a-alert v-if="validation" type="success" show-icon :message="validation" class="section-gap" />
    <a-form layout="vertical" :model="form" :disabled="locked" @finish="submit">
      <div class="policy-grid">
        <h3 class="form-section-title">基本信息</h3>
        <a-form-item label="策略名称" html-for="policy-name" required
          ><a-input id="policy-name" v-model:value="form.name" :maxlength="128"
        /></a-form-item>
        <a-form-item label="策略状态" html-for="policy-active"
          ><a-select
            id="policy-active"
            v-model:value="form.active"
            :disabled="locked || (!record && !draft?.expected_revision)"
            :options="[
              { value: 'true', label: '启用' },
              { value: 'false', label: '停用' },
            ]"
            @keydown.esc.stop
        /></a-form-item>
        <a-form-item label="运行模式"
          ><a-select
            v-model:value="continuous.mode"
            aria-label="决策运行模式"
            :options="Object.entries(policyModes).map(([value, label]) => ({ value, label }))"
            @keydown.esc.stop
        /></a-form-item>
        <a-form-item label="候选处置" html-for="policy-action"
          ><a-select
            id="policy-action"
            v-model:value="form.action"
            :disabled="locked"
            :options="
              Object.entries(policyActions)
                .filter(([value]) => continuous.mode !== 'automatic' || value !== 'investigate')
                .map(([value, label]) => ({ value, label }))
            "
            @keydown.esc.stop
        /></a-form-item>
        <template v-if="automation">
          <a-form-item label="场景自动化级别" extra="升级前需有同一场景的有效影子评估。">
            <a-select
              v-model:value="level"
              aria-label="场景自动化级别"
              :options="allowedLevels.map(value => ({ value, label: automationLevels[value] }))"
            />
          </a-form-item>
          <a-form-item
            v-if="form.action === 'block_source' || gateway"
            :label="gateway ? '小影响阻断上限（秒）' : '小影响封禁上限（秒）'"
          >
            <a-input-number
              v-model:value="smallBlock"
              aria-label="小影响封禁上限"
              :min="1"
              :max="7200"
              :precision="0"
            />
          </a-form-item>
        </template>
        <h3 class="form-section-title">判断条件</h3>
        <a-form-item
          label="置信度阈值"
          html-for="policy-threshold"
          extra="取值大于 0 且不超过 1。人工结论足够时按实际准确率比较，否则按模型自报分数比较。"
          ><a-input-number
            id="policy-threshold"
            v-model:value="form.threshold"
            :min="0.001"
            :max="1"
            :step="0.01"
            :precision="3"
        /></a-form-item>
        <a-form-item
          label="材料观测时限（秒）"
          html-for="policy-age"
          extra="按告警进入平台的观测时间核对，范围 60–86400 秒。"
          ><a-input-number id="policy-age" v-model:value="form.age" :min="60" :max="86400" :precision="0"
        /></a-form-item>
      </div>
      <template v-if="continuous.mode !== 'shadow'">
        <h3 class="form-section-title">模型与执行范围</h3>
        <a-alert v-if="bindingsError" type="error" show-icon :message="bindingsError" class="section-gap" />
        <a-form-item label="指定模型" required extra="固定提供方修订。模型停用或修订变化后，本策略不再授权执行。"
          ><a-select
            :value="continuous.provider_id || undefined"
            aria-label="持续决策指定模型"
            :loading="bindingsPending"
            :disabled="locked"
            :options="providers.map(v => ({ value: v.id, label: v.name + ' · 修订 ' + v.revision }))"
            placeholder="选择启用的模型"
            @update:value="chooseProvider"
        /></a-form-item>
        <p class="policy-binding page-description">
          当前绑定：{{ continuous.provider_id || '未选择' }} / {{ continuous.provider_revision || '无' }}。<a-button
            size="small"
            :loading="bindingsPending"
            :disabled="locked"
            @click="readBindings"
            >刷新模型与探针</a-button
          >
        </p>
        <a-form-item
          v-if="gateway"
          label="受控网关策略"
          required
          extra="固定已发布且启用的研判策略修订，沿用其观测范围和阻断期限。"
        >
          <a-select
            :value="continuous.gateway?.id"
            aria-label="受控网关策略"
            :disabled="locked"
            :loading="bindingsPending"
            :options="gateways.map(v => ({ value: v.id, label: v.id + ' · 修订 ' + v.revision }))"
            placeholder="选择已发布的网关策略"
            @update:value="chooseGateway"
          />
        </a-form-item>
        <template v-if="continuous.mode === 'automatic'">
          <a-form-item
            v-if="!gateway"
            :label="channel ? '观测探针' : '执行探针'"
            required
            :extra="
              form.action === 'isolate_host'
                ? '由资产绑定的探针执行隔离。探针重新注册后需核对绑定。'
                : '仅授权该探针、该注册代次观测的告警；重新注册后需重新配置。'
            "
            ><a-select
              :value="continuous.sensor_id || undefined"
              aria-label="自动执行探针"
              :disabled="locked"
              :options="eligibleSensors.map(v => ({ value: v.id, label: v.name + ' · ' + v.id }))"
              :placeholder="channel ? '选择在线观测探针' : '选择具有就绪联动设备的在线探针'"
              @update:value="chooseSensor"
          /></a-form-item>
          <a-form-item v-if="!channel" label="联动设备" required
            ><a-select
              :value="continuous.connector_id || undefined"
              aria-label="自动执行联动设备"
              :disabled="locked || !selectedSensor"
              :options="connectors.map(v => ({ value: v.connector_id, label: v.device_id + ' · ' + v.connector_id }))"
              placeholder="选择设备连接器"
              @update:value="chooseConnector"
          /></a-form-item>
          <div class="policy-grid">
            <a-form-item v-if="!channel" label="封禁期限（秒）" required
              ><a-input-number
                v-model:value="continuous.ttl_seconds"
                aria-label="自动封禁期限"
                :min="30"
                :max="3600"
                :precision="0" /></a-form-item
            ><a-form-item
              label="同一目标冷却时间（秒）"
              required
              :extra="channel ? '同一告警在冷却期内只受理一次。' : '不短于封禁期限，跨策略共享目标冷却。'"
              ><a-input-number
                v-model:value="continuous.cooldown_seconds"
                aria-label="自动封禁冷却时间"
                :min="channel ? 30 : continuous.ttl_seconds"
                :max="86400"
                :precision="0" /></a-form-item
            ><a-form-item label="每小时授权上限" required
              ><a-input-number
                v-model:value="continuous.max_hourly_actions"
                aria-label="自动封禁每小时上限"
                :min="1"
                :max="100"
                :precision="0"
            /></a-form-item>
          </div>
          <a-alert
            type="warning"
            show-icon
            :message="
              channel
                ? '触发时核对策略、告警来源、模型修订和事实引用。模型准确率明显下降时改为人工确认。'
                : '自动执行同时核对策略、告警来源、阈值、处置建议和事实引用。模型准确率明显下降时改为人工确认。'
            "
            class="section-gap"
          />
          <a-checkbox v-model:checked="continuous.accept_uncalibrated_score" :disabled="locked"
            >人工结论不足以核实准确率时，也按模型自报分数自动{{
              channel ? '发起所选动作' : '提交限时处置任务'
            }}</a-checkbox
          >
          <div class="section-gap">
            <a-checkbox v-model:checked="trigger.enabled" aria-label="自动提交新告警研判" :disabled="locked"
              >自动提交指定探针的新告警研判</a-checkbox
            >
          </div>
          <template v-if="trigger.enabled">
            <div class="policy-grid">
              <a-form-item label="自动研判告警等级" required
                ><a-select
                  v-model:value="trigger.severities"
                  mode="multiple"
                  aria-label="自动研判告警等级"
                  :disabled="locked"
                  :options="[
                    { value: 'critical', label: '严重' },
                    { value: 'high', label: '高危' },
                    { value: 'medium', label: '中危' },
                    { value: 'low', label: '低危' },
                  ]" /></a-form-item
              ><a-form-item
                label="每日自动研判上限"
                required
                extra="按 UTC 自然日计算，跨策略修订共享；同时受模型和租户额度约束。"
                ><a-input-number
                  v-model:value="trigger.max_daily_jobs"
                  aria-label="每日自动研判上限"
                  :min="1"
                  :max="1000"
                  :precision="0"
              /></a-form-item>
            </div>
            <a-alert
              type="info"
              show-icon
              message="启用后，新告警的概要字段会发给所选模型，不含原始载荷和原包，模型可能计费。历史告警不补做，停用策略后立即停止。"
              class="section-gap"
            />
            <a-checkbox
              v-model:checked="trigger.allow_model_context"
              aria-label="自动研判数据使用许可"
              :disabled="locked"
              >允许在上述范围和额度内向指定模型提交告警字段，并接受模型调用费用</a-checkbox
            >
          </template>
        </template>
        <a-form-item
          class="section-gap"
          label="处置审批"
          extra="各级由不同的人依次确认，上一级确认后通知下一级。审批人须具备决策策略权限。"
        >
          <ApprovalLevels v-model:levels="form.levels" :approvers="approvers" :disabled="locked" />
        </a-form-item>
      </template>
      <h3 class="form-section-title">表达式与保护范围</h3>
      <a-form-item
        label="决策表达式"
        html-for="policy-expression"
        required
        extra="CEL 布尔表达式，最多 2048 字节。自动执行始终额外核对分数阈值，表达式不能绕过固定门槛。"
        ><a-textarea
          id="policy-expression"
          v-model:value="form.expression"
          :rows="3"
          :maxlength="2048"
          class="technical"
          spellcheck="false"
      /></a-form-item>
      <p class="page-description">
        可用变量：confidence、threshold、verdict、outcome、recommendation、protocol、reference_count、missing_count、evidence_limited、needs_review。未知变量、非布尔结果和循环宏不能保存。
      </p>
      <a-form-item
        label="保护网段"
        html-for="policy-prefixes"
        extra="每行一个规范 IPv4 / IPv6 CIDR，最多 32 个。主机隔离会核对告警两端和资产地址。"
        ><a-textarea
          id="policy-prefixes"
          v-model:value="form.prefixes"
          :rows="2"
          :maxlength="4127"
          placeholder="192.0.2.0/24&#10;2001:db8::/32"
          spellcheck="false"
      /></a-form-item>
      <a-form-item label="维护说明" html-for="policy-description"
        ><a-input id="policy-description" v-model:value="form.description" :maxlength="1000"
      /></a-form-item>
    </a-form>
    <template #footer>
      <a-button :disabled="busy" @click="emit('close')">关闭</a-button
      ><a-button v-if="unconfirmed" type="primary" :loading="busy" :disabled="busy" @click="emit('confirm')"
        >核对原提交</a-button
      ><template v-else
        ><a-button :loading="checking" :disabled="locked" @click="validate">检查表达式</a-button
        ><a-button type="primary" @click="submit" :disabled="locked" :loading="busy">保存</a-button></template
      >
    </template>
  </a-modal>
</template>
<style scoped>
.policy-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0 12px;
}
.policy-binding {
  margin-bottom: 16px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.ant-input-number {
  width: 100%;
}
</style>
