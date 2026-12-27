<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref, shallowRef, watch } from 'vue';
import {
  Alert as AAlert,
  Button as AButton,
  Checkbox as ACheckbox,
  InputNumber as AInputNumber,
  Modal as AModal,
  Select as ASelect,
} from 'ant-design-vue';
import { readSensorDirectory } from '@starbeacon/shared/sensors.ts';
import type { Sensor } from '@starbeacon/shared/types.ts';
import { session } from '../../session';
import {
  gatewayID,
  readGatewayDevices,
  saveGatewayPolicy,
  validGatewayExecutor,
  type GatewayDefinition,
  type GatewayDevice,
  type GatewayExecutor,
  type GatewayFollowUp,
  type GatewayPolicy,
} from './gatewayBlocks';

const props = defineProps<{ policy?: GatewayPolicy }>();
const emit = defineEmits<{ close: []; saved: [] }>();
const d = props.policy?.definition;
const prior = d?.follow_up;
const pluginKey = (device: Pick<GatewayFollowUp, 'plugin_id' | 'generation' | 'connector_id' | 'config_sha256'>) =>
  [device.plugin_id, device.generation, device.connector_id, device.config_sha256].join('/');
const priorPlugin = prior ? pluginKey(prior) : '';
const executorKey = (executor: GatewayExecutor) =>
  [executor.sensor_id, executor.registration_id, executor.config_sha256].join('/');
const priorExecutor = d?.executor ? executorKey(d.executor) : '';
const defaultTime = new Date(Date.now() + 3600000);
const deadline = d ? new Date(d.valid_until) : defaultTime;
const localTime = new Date(deadline.getTime() - deadline.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
const draft = ref({
  id: props.policy?.id ?? '',
  name: d?.name ?? '',
  enabled: d?.enabled ?? false,
  trigger: d?.trigger ?? 'rule',
  registration: d ? d.sensor_id + '/' + d.registration_id : '',
  executor: priorExecutor,
  rule: d?.rule_id ?? '',
  revision: d?.rule_revision ?? '',
  sources: d?.scope.sources.join('\n') ?? '',
  destinations: d?.scope.destinations.join('\n') ?? '',
  lease: d?.lease_seconds ?? 15,
  expires: localTime,
  followUp: !!prior,
  plugin: priorPlugin,
  side: prior?.target_side ?? 'source',
  ttl: prior?.ttl_seconds ?? 60,
});
const sensors = shallowRef<Sensor[]>([]);
const sensorPending = shallowRef(true);
const sensorError = shallowRef('');
const devices = shallowRef<GatewayDevice[]>([]);
const devicePending = shallowRef(false);
const deviceError = shallowRef('');
const saving = shallowRef(false);
const error = shallowRef('');
const current = computed(() => devices.value.find(device => pluginKey(device) === draft.value.plugin));
const registrationOf = (sensor: Sensor) => sensor.id + '/' + sensor.registration_id;
const executors = computed(() => {
  const observer = draft.value.registration.split('/')[0] ?? '';
  return sensors.value.flatMap(sensor => {
    const binding = sensor.health.gateway_block;
    const capabilities = sensor.health.task_capabilities;
    if (
      !observer ||
      sensor.status !== 'online' ||
      binding?.observation !== true ||
      !Array.isArray(capabilities) ||
      !capabilities.includes('gateway.revoke_flow')
    )
      return [];
    const executor = {
      sensor_id: sensor.id,
      registration_id: sensor.registration_id,
      config_sha256: binding.config_sha256,
    };
    return validGatewayExecutor(executor, observer)
      ? [{ executor, name: sensor.name, key: executorKey(executor) }]
      : [];
  });
});
const executionRegistration = computed(() => {
  const { registration, executor } = draft.value;
  return executor ? executor.split('/').slice(0, 2).join('/') : registration;
});
const fallbackRegistration = computed(
  () => d && !sensors.value.some(sensor => registrationOf(sensor) === d.sensor_id + '/' + d.registration_id),
);
let directory: AbortController | undefined;
let catalog: AbortController | undefined;
let write: AbortController | undefined;

async function loadSensors() {
  directory?.abort();
  const controller = new AbortController();
  directory = controller;
  sensorPending.value = true;
  sensorError.value = '';
  try {
    const result = await readSensorDirectory(session.api, controller.signal);
    if (!controller.signal.aborted) sensors.value = result.filter(sensor => sensor.active);
  } catch (err) {
    if (!controller.signal.aborted) sensorError.value = err instanceof Error ? err.message : '采集器目录不可用。';
  } finally {
    if (directory === controller) sensorPending.value = false;
  }
}
async function loadDevices(registration: string, followUp: boolean) {
  catalog?.abort();
  devices.value = [];
  deviceError.value = '';
  devicePending.value = false;
  if (!registration || !followUp) return;
  const [sensor, id] = registration.split('/');
  if (!gatewayID(sensor) || !gatewayID(id)) return;
  const controller = new AbortController();
  catalog = controller;
  devicePending.value = true;
  try {
    const result = await readGatewayDevices(sensor, id, controller.signal);
    if (!controller.signal.aborted) devices.value = result;
  } catch (err) {
    if (!controller.signal.aborted) deviceError.value = err instanceof Error ? err.message : '插件目录不可用。';
  } finally {
    if (catalog === controller) devicePending.value = false;
  }
}
const registrationOptions = computed(() => [
  ...(fallbackRegistration.value && d
    ? [{ value: d.sensor_id + '/' + d.registration_id, label: `${d.sensor_id} · ${d.registration_id}（原绑定）` }]
    : []),
  ...sensors.value.map(sensor => ({
    value: registrationOf(sensor),
    label: `${sensor.name} · ${registrationOf(sensor)}`,
  })),
]);
const executorOptions = computed(() => [
  { value: '', label: '与观测采集器相同' },
  ...(d?.executor && !executors.value.some(item => item.key === priorExecutor)
    ? [{ value: priorExecutor, label: `${d.executor.sensor_id} · ${d.executor.registration_id}（原绑定）` }]
    : []),
  ...executors.value.map(({ key, name, executor }) => ({
    value: key,
    label: `${name} · ${executor.sensor_id}/${executor.registration_id}`,
  })),
]);
const pluginOptions = computed(() => [
  ...(prior && !devices.value.some(device => pluginKey(device) === priorPlugin)
    ? [{ value: priorPlugin, label: `${prior.plugin_id}（原绑定）` }]
    : []),
  ...devices.value.map(device => ({
    value: pluginKey(device),
    label: `${device.plugin_id} · v${device.version} · ${device.device_id} · 代次 ${device.generation}`,
  })),
]);
function changeRegistration(value: unknown) {
  draft.value.registration = String(value ?? '');
  if (draft.value.executor.split('/')[0] === draft.value.registration.split('/')[0]) draft.value.executor = '';
  draft.value.plugin = '';
}
function changeExecutor(value: unknown) {
  draft.value.executor = String(value ?? '');
  draft.value.plugin = '';
}
watch(
  [executionRegistration, () => draft.value.followUp],
  ([registration, followUp]) => {
    void loadDevices(registration, followUp);
  },
  { immediate: true },
);
onMounted(loadSensors);
onScopeDispose(() => {
  directory?.abort();
  catalog?.abort();
  write?.abort();
});

const words = (value: string) =>
  value
    .trim()
    .split(/[\s,，]+/)
    .filter(Boolean);
function toDefinition(): GatewayDefinition {
  const input = {
    ...draft.value,
    id: draft.value.id.trim(),
    rule: draft.value.rule.trim(),
    revision: draft.value.revision.trim(),
  };
  const [sensor, registration] = input.registration.split('/');
  if (!gatewayID(input.id) || !input.name.trim() || !gatewayID(sensor) || !gatewayID(registration))
    throw new Error('请填写策略标识、名称并选择已注册的采集器。');
  if (![input.rule, input.revision].every(value => /^[1-9]\d{0,9}$/.test(value) && Number(value) <= 4294967295))
    throw new Error('规则编号和修订必须是 1 至 4294967295 的整数。');
  const sources = words(input.sources);
  const destinations = words(input.destinations);
  if (
    ![sources, destinations].every(
      list => list.length && list.length <= 16 && list.every(prefix => prefix.includes('/')),
    )
  )
    throw new Error('源侧和目的侧各填写 1 至 16 个 CIDR。');
  const lease = Number(input.lease);
  if (!Number.isInteger(lease) || lease < (input.followUp ? 8 : 5) || lease > 60)
    throw new Error(input.followUp ? '预授权策略的网关租约须为 8 至 60 秒。' : '网关租约须为 5 至 60 秒。');
  const expires = new Date(input.expires).getTime();
  const now = Date.now();
  if (!Number.isFinite(expires) || (input.enabled && (expires <= now || expires > now + 86400000)))
    throw new Error('启用时，授权截止时间须在未来 24 小时内。');
  const definition: GatewayDefinition = {
    enabled: input.enabled,
    name: input.name.trim(),
    trigger: input.trigger,
    sensor_id: sensor,
    registration_id: registration,
    rule_id: input.rule,
    rule_revision: input.revision,
    scope: { sources, destinations },
    lease_seconds: lease,
    valid_until: d && input.expires === localTime ? d.valid_until : new Date(expires).toISOString(),
  };
  if (input.executor) {
    const selected = executors.value.find(item => item.key === input.executor);
    if (selected) definition.executor = selected.executor;
    else if (
      !input.enabled &&
      d?.executor &&
      priorExecutor === input.executor &&
      validGatewayExecutor(d.executor, sensor)
    )
      definition.executor = d.executor;
    else throw new Error('请选择心跳和独立出侧观察均有效的已登记执行网关。');
  }
  if (input.followUp) {
    const selected = current.value;
    const ttl = Number(input.ttl);
    if (selected) {
      if (!Number.isInteger(ttl) || ttl < 30 || ttl > selected.max_ttl_seconds)
        throw new Error('封禁时长须为 30 秒至设备限额。');
      definition.follow_up = {
        plugin_id: selected.plugin_id,
        generation: selected.generation,
        connector_id: selected.connector_id,
        config_sha256: selected.config_sha256,
        target_side: input.side,
        ttl_seconds: ttl,
      };
    } else if (
      !input.enabled &&
      prior &&
      input.registration === d?.sensor_id + '/' + d?.registration_id &&
      input.executor === priorExecutor &&
      input.plugin === priorPlugin &&
      input.side === prior.target_side &&
      ttl === prior.ttl_seconds
    ) {
      definition.follow_up = prior;
    } else {
      throw new Error('请核对设备心跳并选择当前部署的联动插件。');
    }
  }
  return definition;
}
async function submit() {
  if (saving.value) return;
  error.value = '';
  const controller = new AbortController();
  write = controller;
  try {
    const definition = toDefinition();
    saving.value = true;
    await saveGatewayPolicy(draft.value.id.trim(), props.policy?.revision ?? 0, definition, controller.signal);
    if (!controller.signal.aborted) emit('saved');
  } catch (err) {
    if (!controller.signal.aborted) error.value = err instanceof Error ? err.message : '保存失败，请刷新后核对。';
  } finally {
    if (!controller.signal.aborted) saving.value = false;
  }
}
</script>

<template>
  <AModal
    :open="true"
    :title="policy ? '编辑网关策略' : '新建网关策略'"
    width="680px"
    :footer="null"
    :closable="!saving"
    :keyboard="!saving"
    :mask-closable="false"
    @cancel="emit('close')"
  >
    <a-form layout="vertical" :model="draft" :disabled="saving" @finish="submit">
      <AAlert v-if="error" type="error" show-icon :message="error" class="section-gap" />
      <div class="policy-fields">
        <a-form-item label="策略标识" html-for="gateway-policy-id" required>
          <a-input id="gateway-policy-id" v-model:value="draft.id" :maxlength="64" :readonly="!!policy" />
        </a-form-item>
        <a-form-item label="名称" html-for="gateway-policy-name" required>
          <a-input id="gateway-policy-name" v-model:value="draft.name" :maxlength="120" />
        </a-form-item>
        <a-form-item label="触发方式" html-for="gateway-policy-trigger">
          <ASelect
            id="gateway-policy-trigger"
            v-model:value="draft.trigger"
            :options="[
              { value: 'rule', label: '规则即时触发' },
              { value: 'review', label: '研判后触发' },
            ]"
            @keydown.esc.stop
          />
        </a-form-item>
        <a-form-item label="观测采集器" html-for="gateway-policy-sensor" required>
          <ASelect
            id="gateway-policy-sensor"
            :value="draft.registration || undefined"
            :placeholder="sensorPending ? '读取采集器目录中' : '选择采集器'"
            :options="registrationOptions"
            @update:value="changeRegistration"
            @keydown.esc.stop
          />
        </a-form-item>
        <a-form-item label="执行网关" html-for="gateway-policy-executor" class="wide">
          <ASelect
            id="gateway-policy-executor"
            :value="draft.executor"
            :options="executorOptions"
            @update:value="changeExecutor"
            @keydown.esc.stop
          />
        </a-form-item>
        <div v-if="sensorError" class="wide policy-message" role="alert">
          {{ sensorError }} <AButton size="small" @click="loadSensors">重读目录</AButton>
        </div>
        <a-form-item label="规则编号" html-for="gateway-policy-rule" required>
          <a-input id="gateway-policy-rule" v-model:value="draft.rule" inputmode="numeric" />
        </a-form-item>
        <a-form-item label="规则修订" html-for="gateway-policy-revision" required>
          <a-input id="gateway-policy-revision" v-model:value="draft.revision" inputmode="numeric" />
        </a-form-item>
        <a-form-item label="源侧 CIDR" html-for="gateway-policy-sources" required>
          <a-textarea id="gateway-policy-sources" v-model:value="draft.sources" :rows="2" placeholder="每行一个 CIDR" />
        </a-form-item>
        <a-form-item label="目的侧 CIDR" html-for="gateway-policy-destinations" required>
          <a-textarea
            id="gateway-policy-destinations"
            v-model:value="draft.destinations"
            :rows="2"
            placeholder="每行一个 CIDR"
          />
        </a-form-item>
        <a-form-item :label="`网关租约（${draft.followUp ? 8 : 5}–60 秒）`" html-for="gateway-policy-lease" required>
          <AInputNumber id="gateway-policy-lease" v-model:value="draft.lease" />
        </a-form-item>
        <a-form-item label="授权截止时间" html-for="gateway-policy-expires" required>
          <a-input id="gateway-policy-expires" v-model:value="draft.expires" type="datetime-local" />
        </a-form-item>
        <ACheckbox v-model:checked="draft.enabled" class="wide">启用策略</ACheckbox>
        <ACheckbox v-model:checked="draft.followUp" class="wide">流量暂停后允许自动签发联动封禁</ACheckbox>
        <template v-if="draft.followUp">
          <a-form-item label="联动插件及设备" html-for="gateway-policy-plugin" class="wide" required>
            <ASelect
              id="gateway-policy-plugin"
              :value="draft.plugin || undefined"
              :placeholder="devicePending ? '读取插件目录中' : '选择当前部署'"
              :options="pluginOptions"
              @update:value="value => (draft.plugin = String(value ?? ''))"
              @keydown.esc.stop
            />
          </a-form-item>
          <div v-if="!devicePending && draft.registration && !devices.length" class="wide policy-message" role="status">
            {{ deviceError || '当前采集器暂无通过心跳核对的联动插件。' }}
            <AButton size="small" @click="loadDevices(draft.registration, true)">重读插件</AButton>
          </div>
          <a-form-item label="封禁方向" html-for="gateway-policy-side">
            <ASelect
              id="gateway-policy-side"
              v-model:value="draft.side"
              :options="[
                { value: 'source', label: '告警源地址' },
                { value: 'destination', label: '告警目的地址' },
              ]"
              @keydown.esc.stop
            />
          </a-form-item>
          <a-form-item
            :label="`联动封禁时长（30–${current?.max_ttl_seconds ?? 3600} 秒）`"
            html-for="gateway-policy-ttl"
            required
          >
            <AInputNumber id="gateway-policy-ttl" v-model:value="draft.ttl" />
          </a-form-item>
        </template>
      </div>
      <div class="policy-actions">
        <AButton @click="emit('close')">取消</AButton>
        <AButton type="primary" html-type="submit" :loading="saving">保存策略</AButton>
      </div>
    </a-form>
  </AModal>
</template>

<style scoped>
.policy-fields {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0 var(--field-gap);
}
.policy-fields > * {
  min-width: 0;
}
.policy-fields :deep(.ant-input-number) {
  width: 100%;
}
.policy-fields > .ant-checkbox-wrapper {
  margin: 0 0 var(--section-gap);
}
.policy-actions,
.policy-message {
  display: flex;
  align-items: center;
  gap: var(--related-gap);
}
.policy-message {
  margin-bottom: var(--section-gap);
}
.wide {
  grid-column: 1 / -1;
}
.policy-actions {
  justify-content: flex-end;
  margin-top: var(--field-gap);
}
</style>
