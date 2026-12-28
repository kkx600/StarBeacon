<script setup lang="ts">
import { computed, onMounted, onScopeDispose, reactive, shallowRef } from 'vue';
import { Alert, Button, Input, InputNumber, Modal, Select, Textarea } from 'ant-design-vue';
import { readSensorDirectory } from '@starbeacon/shared/sensors.ts';
import type { Sensor } from '@starbeacon/shared/types.ts';
import { session } from '../../session';
import { lines, validManagedDevice, type DeviceChange, type ManagedDevice, type ManagedPlugin } from './managedDevices';

const props = defineProps<{ item: ManagedDevice | null }>();
const emit = defineEmits<{ saved: [ManagedDevice]; close: [] }>();
const InputPassword = Input.Password;
const spec = props.item?.device;
const plugin = spec?.plugin;
const form = reactive({
  name: props.item?.name ?? '',
  id: spec?.id ?? '',
  device: spec?.device_id ?? '',
  version: spec?.device_version ?? (props.item ? '' : 'starbeacon-http/1'),
  origin: spec?.origin ?? 'https://',
  ca: spec?.ca ?? '',
  allowed: spec?.allowed_targets.join('\n') ?? '',
  protected: spec?.protected_targets.join('\n') ?? '',
  ttl: spec?.max_ttl_seconds ?? 3600,
  executors: props.item?.executors.map(e => e.sensor_id) ?? ([] as string[]),
  kind: (plugin ? 'plugin' : 'http') as 'plugin' | 'http',
  plugin: plugin?.id ?? '',
  address: plugin?.test_address ?? '',
  host: plugin?.test_host ?? '',
  script: plugin?.script ? JSON.stringify(plugin.script, null, 2) : '',
  hosts: plugin?.isolation?.allowed_hosts.join('\n') ?? '',
  protectedHosts: plugin?.isolation?.protected_hosts.join('\n') ?? '',
});
// 已保存的凭据不返回内容，留空表示不变。
const secrets = reactive(
  (props.item?.secret_names ?? ['token']).map(name => ({ name, value: '', saved: !!props.item })),
);
const sensors = shallowRef<Sensor[]>([]);
const busy = shallowRef(false);
const error = shallowRef('');
const controller = new AbortController();
const options = computed(() =>
  sensors.value
    .filter(item => item.active || form.executors.includes(item.id))
    .map(item => ({ value: item.id, label: `${item.name}（${item.id}）` })),
);
const order = computed(() =>
  form.executors.map(id => sensors.value.find(item => item.id === id)?.name ?? id).join(' → '),
);

function binding(): ManagedPlugin | undefined {
  if (form.kind === 'http') return;
  const value: ManagedPlugin = { id: form.plugin.trim() };
  if (form.address.trim()) value.test_address = form.address.trim();
  if (form.host.trim()) value.test_host = form.host.trim();
  if (form.script.trim()) {
    try {
      value.script = JSON.parse(form.script);
    } catch {
      throw new Error('脚本绑定配置不是有效的 JSON。');
    }
  }
  if (form.hosts.trim())
    value.isolation = { allowed_hosts: lines(form.hosts), protected_hosts: lines(form.protectedHosts) };
  return value;
}
async function submit() {
  if (busy.value) return;
  error.value = '';
  let change: DeviceChange;
  try {
    const bound = binding();
    change = {
      expected_revision: props.item?.revision ?? 0,
      name: form.name.trim(),
      device: {
        id: form.id.trim(),
        device_id: form.device.trim(),
        device_version: form.version.trim(),
        origin: form.origin.trim(),
        ca: form.ca,
        allowed_targets: lines(form.allowed),
        protected_targets: lines(form.protected),
        max_ttl_seconds: form.ttl,
        ...(bound ? { plugin: bound } : {}),
      },
      secrets: Object.fromEntries(secrets.filter(s => s.name.trim()).map(s => [s.name.trim(), s.value])),
      executors: form.executors,
    };
  } catch (cause) {
    error.value = (cause as Error).message;
    return;
  }
  busy.value = true;
  try {
    const value = await session.api.request<unknown>('/response-devices', { method: 'POST', body: change });
    if (!validManagedDevice(value)) throw new Error('保存结果没有完整返回，请刷新后核对。');
    emit('saved', value);
  } catch (cause) {
    error.value = cause instanceof Error ? cause.message : '保存失败，请重试。';
  } finally {
    busy.value = false;
  }
}
onMounted(async () => {
  try {
    sensors.value = await readSensorDirectory(session.api, controller.signal);
  } catch (cause) {
    if (!controller.signal.aborted) error.value = cause instanceof Error ? cause.message : '采集器目录读取失败。';
  }
});
onScopeDispose(() => controller.abort());
</script>

<template>
  <Modal
    open
    :title="item ? '修改联动设备' : '添加联动设备'"
    :width="760"
    :mask-closable="false"
    :footer="null"
    @cancel="emit('close')"
  >
    <form class="device-form" @submit.prevent="submit">
      <Alert v-if="error" type="error" show-icon :message="error" />
      <div class="device-grid">
        <label>名称<Input v-model:value="form.name" :maxlength="128" placeholder="例如 边界防火墙" /></label>
        <label
          >管理地址<Input v-model:value="form.origin" :maxlength="256" placeholder="https://10.0.0.5:8443"
        /></label>
        <label
          >连接器编号<Input v-model:value="form.id" :maxlength="64" :disabled="!!item" placeholder="firewall_edge"
        /></label>
        <label>设备编号<Input v-model:value="form.device" :maxlength="64" placeholder="设备自己报告的编号" /></label>
        <label
          >接入方式<Select
            v-model:value="form.kind"
            aria-label="接入方式"
            :options="[
              { value: 'http', label: '平台固定 HTTP 协议' },
              { value: 'plugin', label: '联动插件' },
            ]"
        /></label>
        <label>接口版本<Input v-model:value="form.version" :maxlength="64" /></label>
      </div>
      <label>设备证书的 CA（PEM）<Textarea v-model:value="form.ca" :rows="4" class="technical" /></label>
      <fieldset>
        <legend>访问凭据</legend>
        <div v-for="(secret, index) in secrets" :key="index" class="device-secret">
          <Input v-model:value="secret.name" :maxlength="64" :disabled="secret.name === 'token' || secret.saved" />
          <InputPassword
            v-model:value="secret.value"
            :maxlength="4096"
            autocomplete="new-password"
            :aria-label="'凭据 ' + secret.name"
            :placeholder="secret.saved ? '已保存，留空表示不变' : '凭据内容'"
          />
          <Button v-if="secret.name !== 'token'" @click="secrets.splice(index, 1)">移除</Button>
        </div>
        <Button v-if="form.kind === 'plugin'" @click="secrets.push({ name: '', value: '', saved: false })"
          >添加凭据</Button
        >
        <p class="field-hint">
          token 是访问令牌或模板登录凭据。内容加密保存，保存后不再显示。二进制密钥以 base64: 开头填写。
        </p>
      </fieldset>
      <div class="device-grid">
        <label
          >可以处置的网段（每行一个）<Textarea
            v-model:value="form.allowed"
            :rows="3"
            class="technical"
            placeholder="10.20.0.0/16"
        /></label>
        <label
          >禁止处置的网段（每行一个）<Textarea
            v-model:value="form.protected"
            :rows="3"
            class="technical"
            placeholder="10.20.0.0/24"
        /></label>
        <label>单次最长期限（秒）<InputNumber v-model:value="form.ttl" :min="30" :max="3600" :precision="0" /></label>
      </div>
      <template v-if="form.kind === 'plugin'">
        <div class="device-grid">
          <label>插件编号<Input v-model:value="form.plugin" :maxlength="64" placeholder="已发布的插件编号" /></label>
          <label
            >试运行地址<Input v-model:value="form.address" :maxlength="45" placeholder="文档保留地址，例如 192.0.2.10"
          /></label>
        </div>
        <details>
          <summary>脚本插件与终端隔离</summary>
          <div class="device-grid">
            <label
              >脚本绑定配置（JSON）<Textarea
                v-model:value="form.script"
                :rows="6"
                class="technical"
                placeholder="格式与采集器本机绑定文件的 script 相同，凭据只写名称"
            /></label>
            <div class="device-hosts">
              <label>试运行终端编号<Input v-model:value="form.host" :maxlength="64" /></label>
              <label
                >可以隔离的终端（每行一个）<Textarea v-model:value="form.hosts" :rows="2" class="technical"
              /></label>
              <label
                >禁止隔离的终端（每行一个）<Textarea v-model:value="form.protectedHosts" :rows="2" class="technical"
              /></label>
            </div>
          </div>
        </details>
      </template>
      <label
        >执行采集器<Select
          v-model:value="form.executors"
          mode="multiple"
          aria-label="执行采集器"
          :options="options"
          option-filter-prop="label"
          placeholder="按优先顺序选择，最多 4 台"
      /></label>
      <p class="field-hint">
        <template v-if="order">{{ order }}。</template>第一台为首选。它离线或连不上设备超过 1
        分钟，并且手里的任务已经全部过期后，由下一台可用的接管。恢复后不会自动换回。
      </p>
      <div class="device-actions">
        <Button :disabled="busy" @click="emit('close')">取消</Button>
        <Button type="primary" html-type="submit" :loading="busy">保存</Button>
      </div>
    </form>
  </Modal>
</template>

<style scoped>
.device-form,
.device-form label,
.device-form fieldset,
.device-hosts {
  display: grid;
  align-content: start;
  gap: 8px;
}
.device-form {
  gap: var(--related-gap);
}
.device-form fieldset {
  margin: 0;
  padding: 0;
  border: 0;
}
.device-form legend {
  margin-bottom: 8px;
  font-size: inherit;
}
.device-form p {
  margin: 0;
}
.device-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: var(--field-gap);
}
.device-grid :deep(.ant-input-number) {
  width: 100%;
}
.device-secret {
  display: grid;
  grid-template-columns: 140px minmax(0, 1fr) auto;
  gap: var(--field-gap);
}
.device-form details summary {
  margin-bottom: 8px;
  cursor: pointer;
}
.device-actions {
  display: flex;
  justify-content: flex-end;
  gap: var(--field-gap);
}
</style>
