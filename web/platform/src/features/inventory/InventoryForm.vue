<script setup lang="ts">
import { computed, onScopeDispose, reactive, shallowRef, watch } from 'vue';
import { Modal as AModal, Select as ASelect, Switch as ASwitch } from 'ant-design-vue';
import {
  createDraft,
  criticalityNames,
  purposeNames,
  inventoryObjectNames,
  type InventoryKind,
  type InventoryRecord,
  type InventoryData,
  type GroupRule,
} from './inventory';
import GroupSelector from './GroupSelector.vue';
import type { ResponseDevice } from '@starbeacon/shared/responseDevices.ts';
import { edrDeviceKey, matchesEDRDevice, readEDRDevices } from './edrDevices';
import { session } from '../../session';
const props = defineProps<{
  kind: InventoryKind;
  record: InventoryRecord | null;
  draft?: InventoryData;
  groups?: { value: string; label: string }[];
  pending: boolean;
  error: string;
}>();
const emit = defineEmits<{ save: [data: InventoryData, id: string]; close: [] }>();
const form = reactive(createDraft(props.kind, props.record?.data ?? props.draft)),
  id = props.record?.id ?? `obj_${crypto.randomUUID().replaceAll('-', '')}`;
const interfaceKeys = shallowRef((form.interfaces ?? []).map(() => crypto.randomUUID()));
const ipText = reactive((form.interfaces ?? []).map(iface => iface.ips.join('\n')));
const addressed = computed(() => props.kind === 'assets' || props.kind === 'networks');
const tags = shallowRef(form.tags?.join('、') ?? '');
const groupMode = shallowRef(form.rule ? 'dynamic' : 'static');
const rule = reactive({ network_domain: '', prefix: '', organization_id: '', business_id: '', ...form.rule });
const ruleTags = shallowRef(form.rule?.tags?.join('、') ?? '');
const preview = shallowRef<{ count: number; truncated: boolean } | null>(null),
  previewError = shallowRef(''),
  previewPending = shallowRef(false);
let previewController: AbortController | undefined;

function readTags(text: string) {
  return text
    .split(/[、,\n]/)
    .map(value => value.trim())
    .filter(Boolean);
}
function groupRule(): GroupRule {
  return { ...rule, tags: readTags(ruleTags.value) };
}
watch([rule, ruleTags, groupMode], () => {
  previewController?.abort();
  previewPending.value = false;
  preview.value = null;
  previewError.value = '';
});
onScopeDispose(() => previewController?.abort());
async function previewGroup() {
  previewController?.abort();
  const controller = new AbortController();
  previewController = controller;
  previewPending.value = true;
  previewError.value = '';
  preview.value = null;
  try {
    const result = await session.api.request<{ count: number; truncated: boolean }>('/inventory/groups/preview', {
      method: 'POST',
      body: groupRule(),
      signal: controller.signal,
    });
    if (!controller.signal.aborted) preview.value = result;
  } catch (cause) {
    if (!controller.signal.aborted) previewError.value = cause instanceof Error ? cause.message : '无法预览资产组';
  } finally {
    if (controller === previewController) previewPending.value = false;
  }
}
const edrEnabled = shallowRef(!!form.edr),
  devices = shallowRef<ResponseDevice[]>([]),
  devicesPending = shallowRef(false),
  devicesError = shallowRef(''),
  bindingError = shallowRef('');
const hostID = shallowRef(form.edr?.host_id ?? ''),
  protectedHost = shallowRef(form.edr?.protected ?? false);
const boundDevice = shallowRef(form.edr ? edrDeviceKey(form.edr) : undefined);
const deviceOptions = computed(() => {
  const options = devices.value.map(v => ({ value: edrDeviceKey(v), label: `${v.sensor_name} / ${v.device_id}` }));
  const initial = props.record?.data.edr;
  if (initial && !devices.value.some(v => matchesEDRDevice(v, initial))) {
    const key = edrDeviceKey(initial);
    const current = options.find(v => v.value === key);
    if (current) current.value += '/current';
    options.unshift({ value: key, label: `原绑定 / ${initial.device_id}` });
  }
  return options;
});
watch(
  edrEnabled,
  async (enabled, _previous, onCleanup) => {
    devicesError.value = '';
    devicesPending.value = false;
    if (!enabled || props.kind !== 'assets') return;
    const controller = new AbortController();
    onCleanup(() => controller.abort());
    devicesPending.value = true;
    try {
      const rows = await readEDRDevices(session.api, controller.signal);
      if (!controller.signal.aborted) devices.value = rows;
    } catch (cause) {
      if (!controller.signal.aborted) devicesError.value = cause instanceof Error ? cause.message : 'EDR 设备读取失败';
    } finally {
      if (!controller.signal.aborted) devicesPending.value = false;
    }
  },
  { immediate: true },
);
const rules = {
  name: [
    { required: true, message: '请输入名称', trigger: 'blur' },
    { max: 128, message: '名称不能超过 128 个字符' },
  ],
  network_domain: [{ required: true, message: '请输入网络域', trigger: 'blur' }],
  prefix: [{ required: true, message: '请输入 IPv4 或 IPv6 网段', trigger: 'blur' }],
};
function addInterface() {
  form.interfaces ??= [];
  form.interfaces.push({ name: '', mac: '', ips: [] });
  ipText.push('');
  interfaceKeys.value = [...interfaceKeys.value, crypto.randomUUID()];
}
function removeInterface(index: number) {
  form.interfaces?.splice(index, 1);
  ipText.splice(index, 1);
  interfaceKeys.value = interfaceKeys.value.filter((_key, i) => i !== index);
}
function submit() {
  if (props.pending) return;
  const data = JSON.parse(JSON.stringify(form)) as InventoryData;
  if (props.kind === 'assets') data.tags = readTags(tags.value);
  if (props.kind === 'groups') {
    if (groupMode.value === 'dynamic') data.rule = groupRule();
    else delete data.rule;
  }
  data.interfaces?.forEach((iface, index) => {
    iface.ips = (ipText[index] ?? '')
      .trim()
      .split(/[\s,]+/)
      .filter(Boolean);
  });
  bindingError.value = '';
  if (edrEnabled.value) {
    const initial = props.record?.data.edr;
    const selected =
      initial && edrDeviceKey(initial) === boundDevice.value
        ? initial
        : devices.value.find(v => edrDeviceKey(v) === boundDevice.value?.replace(/\/current$/, ''));
    if (
      !selected ||
      !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(hostID.value) ||
      !data.interfaces?.some(item => item.ips.length)
    ) {
      bindingError.value = '请选择 EDR 设备，填写稳定终端编号，并登记资产的 IP 地址。';
      return;
    }
    data.edr = {
      sensor_id: selected.sensor_id,
      registration_id: selected.registration_id,
      connector_id: selected.connector_id,
      device_id: selected.device_id,
      config_sha256: selected.config_sha256,
      host_id: hostID.value,
      protected: protectedHost.value,
    };
  } else delete data.edr;
  emit('save', data, id);
}
</script>
<template>
  <a-modal
    :title="`${record ? '编辑' : '创建'}${inventoryObjectNames[kind]}`"
    open
    :width="760"
    :footer="null"
    :mask-closable="!pending"
    :closable="!pending"
    :keyboard="!pending"
    @cancel="emit('close')"
  >
    <a-form :model="form" :rules="rules" layout="vertical" :disabled="pending" @finish="submit">
      <a-alert v-if="error" :message="error" type="error" show-icon class="section-gap" />
      <a-alert
        v-if="draft && kind === 'assets'"
        type="info"
        show-icon
        message="观测地址仅作为登记线索。请确认资产名称、接口与归属；MAC 未自动带入，避免把网关地址登记为设备接口。"
        class="section-gap"
      />
      <div class="inventory-fields">
        <a-form-item label="名称" name="name"><a-input v-model:value="form.name" :maxlength="128" /></a-form-item>
        <a-form-item v-if="kind !== 'networks'" label="责任人" name="owner"
          ><a-input v-model:value="form.owner" :maxlength="128"
        /></a-form-item>
        <a-form-item v-if="addressed" label="网络域" name="network_domain"
          ><a-input v-model:value="form.network_domain" :maxlength="128" placeholder="同一地址空间的稳定名称"
        /></a-form-item>
        <a-form-item v-if="addressed" label="资产组" html-for="inventory-group"
          ><a-select
            v-if="groups"
            id="inventory-group"
            v-model:value="form.group_id"
            :options="groups"
            placeholder="选择资产组" /><GroupSelector
            v-else
            input-id="inventory-group"
            :model-value="form.group_id ?? ''"
            :disabled="pending"
            @update:model-value="form.group_id = $event"
        /></a-form-item>
        <a-form-item v-if="kind === 'assets' || kind === 'businesses'" label="重要性" html-for="inventory-criticality"
          ><a-select
            id="inventory-criticality"
            aria-label="重要性"
            v-model:value="form.criticality"
            :options="Object.entries(criticalityNames).map(([value, label]) => ({ value, label }))"
        /></a-form-item>
        <a-form-item v-if="kind === 'networks'" label="网段" name="prefix"
          ><a-input v-model:value="form.prefix" placeholder="192.0.2.0/24 或 2001:db8::/32"
        /></a-form-item>
        <a-form-item v-if="kind === 'networks'" label="用途" html-for="inventory-purpose"
          ><a-select
            id="inventory-purpose"
            aria-label="用途"
            v-model:value="form.purpose"
            :options="Object.entries(purposeNames).map(([value, label]) => ({ value, label }))"
        /></a-form-item>
        <a-form-item v-if="kind === 'assets' || kind === 'businesses'" label="组织" html-for="inventory-organization">
          <GroupSelector
            input-id="inventory-organization"
            kind="organizations"
            :disabled="pending"
            :model-value="form.organization_id ?? ''"
            @update:model-value="
              value => {
                form.organization_id = value;
                if (kind === 'assets') form.business_id = '';
              }
            "
          />
        </a-form-item>
        <a-form-item v-if="kind === 'assets'" label="业务系统" html-for="inventory-business">
          <GroupSelector
            input-id="inventory-business"
            kind="businesses"
            :disabled="pending || !form.organization_id"
            :organization-id="form.organization_id"
            :model-value="form.business_id ?? ''"
            @update:model-value="form.business_id = $event"
          />
        </a-form-item>
        <a-form-item v-if="kind === 'assets'" label="标签" html-for="inventory-tags">
          <a-input id="inventory-tags" v-model:value="tags" placeholder="用顿号分隔" />
        </a-form-item>
        <a-form-item v-if="kind === 'businesses'" label="业务时间" html-for="inventory-hours">
          <a-input id="inventory-hours" v-model:value="form.service_hours" :maxlength="256" />
        </a-form-item>
        <a-form-item v-if="kind === 'groups'" label="分组方式" html-for="inventory-group-mode">
          <a-select
            id="inventory-group-mode"
            v-model:value="groupMode"
            :options="[
              { value: 'static', label: '静态组' },
              { value: 'dynamic', label: '动态组' },
            ]"
          />
        </a-form-item>
        <a-form-item v-if="kind !== 'assets'" label="使用状态" html-for="inventory-active"
          ><a-switch
            id="inventory-active"
            aria-label="使用状态"
            v-model:checked="form.active"
            checked-children="使用中"
            un-checked-children="停用"
        /></a-form-item>
      </div>
      <template v-if="kind === 'groups' && groupMode === 'dynamic'">
        <div class="inventory-fields">
          <a-form-item label="网络域" html-for="group-rule-domain"
            ><a-input id="group-rule-domain" v-model:value="rule.network_domain"
          /></a-form-item>
          <a-form-item label="网段" html-for="group-rule-prefix"
            ><a-input id="group-rule-prefix" v-model:value="rule.prefix"
          /></a-form-item>
          <a-form-item label="标签" html-for="group-rule-tags"
            ><a-input id="group-rule-tags" v-model:value="ruleTags" placeholder="用顿号分隔"
          /></a-form-item>
          <a-form-item label="组织" html-for="group-rule-organization"
            ><GroupSelector
              input-id="group-rule-organization"
              v-model="rule.organization_id"
              kind="organizations"
              :disabled="pending"
          /></a-form-item>
          <a-form-item label="业务系统" html-for="group-rule-business"
            ><GroupSelector
              input-id="group-rule-business"
              v-model="rule.business_id"
              kind="businesses"
              :organization-id="rule.organization_id"
              :disabled="pending"
          /></a-form-item>
        </div>
        <div class="filter-actions section-gap">
          <a-button :loading="previewPending" @click="previewGroup">预览成员</a-button>
          <span v-if="preview" role="status">匹配 {{ preview.count }}{{ preview.truncated ? ' 项以上' : ' 项' }}</span>
        </div>
        <a-alert v-if="previewError" type="error" show-icon :message="previewError" class="section-gap" />
      </template>
      <section v-if="kind === 'assets'" class="interface-editor">
        <div class="panel-header">
          <h2>网络接口</h2>
          <a-button size="small" :disabled="pending || (form.interfaces?.length ?? 0) >= 32" @click="addInterface"
            >添加接口</a-button
          >
        </div>
        <p v-if="!form.interfaces?.length" class="page-description">尚未配置网络接口，可保存后继续完善通信地址。</p>
        <div v-for="(iface, index) in form.interfaces" :key="interfaceKeys[index]" class="interface-fields">
          <a-form-item
            label="接口名称"
            :html-for="'inventory-interface-' + interfaceKeys[index]"
            :name="['interfaces', index, 'name']"
            :rules="[{ required: true, message: '请输入接口名称' }]"
            ><a-input
              :id="'inventory-interface-' + interfaceKeys[index]"
              v-model:value="iface.name"
              :maxlength="128"
              placeholder="eth0"
          /></a-form-item>
          <a-form-item label="MAC 地址" :html-for="'inventory-mac-' + interfaceKeys[index]"
            ><a-input
              :id="'inventory-mac-' + interfaceKeys[index]"
              aria-label="MAC 地址"
              v-model:value="iface.mac"
              placeholder="aa:bb:cc:dd:ee:ff"
          /></a-form-item>
          <a-form-item label="IP 地址" :html-for="'inventory-ip-' + interfaceKeys[index]" class="interface-addresses"
            ><a-textarea
              :id="'inventory-ip-' + interfaceKeys[index]"
              aria-label="IP 地址"
              v-model:value="ipText[index]"
              :auto-size="{ minRows: 2, maxRows: 4 }"
              placeholder="每行一个 IP 地址，支持 IPv4 与 IPv6"
          /></a-form-item>
          <a-button class="interface-remove" :disabled="pending" danger size="small" @click="removeInterface(index)"
            >移除接口</a-button
          >
        </div>
      </section>
      <section v-if="kind === 'assets'" aria-label="EDR 终端绑定" class="section-gap">
        <a-form-item label="绑定 EDR 终端" html-for="inventory-edr">
          <a-switch id="inventory-edr" v-model:checked="edrEnabled" aria-label="绑定 EDR 终端" />
        </a-form-item>
        <template v-if="edrEnabled">
          <a-alert
            v-if="bindingError || devicesError"
            :message="bindingError || devicesError"
            type="error"
            show-icon
            class="section-gap"
          />
          <div class="inventory-fields">
            <a-form-item label="EDR 设备" html-for="inventory-edr-device">
              <a-select
                id="inventory-edr-device"
                v-model:value="boundDevice"
                :options="deviceOptions"
                :loading="devicesPending"
                placeholder="选择联动设备"
              />
            </a-form-item>
            <a-form-item label="EDR 终端编号" html-for="inventory-edr-host">
              <a-input id="inventory-edr-host" v-model:value="hostID" :maxlength="64" />
            </a-form-item>
            <a-form-item label="禁止隔离" html-for="inventory-edr-protected">
              <a-switch id="inventory-edr-protected" v-model:checked="protectedHost" aria-label="禁止隔离" />
            </a-form-item>
          </div>
        </template>
      </section>
      <a-form-item label="说明" html-for="inventory-description"
        ><a-input id="inventory-description" aria-label="说明" v-model:value="form.description" :maxlength="1024"
      /></a-form-item>
      <div class="filter-actions">
        <a-button type="primary" html-type="submit" :loading="pending">保存</a-button
        ><a-button :disabled="pending" @click="emit('close')">取消</a-button>
      </div>
    </a-form>
  </a-modal>
</template>
<style scoped>
.inventory-fields,
.interface-fields {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0 var(--field-gap);
  min-width: 0;
}
.interface-editor {
  margin-bottom: var(--section-gap);
}
.interface-editor .panel-header {
  padding: 0 0 var(--section-gap);
}
.interface-fields {
  padding: var(--section-gap);
  border: 1px solid var(--line);
  border-radius: 6px;
  margin-bottom: var(--section-gap);
  background: var(--surface);
}
.interface-addresses {
  grid-column: 1/-1;
}
.interface-remove {
  justify-self: start;
  grid-column: 1/-1;
}
</style>
