<script setup lang="ts">
import { computed, onMounted, onScopeDispose, reactive, shallowRef } from 'vue';
import {
  Checkbox as ACheckbox,
  Descriptions as ADescriptions,
  InputNumber as AInputNumber,
  Modal as AModal,
  Switch as ASwitch,
} from 'ant-design-vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import { session } from '../../session';

interface InterfaceSettings {
  up: boolean;
  mtu: number;
  coalesce: boolean;
  receive_only: boolean;
  rx_ring: number;
}
interface InterfaceConfig {
  name: string;
  protected?: string;
  capturing: boolean;
  state: {
    up: boolean;
    mtu: number;
    coalesce?: boolean;
    receive_only?: boolean;
    rx_ring?: number;
    rx_ring_max?: number;
    driver?: string;
    speed_mbps?: number;
  };
  settings?: InterfaceSettings;
  outcome?: { applied: boolean; message?: string };
}
const ADescriptionsItem = ADescriptions.Item;
const props = defineProps<{ name: string }>();
const emit = defineEmits<{ close: []; saved: [] }>();
const message = useFeedback();
const data = shallowRef<InterfaceConfig>(),
  pending = shallowRef(true),
  saving = shallowRef(false),
  error = shallowRef(''),
  formError = shallowRef('');
const form = reactive<InterfaceSettings>({ up: true, mtu: 1500, coalesce: false, receive_only: true, rx_ring: 0 });
const path = computed(() => `/network/interfaces/${encodeURIComponent(props.name)}/config`);
const controller = new AbortController();
function accept(value: InterfaceConfig) {
  data.value = value;
  // 没有保存过配置时，按实际状态填入，并采用镜像口的推荐值。
  const { state, settings } = value;
  Object.assign(form, settings ?? { up: true, mtu: state.mtu, coalesce: false, receive_only: true, rx_ring: 0 });
}
async function load() {
  pending.value = true;
  error.value = '';
  try {
    const value = await session.api.request<InterfaceConfig>(path.value, { signal: controller.signal });
    if (!controller.signal.aborted) accept(value);
  } catch (cause) {
    if (!controller.signal.aborted) error.value = cause instanceof Error ? cause.message : '网卡配置读取失败';
  } finally {
    pending.value = false;
  }
}
async function save() {
  if (saving.value || !data.value || data.value.protected) return;
  saving.value = true;
  formError.value = '';
  try {
    const value = await session.api.request<InterfaceConfig>(path.value, {
      method: 'PUT',
      body: { ...form },
      signal: controller.signal,
    });
    if (controller.signal.aborted) return;
    accept(value);
    emit('saved');
    if (value.outcome?.applied) {
      message.success('网卡配置已应用');
      emit('close');
    } else formError.value = value.outcome?.message ?? '网卡配置没有全部生效，请核对实际状态';
  } catch (cause) {
    if (!controller.signal.aborted) formError.value = cause instanceof Error ? cause.message : '网卡配置保存失败';
  } finally {
    saving.value = false;
  }
}
onMounted(load);
onScopeDispose(() => controller.abort());
const speed = (value?: number) => (value ? (value >= 1000 ? `${value / 1000} Gbit/s` : `${value} Mbit/s`) : '未上报');
</script>

<template>
  <a-modal
    :title="name + ' · 网卡配置'"
    open
    :width="640"
    ok-text="应用"
    cancel-text="取消"
    :confirm-loading="saving"
    :ok-button-props="{ disabled: !data || !!data.protected }"
    :closable="!saving"
    :mask-closable="!saving"
    :keyboard="!saving"
    @ok="save"
    @cancel="emit('close')"
  >
    <StatePanel :loading="pending" :error="error" @retry="load">
      <template v-if="data">
        <a-alert
          v-if="data.protected"
          type="info"
          show-icon
          :message="'该网卡不能在这里配置：' + data.protected"
          class="section-gap"
        />
        <a-alert v-if="formError" type="error" show-icon :message="formError" class="section-gap" />
        <a-descriptions bordered :column="2" size="small" class="section-gap">
          <a-descriptions-item label="当前状态">{{ data.state.up ? '启用' : '停用' }}</a-descriptions-item>
          <a-descriptions-item label="当前 MTU">{{ data.state.mtu }}</a-descriptions-item>
          <a-descriptions-item label="报文合并">{{
            data.state.coalesce === undefined ? '未知' : data.state.coalesce ? '开启' : '关闭'
          }}</a-descriptions-item>
          <a-descriptions-item label="接收缓冲">{{
            data.state.rx_ring ? `${data.state.rx_ring} / 最大 ${data.state.rx_ring_max ?? '未知'}` : '未知'
          }}</a-descriptions-item>
          <a-descriptions-item label="驱动">{{ data.state.driver ?? '未知' }}</a-descriptions-item>
          <a-descriptions-item label="速率">{{ speed(data.state.speed_mbps) }}</a-descriptions-item>
        </a-descriptions>
        <a-form v-if="!data.protected" layout="vertical" :model="form">
          <a-form-item label="启用网卡">
            <a-switch
              v-model:checked="form.up"
              :disabled="saving || data.capturing"
              checked-children="启用"
              un-checked-children="停用"
              aria-label="启用网卡"
            />
            <p v-if="data.capturing" class="page-description">正在采集。需要停用时，先在采集配置中移除该网卡。</p>
          </a-form-item>
          <div class="interface-form">
            <a-form-item label="MTU" html-for="interface-mtu">
              <a-input-number
                id="interface-mtu"
                v-model:value="form.mtu"
                :min="576"
                :max="9216"
                :precision="0"
                :disabled="saving"
              />
              <p class="page-description">镜像流量含巨帧时设为 9000，否则超长帧会被网卡丢弃。</p>
            </a-form-item>
            <a-form-item label="接收缓冲" html-for="interface-ring">
              <a-input-number
                id="interface-ring"
                v-model:value="form.rx_ring"
                :min="0"
                :max="data.state.rx_ring_max || 32768"
                :precision="0"
                :disabled="saving"
              />
              <p class="page-description">0 表示保持当前值。流量突发时网卡丢弃较多，可调到最大值。</p>
            </a-form-item>
          </div>
          <a-form-item>
            <a-checkbox v-model:checked="form.receive_only" :disabled="saving">只接收，不发送任何报文</a-checkbox>
            <p class="page-description">关闭 IPv6 与 ARP 应答，避免采集器暴露在镜像网络中。</p>
          </a-form-item>
          <a-form-item>
            <a-checkbox v-model:checked="form.coalesce" :disabled="saving">允许网卡合并报文（GRO 与 LRO）</a-checkbox>
            <p class="page-description">合并后检测和原包看到的不是真实帧，镜像口应保持关闭。</p>
          </a-form-item>
        </a-form>
        <a-alert
          v-if="!data.protected && data.capturing"
          type="warning"
          show-icon
          message="修改 MTU 或接收缓冲时网卡会短暂断开，采集随之中断数秒。"
        />
      </template>
    </StatePanel>
  </a-modal>
</template>

<style scoped>
.interface-form {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: var(--field-gap);
}
.interface-form :deep(.ant-input-number) {
  width: 100%;
}
</style>
