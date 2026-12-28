<script setup lang="ts">
import { useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import { computed, onScopeDispose, shallowRef, watch } from 'vue';
import { session } from '../../session';
import {
  Descriptions as ADescriptions,
  Dropdown as ADropdown,
  Menu as AMenu,
  Modal as AModal,
  Tabs as ATabs,
} from 'ant-design-vue';
import { DownOutlined } from '@ant-design/icons-vue';
const AMenuItem = AMenu.Item;
const ADescriptionsItem = ADescriptions.Item,
  ATabPane = ATabs.TabPane;
import type { Sensor } from '@starbeacon/shared/types.ts';
import type { OfflineProtocolCatalog } from '@starbeacon/shared/protocols.ts';
import ProtocolCapabilitiesDialog from '@starbeacon/shared/components/ProtocolCapabilitiesDialog.vue';
import ProtocolQualificationPanel from './ProtocolQualificationPanel.vue';
import DetectionQualityDialog from '@starbeacon/shared/components/DetectionQualityDialog.vue';
import EngineHealthSummary from '@starbeacon/shared/components/EngineHealthSummary.vue';
import SensorMetrics, { type MetricRange } from '@starbeacon/shared/components/SensorMetrics.vue';
import { mirrorInterfaces } from '@starbeacon/shared/hostMetrics.ts';
import { consoleHint, openCollector } from './connection';
import SensorHealthTag from './SensorHealthTag.vue';
import { basicApplicationState } from '@starbeacon/shared/application.ts';
import { formatBytes } from '@starbeacon/shared/utils/format.ts';
import { packetStates } from '@starbeacon/shared/packetArchives.ts';
import { captureStates, formatTime, formatPercent, formatHealthErrors, taskNames } from '@starbeacon/shared/types.ts';
const message = useFeedback();
const props = defineProps<{ sensor: Sensor | null }>();
const emit = defineEmits<{
  close: [];
  submitted: [];
  configure: [sensor: Sensor];
  respond: [sensor: Sensor];
  certificates: [sensor: Sensor];
  lifecycle: [sensor: Sensor];
}>();
const pending = shallowRef(false);
const protocolsOpen = shallowRef(false);
const offlineProtocols = shallowRef<OfflineProtocolCatalog>();
const qualityOpen = shallowRef(false);
const applicationState = computed(() =>
  basicApplicationState(props.sensor?.health.application_rules) ? props.sensor!.health.application_rules : null,
);
const capture = computed(() => props.sensor?.health.capture);
const captureStatus = computed(() =>
  capture.value?.status
    ? (captureStates[capture.value.status] ?? '状态无法识别')
    : props.sensor?.health.capture_status === 'eve_reader_only'
      ? '外部 EVE 文件'
      : '无数据',
);
const metricRanges: MetricRange[] = [
  { value: 'hour', label: '最近 1 小时', seconds: 3600, refresh: 30 },
  { value: 'day', label: '最近 24 小时', seconds: 86400, refresh: 60 },
  { value: 'week', label: '最近 7 天', seconds: 7 * 86400, refresh: 300 },
];
function loadMetrics(range: MetricRange, signal: AbortSignal) {
  const end = Date.now();
  const query = new URLSearchParams({
    start: new Date(end - range.seconds * 1000).toISOString(),
    end: new Date(end).toISOString(),
  });
  return session.api.request<unknown>(`/sensors/${encodeURIComponent(props.sensor!.id)}/metrics?${query}`, { signal });
}
// 旧版采集器不上报运行数据，直接打开详细信息。
const tab = shallowRef('detail');
let key: string | undefined;
let keySensor = '';
let controller: AbortController | undefined,
  stopped = false;
async function diagnostics() {
  if (!props.sensor || pending.value || stopped || session.current.value?.role !== 'admin') return;
  pending.value = true;
  if (keySensor !== props.sensor.id) {
    key = undefined;
    keySensor = props.sensor.id;
  }
  key ??= crypto.randomUUID();
  const current = new AbortController();
  controller = current;
  try {
    await session.api.request(`/sensors/${encodeURIComponent(props.sensor.id)}/tasks`, {
      method: 'POST',
      body: { kind: 'diagnostics' },
      headers: { 'Idempotency-Key': key },
      signal: current.signal,
    });
    if (current.signal.aborted) return;
    key = undefined;
    message.success('运行诊断已受理，请在任务记录中查看执行回执');
    emit('submitted');
  } catch (e) {
    if (!current.signal.aborted) message.error(e instanceof Error ? e.message : '任务提交失败');
  } finally {
    if (!current.signal.aborted) pending.value = false;
  }
}
watch(
  () => `${props.sensor?.id ?? ''}/${props.sensor?.registration_id ?? ''}`,
  () => {
    controller?.abort();
    pending.value = false;
    protocolsOpen.value = false;
    qualityOpen.value = false;
    key = undefined;
    keySensor = '';
    tab.value = props.sensor?.health.metrics ? 'metrics' : 'detail';
  },
  { immediate: true },
);
watch(protocolsOpen, async (open, _, onCleanup) => {
  offlineProtocols.value = undefined;
  if (!open) return;
  const request = new AbortController();
  onCleanup(() => request.abort());
  try {
    const result = await session.api.request<OfflineProtocolCatalog>('/packet-analysis/protocols', {
      signal: request.signal,
    });
    if (!request.signal.aborted) offlineProtocols.value = result;
  } catch {
    if (!request.signal.aborted) offlineProtocols.value = { state: 'unavailable' };
  }
});
onScopeDispose(() => {
  stopped = true;
  controller?.abort();
});
</script>
<template>
  <a-modal
    title="探针详情"
    :open="sensor !== null"
    :footer="null"
    :width="1080"
    :closable="!pending"
    :mask-closable="!pending"
    :keyboard="!pending"
    @cancel="emit('close')"
  >
    <div v-if="sensor" class="detail-content">
      <a-alert
        v-if="sensor.status !== 'online' || sensor.health_summary?.state === 'no_data'"
        type="warning"
        show-icon
        message="当前没有新鲜的健康数据，以下数值为最后一次观测。"
        class="section-gap"
      />
      <div class="filter-actions section-gap">
        <a-button
          v-if="session.current.value?.role === 'admin'"
          type="primary"
          :disabled="!sensor.console"
          :title="consoleHint(sensor)"
          @click="openCollector(sensor)"
          >进入采集器</a-button
        ><a-button
          v-if="session.current.value?.role === 'admin'"
          :loading="pending"
          :disabled="!sensor.active || !sensor.health.task_capabilities?.includes('diagnostics')"
          @click="diagnostics"
          >运行诊断</a-button
        ><a-button
          v-if="session.current.value?.role === 'admin' && sensor.health.capture?.managed"
          :disabled="
            pending ||
            !sensor.active ||
            !!sensor.lifecycle_state ||
            sensor.status !== 'online' ||
            !sensor.health.task_capabilities?.includes('capture.configure')
          "
          @click="emit('configure', sensor)"
          >采集配置</a-button
        ><a-button @click="qualityOpen = true">检测质量</a-button
        ><a-button @click="protocolsOpen = true">协议能力</a-button
        ><a-button
          v-if="session.current.value?.role === 'admin' && sensor.health.task_capabilities?.includes('response.block')"
          :disabled="pending || !sensor.active || sensor.status !== 'online'"
          @click="emit('respond', sensor)"
          >限时封禁</a-button
        ><a-dropdown v-if="session.current.value?.role === 'admin'" trigger="click">
          <a-button>更多<DownOutlined /></a-button>
          <template #overlay>
            <a-menu>
              <a-menu-item key="certificates" @click="emit('certificates', sensor)">注册与证书</a-menu-item>
              <a-menu-item
                v-if="sensor.lifecycle_state || sensor.health.task_capabilities?.includes('probe.drain')"
                key="lifecycle"
                @click="emit('lifecycle', sensor)"
                >迁移与退役</a-menu-item
              >
            </a-menu>
          </template>
        </a-dropdown>
      </div>
      <a-tabs v-model:active-key="tab" destroy-inactive-tab-pane>
        <a-tab-pane key="metrics" tab="运行监控">
          <SensorMetrics
            :key="sensor.id"
            :ranges="metricRanges"
            :load="loadMetrics"
            :mirrors="mirrorInterfaces(capture)"
            embedded
          />
        </a-tab-pane>
        <a-tab-pane key="detail" tab="详细信息">
          <a-descriptions bordered :column="1" size="small">
            <a-descriptions-item label="名称">{{ sensor.name }}</a-descriptions-item>
            <a-descriptions-item label="探针分组">{{
              sensor.group_name || (sensor.group_id ? '分组名称待核查' : '未分组')
            }}</a-descriptions-item>
            <a-descriptions-item label="部署站点">{{ sensor.site || '未填写' }}</a-descriptions-item>
            <a-descriptions-item label="说明">{{ sensor.description || '未填写' }}</a-descriptions-item>
            <a-descriptions-item label="通信加密">
              <template v-if="sensor.connection"
                >{{ sensor.connection.tls_version }} · {{ sensor.connection.cipher_suite }} · 双向证书验证</template
              ><template v-else>未连接</template>
            </a-descriptions-item>
            <a-descriptions-item v-if="sensor.connection" label="探针证书"
              >{{ formatTime(sensor.connection.certificate_expires_at) }} 到期，到期前自动续签 · SHA-256
              <span class="technical"
                >{{ sensor.connection.certificate_sha256.slice(0, 32) }}…</span
              ></a-descriptions-item
            >
            <a-descriptions-item v-if="sensor.connection" label="连接来源"
              ><span class="technical">{{ sensor.connection.remote_address }}</span> ·
              {{ formatTime(sensor.connection.connected_at) }} 建立</a-descriptions-item
            >
            <a-descriptions-item label="管理信息修订"
              >{{ sensor.metadata_revision ?? '无数据' }} ·
              {{ formatTime(sensor.metadata_updated_at) }}</a-descriptions-item
            >
            <a-descriptions-item label="探针标识"
              ><span class="technical">{{ sensor.id }}</span></a-descriptions-item
            >
            <a-descriptions-item label="注册身份"
              ><span class="technical">{{ sensor.registration_id }}</span></a-descriptions-item
            >
            <a-descriptions-item label="主机名">{{ sensor.health.hostname ?? '无数据' }}</a-descriptions-item>
            <a-descriptions-item label="版本">{{ sensor.health.version || '无数据' }}</a-descriptions-item>
            <a-descriptions-item label="最后观测时间">{{ formatTime(sensor.last_seen) }}</a-descriptions-item>
            <a-descriptions-item label="健康状态">
              <SensorHealthTag :summary="sensor.health_summary" />
            </a-descriptions-item>
            <a-descriptions-item label="CPU / 内存 / 磁盘"
              >{{ formatPercent(sensor.health.cpu_percent) }} / {{ formatPercent(sensor.health.memory_percent) }} /
              {{ formatPercent(sensor.health.disk_percent) }}</a-descriptions-item
            >
            <a-descriptions-item v-if="capture?.managed" label="区间捕获丢包率">{{
              sensor.health_summary?.drop_percent == null
                ? '无数据'
                : sensor.health_summary.drop_percent.toFixed(2) + '%'
            }}</a-descriptions-item>
            <a-descriptions-item label="待传队列">{{
              sensor.health.wal_pending == null ? '无数据' : `${sensor.health.wal_pending} 条`
            }}</a-descriptions-item>
            <a-descriptions-item label="累计接收 / 发送"
              ><span class="technical"
                >{{ formatBytes(sensor.health.rx_bytes) }} / {{ formatBytes(sensor.health.tx_bytes) }}</span
              ></a-descriptions-item
            >
            <a-descriptions-item label="检测状态">{{ captureStatus }}</a-descriptions-item>
            <template v-if="sensor.health.packet_archive"
              ><a-descriptions-item label="原包捕获"
                >{{ packetStates[sensor.health.packet_archive.state] ?? '状态待核查' }} · 观测
                {{ formatTime(sensor.health.packet_archive.observed_at) }}</a-descriptions-item
              ><a-descriptions-item label="原包暂存额度"
                >{{ formatBytes(sensor.health.packet_archive.reserved_bytes) }} /
                {{ formatBytes(sensor.health.packet_archive.quota_bytes) }}</a-descriptions-item
              ><a-descriptions-item label="最近归档确认">{{
                formatTime(sensor.health.packet_archive.last_confirmed_at)
              }}</a-descriptions-item></template
            >
            <a-descriptions-item v-if="sensor.health.network_interfaces" label="本机网卡"
              ><div v-for="nic in sensor.health.network_interfaces" :key="nic.name">
                <span class="technical">{{ nic.name }}</span> · {{ nic.up ? '启用' : '关闭'
                }}{{ nic.loopback ? ' · 回环' : '' }} ·
                <span class="capture-digest"
                  >{{ nic.mac || '未提供 MAC' }}{{ nic.addresses.length ? ' · ' + nic.addresses.join('、') : '' }}</span
                >
              </div></a-descriptions-item
            >
            <template v-if="capture?.managed">
              <a-descriptions-item label="生效采集网卡">{{
                capture.applied_settings?.interfaces.join('、') || '未采集'
              }}</a-descriptions-item>
              <a-descriptions-item label="采集配置修订"
                >期望 {{ capture.revision ?? '无数据' }} / 生效
                {{ capture.applied_revision ?? '无数据' }}</a-descriptions-item
              >
              <a-descriptions-item label="检测观测时间">{{ formatTime(capture.observed_at) }}</a-descriptions-item>
              <a-descriptions-item label="引擎累计流量">{{
                formatBytes(capture.counters?.['decoder.bytes'])
              }}</a-descriptions-item>
              <a-descriptions-item label="捕获计数时间">{{
                formatTime(capture.counters_observed_at)
              }}</a-descriptions-item>
              <a-descriptions-item label="EVE 缓冲占用"
                >{{ formatBytes(capture.spool_bytes) }} / {{ formatBytes(capture.spool_budget) }}</a-descriptions-item
              >
              <a-descriptions-item v-if="capture.rotation_pending" label="来源轮转"
                >旧来源等待持久排空，缓冲文件继续保留</a-descriptions-item
              >
            </template>
            <a-descriptions-item label="应用识别规则">{{
              applicationState
                ? applicationState.rule_count + ' 条 / ' + (applicationState.deployment_id || '尚未部署')
                : '未提供可核对的状态'
            }}</a-descriptions-item>
            <a-descriptions-item v-if="applicationState" label="应用规则快照"
              ><span class="capture-digest">{{ applicationState.rules_sha256 }}</span> ·
              {{ formatTime(applicationState.installed_at) }}</a-descriptions-item
            >
            <a-descriptions-item label="登记规则文件摘要"
              ><span class="capture-digest">{{
                sensor.health.registered_rules_sha256 || '无数据'
              }}</span></a-descriptions-item
            >
            <a-descriptions-item v-if="capture?.rule_policy" label="规则告警例外">
              <div>
                {{
                  capture.rule_policy.next_expiry && Date.parse(capture.rule_policy.next_expiry) <= Date.now()
                    ? '到期待同步'
                    : `已回读 ${capture.rule_policy.active} 条`
                }}
                · {{ formatTime(capture.rule_policy.applied_at) }}
              </div>
              <span class="capture-digest">{{ capture.rule_policy.threshold_sha256 }}</span>
            </a-descriptions-item>
            <a-descriptions-item v-if="capture?.rule_policy?.declarations" label="原生策略声明">
              <div>
                pass {{ capture.rule_policy.declarations.pass_rules }} · noalert
                {{ capture.rule_policy.declarations.noalert_rules }} · 规则内阈值
                {{ capture.rule_policy.declarations.frequency_rules }}
              </div>
              <div>
                全局抑制 {{ capture.rule_policy.declarations.native_suppressions }} · 全局阈值
                {{ capture.rule_policy.declarations.native_thresholds }} · 速率过滤
                {{ capture.rule_policy.declarations.native_rate_filters }}
              </div>
            </a-descriptions-item>
            <a-descriptions-item label="任务能力">{{
              sensor.health.task_capabilities?.map(value => taskNames[value] ?? value).join('、') || '尚未上报'
            }}</a-descriptions-item>
            <a-descriptions-item label="观测异常">{{ formatHealthErrors(sensor.health.errors) }}</a-descriptions-item>
          </a-descriptions>
          <EngineHealthSummary :report="sensor.health.engine_health" />
        </a-tab-pane>
      </a-tabs>
    </div>
  </a-modal>
  <ProtocolCapabilitiesDialog
    :open="protocolsOpen && sensor !== null"
    :name="sensor?.name"
    :report="sensor?.health.protocol_capabilities"
    :capture="capture"
    :offline="offlineProtocols"
    @close="protocolsOpen = false"
  >
    <template #qualification="{ entry }">
      <ProtocolQualificationPanel
        v-if="sensor"
        :key="`${sensor.id}/${sensor.registration_id}/${entry.protocol}`"
        :sensor-id="sensor.id"
        :protocol="entry.protocol"
      />
    </template>
  </ProtocolCapabilitiesDialog>
  <DetectionQualityDialog
    :open="qualityOpen && sensor !== null"
    :capture="capture"
    :online="sensor?.status === 'online'"
    @close="qualityOpen = false"
  />
</template>
<style scoped>
.capture-digest {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  overflow-wrap: anywhere;
}
</style>
