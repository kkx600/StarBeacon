<script setup lang="ts">
import IPAddress from '../../components/IPAddress.vue';
import { protocolName, transportName } from '@starbeacon/shared/protocolNames.ts';
import { computed, inject, ref, watch } from 'vue';
import { Modal as AModal, Descriptions as ADescriptions, Tabs } from 'ant-design-vue';
const TabPane = Tabs.TabPane;
const ADescriptionsItem = ADescriptions.Item;
import type { Alert } from '@starbeacon/shared/types.ts';
import { canInvestigateIncidents, canManageDecisionPolicies, formatTime } from '@starbeacon/shared/types.ts';
import ByteViewer from '@starbeacon/shared/components/ByteViewer.vue';
import { session } from '../../session';
import { router } from '../../router';
import AlertAssessment from './AlertAssessment.vue';
import AlertTriage from './AlertTriage.vue';
import AlertWatchlistHits from './AlertWatchlistHits.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { alertSeverityTones, statusTone } from '@starbeacon/shared/statusTones.ts';
import { severityName } from '../overview/overview';
import ApplicationAttribution from '@starbeacon/shared/components/ApplicationAttribution.vue';
import { openCopilotAlert } from '../copilot/context';
const props = defineProps<{ alert: Alert | null }>();
const deviceAlert = computed(() => props.alert?.event.dataset?.startsWith('设备告警 · ') ?? false);
const active = ref('evidence'),
  locked = ref(false);
watch(
  () => props.alert?.event_id,
  () => {
    active.value = 'evidence';
    locked.value = false;
  },
);
const emit = defineEmits<{ close: []; changed: [] }>();
const openAssistant = inject(openCopilotAlert, undefined);
const assistantAvailable = computed(
  () => !!openAssistant && (!session.current.value?.access || session.current.value.role === 'admin'),
);
function analyzeAlert() {
  const alert = props.alert;
  if (alert && !locked.value)
    openAssistant?.({ eventID: alert.event_id, digest: alert.raw_sha256, title: alert.rule.name ?? alert.event_id });
}
function investigate() {
  if (!props.alert || locked.value || !canInvestigateIncidents(session.current.value)) return;
  const incident = props.alert.workflow?.incident_id;
  const query = incident
    ? { incident_id: incident }
    : { alert_id: props.alert.event_id, sha256: props.alert.raw_sha256 };
  void router.push({ path: '/incidents', query });
  emit('close');
}
function startPlaybook() {
  if (!props.alert || locked.value || !canManageDecisionPolicies(session.current.value)) return;
  void router.push({
    path: '/response/playbooks',
    query: { event_id: props.alert.event_id, sha256: props.alert.raw_sha256 },
  });
  emit('close');
}
</script>
<template>
  <a-modal
    title="告警详情"
    :open="alert !== null"
    :width="880"
    :footer="null"
    :closable="!locked"
    :mask-closable="!locked"
    :keyboard="!locked"
    @cancel="!locked && emit('close')"
  >
    <Tabs v-if="alert" v-model:active-key="active"
      ><TabPane key="evidence" tab="通信证据" :disabled="locked">
        <div v-if="alert" class="detail-content">
          <header class="alert-summary">
            <div>
              <h3>{{ alert.rule.name || '未命名检测规则' }}</h3>
              <p>
                <StatusTag
                  :tone="statusTone(alertSeverityTones, alert.severity)"
                  :value="severityName[alert.severity] ?? '未知'"
                />
                <span>{{ formatTime(alert['@timestamp']) }}</span>
                <span v-if="deviceAlert">{{ alert.event.dataset }}</span>
              </p>
            </div>
            <div class="filter-actions">
              <a-button
                v-if="canManageDecisionPolicies(session.current.value) && !deviceAlert"
                :disabled="locked"
                @click="startPlaybook"
                >运行编排</a-button
              >
              <a-button v-if="assistantAvailable" :disabled="locked" @click="analyzeAlert">在 AI 助手中查看</a-button>
              <a-button
                v-if="canInvestigateIncidents(session.current.value)"
                type="primary"
                :disabled="locked"
                @click="investigate"
                >{{ alert.workflow?.incident_id ? '查看关联事件' : '建立事件调查' }}</a-button
              >
            </div>
          </header>
          <div class="alert-endpoints">
            <div v-for="(side, label) in { 来源: alert.source, 目的: alert.destination }" :key="label">
              <span class="muted">{{ label }}</span>
              <IPAddress :ip="side.ip" :port="side.port" />
              <small class="technical">MAC {{ side.mac ?? '无数据' }}</small>
            </div>
            <div>
              <span class="muted">协议</span>
              <strong
                >{{ protocolName(alert.network.protocol, alert.destination.port) || '未识别' }} /
                {{ transportName(alert.network.transport) }}</strong
              >
              <small v-if="alert.http.method || alert.http.path" class="technical"
                >{{ alert.http.method }} {{ alert.http.path }}</small
              >
            </div>
          </div>
          <p v-if="!deviceAlert" class="muted alert-note">规则命中不代表攻击成功。当前记录未关联原生会话证据。</p>
          <a-descriptions bordered :column="2" size="small">
            <a-descriptions-item label="观察时间">{{ formatTime(alert.observed_at) }}</a-descriptions-item>
            <a-descriptions-item label="平台接收时间">{{ formatTime(alert.received_at) }}</a-descriptions-item>
            <a-descriptions-item label="规则编号"
              ><span class="technical">{{ alert.rule.id || '未提供' }}</span></a-descriptions-item
            >
            <a-descriptions-item label="流标识"
              ><span class="technical">{{ alert.suricata.flow_id ?? '未提供' }}</span></a-descriptions-item
            >
            <a-descriptions-item label="事件标识" :span="2"
              ><span class="technical">{{ alert.event_id }}</span></a-descriptions-item
            >
            <a-descriptions-item label="原始摘要" :span="2"
              ><span class="technical">{{ alert.raw_sha256 }}</span></a-descriptions-item
            >
          </a-descriptions>
          <ApplicationAttribution
            :attribution="alert.application"
            :raw-digest="alert.raw_sha256"
            :observed="alert.observed_at"
          />
          <ByteViewer v-if="!deviceAlert" :original="alert.event.original" />
          <h2>{{ deviceAlert ? '设备原始记录' : '原始 EVE' }}</h2>
          <pre v-if="alert.event.original" class="raw-data technical">{{ alert.event.original }}</pre>
          <a-empty v-else description="当前账号未获原始载荷读取权限" />
        </div> </TabPane
      ><TabPane
        v-if="canInvestigateIncidents(session.current.value)"
        key="assessment"
        tab="告警研判"
        :disabled="locked && active !== 'assessment'"
        ><AlertAssessment
          v-if="active === 'assessment'"
          :key="alert.event_id + alert.raw_sha256"
          :event-id="alert.event_id"
          :digest="alert.raw_sha256"
          @changed="emit('changed')"
          @locked="locked = $event" /></TabPane
      ><TabPane
        v-if="canManageDecisionPolicies(session.current.value)"
        key="triage"
        tab="模型研判"
        :disabled="locked && active !== 'triage'"
        ><AlertTriage
          v-if="active === 'triage'"
          :key="alert.event_id + alert.raw_sha256"
          :event-id="alert.event_id"
          :digest="alert.raw_sha256"
          @locked="locked = $event" /></TabPane
      ><TabPane v-if="!session.current.value?.access?.asset_group_id" key="watchlist" tab="名单命中" :disabled="locked"
        ><AlertWatchlistHits
          v-if="active === 'watchlist'"
          :key="alert.event_id + alert.raw_sha256"
          :event-id="alert.event_id"
          :digest="alert.raw_sha256" /></TabPane
    ></Tabs>
  </a-modal>
</template>

<style scoped>
.alert-summary {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: var(--panel-inset);
  margin-bottom: var(--section-gap);
}
.alert-summary h3,
.alert-summary p {
  margin: 0;
}
.alert-summary h3 {
  font-size: 16px;
  line-height: 24px;
  overflow-wrap: anywhere;
}
.alert-summary p {
  display: flex;
  align-items: center;
  gap: var(--related-gap);
  margin-top: 4px;
  color: var(--muted);
}
.alert-summary .filter-actions {
  flex: none;
}
.alert-endpoints {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: var(--panel-inset);
  margin-bottom: var(--section-gap);
  padding: var(--section-gap) var(--panel-inset);
  border-radius: 8px;
  background: var(--table-header);
}
.alert-endpoints > div {
  display: grid;
  gap: 2px;
  min-width: 0;
  align-content: start;
}
.alert-endpoints small {
  color: var(--muted);
}
.alert-note {
  margin: 0 0 var(--section-gap);
  font-size: 13px;
}
</style>
