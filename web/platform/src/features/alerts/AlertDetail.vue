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
          <a-alert
            v-if="!deviceAlert"
            type="info"
            show-icon
            message="规则命中不代表攻击成功。当前记录未关联原生会话证据。"
            class="section-gap"
          />
          <a-button
            v-if="canInvestigateIncidents(session.current.value)"
            type="primary"
            class="section-gap"
            :disabled="locked"
            @click="investigate"
            >{{ alert.workflow?.incident_id ? '查看关联事件' : '建立事件调查' }}</a-button
          >
          <a-button v-if="assistantAvailable" class="section-gap" :disabled="locked" @click="analyzeAlert">
            在 AI 助手中查看
          </a-button>
          <a-button
            v-if="canManageDecisionPolicies(session.current.value) && !deviceAlert"
            class="section-gap"
            :disabled="locked"
            @click="startPlaybook"
          >
            运行编排
          </a-button>
          <a-descriptions bordered :column="1" size="small">
            <a-descriptions-item label="告警名称">{{ alert.rule.name }}</a-descriptions-item>
            <a-descriptions-item v-if="deviceAlert" label="来源">{{ alert.event.dataset }}</a-descriptions-item>
            <a-descriptions-item label="事件标识"
              ><span class="technical">{{ alert.event_id }}</span></a-descriptions-item
            >
            <a-descriptions-item label="源 IP / MAC"
              ><IPAddress :ip="alert.source.ip" :port="alert.source.port" inline /> /
              {{ alert.source.mac ?? '无数据' }}</a-descriptions-item
            >
            <a-descriptions-item label="目的 IP / MAC"
              ><IPAddress :ip="alert.destination.ip" :port="alert.destination.port" inline /> /
              {{ alert.destination.mac ?? '无数据' }}</a-descriptions-item
            >
            <a-descriptions-item label="传输 / 应用协议"
              >{{ transportName(alert.network.transport) }} /
              {{ protocolName(alert.network.protocol, alert.destination.port) || '未识别' }}</a-descriptions-item
            >
            <a-descriptions-item label="请求方法 / 路径"
              >{{ alert.http.method ?? '未提供' }} / {{ alert.http.path ?? '未提供' }}</a-descriptions-item
            >
            <a-descriptions-item label="流标识"
              ><span class="technical">{{ alert.suricata.flow_id ?? '未提供' }}</span></a-descriptions-item
            >
            <a-descriptions-item label="事件发生时间">{{ formatTime(alert['@timestamp']) }}</a-descriptions-item>
            <a-descriptions-item label="代理观察时间">{{ formatTime(alert.observed_at) }}</a-descriptions-item>
            <a-descriptions-item label="平台接收时间">{{ formatTime(alert.received_at) }}</a-descriptions-item>
            <a-descriptions-item label="原始摘要"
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
