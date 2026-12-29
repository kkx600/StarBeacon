<script setup lang="ts">
import IPAddress from '../../components/IPAddress.vue';
import { protocolName, transportName } from '@starbeacon/shared/protocolNames.ts';
import { computed, inject, ref, watch } from 'vue';
import { Drawer as ADrawer, Tabs } from 'ant-design-vue';
import { LeftOutlined, RightOutlined } from '@ant-design/icons-vue';
const TabPane = Tabs.TabPane;
import type { Alert } from '@starbeacon/shared/types.ts';
import { assessmentStatuses, assessmentStatusTones } from './assessment';
import { canInvestigateIncidents, canManageDecisionPolicies, formatTime } from '@starbeacon/shared/types.ts';
import { session } from '../../session';
import { router } from '../../router';
import AlertAssessment from './AlertAssessment.vue';
import AlertEvidence from './AlertEvidence.vue';
import AlertTriage from './AlertTriage.vue';
import AlertWatchlistHits from './AlertWatchlistHits.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { alertSeverityTones, statusTone } from '@starbeacon/shared/statusTones.ts';
import { severityName } from '../overview/overview';
import { openCopilotAlert } from '../copilot/context';
import { usePacketViewer } from '../traffic/usePacketViewer';
import { packetViewerLink } from '../traffic/packetView';
const props = defineProps<{ alert: Alert | null; hasPrevious?: boolean; hasNext?: boolean }>();
const deviceAlert = computed(() => props.alert?.event.dataset?.startsWith('设备告警 · ') ?? false);
const active = ref('evidence'),
  locked = ref(false);
watch(
  () => props.alert?.event_id,
  () => {
    locked.value = false;
  },
);
const emit = defineEmits<{ close: []; changed: []; step: [offset: -1 | 1] }>();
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
const viewer = usePacketViewer();
// 在新标签页打开，返回后仍停在当前告警。
function openPackets() {
  if (!props.alert) return;
  const link = packetViewerLink('alert', props.alert.event_id, '', props.alert.raw_sha256);
  window.open(router.resolve(link).href, '_blank', 'noopener');
}
function startPlaybook() {
  if (!props.alert || locked.value || !canManageDecisionPolicies(session.current.value)) return;
  void router.push({
    path: '/response/playbooks',
    query: { event_id: props.alert.event_id, sha256: props.alert.raw_sha256 },
  });
  emit('close');
}
const canChat = computed(() => session.current.value?.role === 'admin');
// 把当前告警带入智能对话，包含规则原文和通信内容。
function discuss() {
  if (!props.alert || locked.value) return;
  void router.push({
    path: '/ai/assistant',
    query: { alert: props.alert.event_id, sha256: props.alert.raw_sha256, name: props.alert.rule.name || undefined },
  });
  emit('close');
}
</script>
<template>
  <a-drawer
    :open="alert !== null"
    width="min(1080px, 94vw)"
    placement="right"
    class="alert-drawer"
    :closable="!locked"
    :mask-closable="!locked"
    :keyboard="!locked"
    @close="!locked && emit('close')"
  >
    <template #title>
      <div v-if="alert" class="alert-title">
        <h2 :title="alert.rule.name">{{ alert.rule.name || '未命名检测规则' }}</h2>
        <p>
          <StatusTag
            :tone="statusTone(alertSeverityTones, alert.severity)"
            :value="severityName[alert.severity] ?? '未知'"
          />
          <StatusTag
            v-if="alert.workflow && alert.workflow.status !== 'expired'"
            :tone="assessmentStatusTones[alert.workflow.status]"
            :value="assessmentStatuses[alert.workflow.status]"
          />
          <span>{{ formatTime(alert['@timestamp']) }}</span>
          <span v-if="deviceAlert">{{ alert.event.dataset }}</span>
          <span v-else>规则 {{ alert.rule.id || '未提供' }}</span>
        </p>
      </div>
    </template>
    <template #extra>
      <a-button :disabled="!hasPrevious || locked" aria-label="上一条告警" title="上一条" @click="emit('step', -1)"
        ><LeftOutlined
      /></a-button>
      <a-button :disabled="!hasNext || locked" aria-label="下一条告警" title="下一条" @click="emit('step', 1)"
        ><RightOutlined
      /></a-button>
    </template>
    <template v-if="alert">
      <div class="alert-endpoints">
        <div>
          <span class="muted">来源</span>
          <IPAddress :ip="alert.source.ip" :port="alert.source.port" />
          <small class="technical">{{ alert.source.mac }}</small>
        </div>
        <div class="alert-direction">
          <strong>{{ protocolName(alert.network.protocol, alert.destination.port) || '未识别应用协议' }}</strong>
          <span aria-hidden="true">→</span>
          <small>{{ transportName(alert.network.transport) }}</small>
        </div>
        <div>
          <span class="muted">目的</span>
          <IPAddress :ip="alert.destination.ip" :port="alert.destination.port" />
          <small class="technical">{{ alert.destination.mac }}</small>
        </div>
        <div class="filter-actions">
          <a-button
            v-if="canInvestigateIncidents(session.current.value)"
            type="primary"
            :disabled="locked"
            @click="investigate"
            >{{ alert.workflow?.incident_id ? '查看关联事件' : '创建事件调查' }}</a-button
          >
          <a-button v-if="viewer && !deviceAlert" @click="openPackets">查看原包</a-button>
          <a-button
            v-if="canManageDecisionPolicies(session.current.value) && !deviceAlert"
            :disabled="locked"
            @click="startPlaybook"
            >运行编排</a-button
          >
          <a-button
            v-if="assistantAvailable"
            title="在 AI 助手中查看证据与研判"
            :disabled="locked"
            @click="analyzeAlert"
            >AI 助手</a-button
          >
          <a-button v-if="canChat" title="把这条告警带入智能对话" :disabled="locked" @click="discuss"
            >智能对话</a-button
          >
        </div>
      </div>
      <Tabs v-model:active-key="active" class="alert-tabs"
        ><TabPane key="evidence" tab="通信证据" :disabled="locked">
          <AlertEvidence v-if="!deviceAlert" :alert="alert" />
          <template v-else>
            <h2>设备原始记录</h2>
            <pre v-if="alert.event.original" class="raw-data technical">{{ alert.event.original }}</pre>
            <a-empty v-else description="当前账号未获原始载荷读取权限" />
          </template> </TabPane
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
        ><TabPane
          v-if="!session.current.value?.access?.asset_group_id"
          key="watchlist"
          tab="名单命中"
          :disabled="locked"
          ><AlertWatchlistHits
            v-if="active === 'watchlist'"
            :key="alert.event_id + alert.raw_sha256"
            :event-id="alert.event_id"
            :digest="alert.raw_sha256" /></TabPane
      ></Tabs>
    </template>
  </a-drawer>
</template>

<style scoped>
.alert-title h2 {
  overflow: hidden;
  font-size: 16px;
  line-height: 24px;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.alert-title p {
  display: flex;
  gap: var(--related-gap);
  align-items: center;
  margin: 4px 0 0;
  color: var(--muted);
  font-size: 13px;
  font-weight: 400;
}
.alert-endpoints {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto minmax(0, 1fr) auto;
  gap: var(--panel-inset);
  align-items: center;
  padding: var(--section-gap) var(--panel-inset);
  border-radius: 8px;
  background: var(--table-header);
}
.alert-endpoints > div:not(.filter-actions) {
  display: grid;
  gap: 2px;
  min-width: 0;
}
.alert-endpoints small,
.alert-direction span {
  color: var(--muted);
}
.alert-direction {
  justify-items: center;
}
.alert-direction span {
  font-size: 20px;
  line-height: 1;
}
/* 抽屉只有一个滚动区，页签停在顶部。 */
.alert-tabs {
  overflow: visible;
}
.alert-tabs > :deep(.ant-tabs-nav) {
  position: sticky;
  z-index: 3;
  top: -24px;
  background: var(--surface);
}
@media (max-width: 1180px) {
  .alert-endpoints {
    grid-template-columns: minmax(0, 1fr) auto minmax(0, 1fr);
  }
  .alert-endpoints > .filter-actions {
    grid-column: 1 / -1;
  }
}
</style>
