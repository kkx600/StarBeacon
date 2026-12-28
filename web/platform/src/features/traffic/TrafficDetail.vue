<script setup lang="ts">
import { computed } from 'vue';
import { Descriptions as ADescriptions, Drawer as ADrawer } from 'ant-design-vue';
import ApplicationAttribution from '@starbeacon/shared/components/ApplicationAttribution.vue';
import { applicationReasons, protocolName, transportName } from '@starbeacon/shared/protocolNames.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { formatBytes } from '@starbeacon/shared/utils/format.ts';
import IPAddress from '../../components/IPAddress.vue';
import { protocolSections } from '../alerts/protocolFields';
import CommunicationContent from './CommunicationContent.vue';
import { packetCountLabel, trafficKinds, type TrafficRecord } from './traffic';

const ADescriptionsItem = ADescriptions.Item;
const props = defineProps<{ record: TrafficRecord | null }>();
const emit = defineEmits<{ close: [] }>();
const event = computed<Record<string, unknown>>(() => {
  try {
    const value: unknown = JSON.parse(props.record?.event.original ?? '');
    return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
  } catch {
    return {};
  }
});
// 没有原始记录权限时，使用平台整理过的字段。
const sections = computed(() => {
  const record = props.record;
  if (!record) return [];
  const own = protocolSections(event.value);
  if (own.length) return own;
  const { tls, quic, dns, file } = record.details;
  return protocolSections({
    ...(record.http.method || record.http.hostname
      ? { http: { http_method: record.http.method, hostname: record.http.hostname, url: record.http.path } }
      : {}),
    ...(tls ? { tls: { ...tls, issuerdn: tls.issuer } } : {}),
    ...(quic ? { quic: { sni: quic.sni, version: quic.version, alpn: quic.visible_alpns, ja4: quic.ja4 } } : {}),
    ...(dns
      ? { dns: { rcode: dns.rcode, queries: dns.queries.map(item => ({ rrname: item.name, rrtype: item.type })) } }
      : {}),
    ...(file ? { files: [{ filename: file.name, size: file.size, sha256: file.sha256 }] } : {}),
  });
});
const title = computed(() => {
  const record = props.record;
  if (!record) return '';
  const { http, details } = record;
  return (
    [http.method, http.hostname && http.hostname + (http.path ?? '')].filter(Boolean).join(' ') ||
    details.tls?.sni ||
    details.quic?.sni ||
    details.dns?.queries[0]?.name ||
    details.file?.name ||
    trafficKinds[record.event.kind] ||
    '流量记录'
  );
});
const protocol = computed(() =>
  props.record ? protocolName(props.record.network.protocol, props.record.destination.port) : '',
);
const reason = computed(() => {
  const state = props.record?.details.application?.state;
  return state && state !== 'identified' ? applicationReasons[state] : undefined;
});
const formatted = computed(() =>
  Object.keys(event.value).length ? JSON.stringify(event.value, null, 2) : (props.record?.event.original ?? ''),
);
</script>
<template>
  <a-drawer
    :open="record !== null"
    width="min(1080px, 94vw)"
    placement="right"
    class="alert-drawer"
    @close="emit('close')"
  >
    <template #title>
      <div v-if="record" class="traffic-title">
        <h2 :title="title">{{ title }}</h2>
        <p>
          <span>{{ trafficKinds[record.event.kind] }}</span><span>{{ formatTime(record['@timestamp']) }}</span>
        </p>
      </div>
    </template>
    <div v-if="record" class="traffic-detail">
      <div class="traffic-endpoints">
        <div>
          <span class="muted">来源</span>
          <IPAddress :ip="record.source.ip" :port="record.source.port" />
          <small class="technical">{{ record.source.mac }}</small>
        </div>
        <div class="traffic-direction">
          <strong :title="reason?.note">{{ protocol || reason?.label || '未识别应用协议' }}</strong>
          <span aria-hidden="true">→</span>
          <small>{{ transportName(record.network.transport) }}</small>
        </div>
        <div>
          <span class="muted">目的</span>
          <IPAddress :ip="record.destination.ip" :port="record.destination.port" />
          <small class="technical">{{ record.destination.mac }}</small>
        </div>
        <dl v-if="record.details.flow" class="traffic-volume">
          <div>
            <dt>客户端发送</dt>
            <dd>
              {{ formatBytes(record.details.flow.bytes_to_server) }}
              <small>{{ packetCountLabel(record.details.flow.packets_to_server) }}</small>
            </dd>
          </div>
          <div>
            <dt>服务端发送</dt>
            <dd>
              {{ formatBytes(record.details.flow.bytes_to_client) }}
              <small>{{ packetCountLabel(record.details.flow.packets_to_client) }}</small>
            </dd>
          </div>
        </dl>
      </div>
      <a-alert
        v-if="record.details.state === 'unavailable'"
        type="warning"
        message="这条记录的协议字段无法完整解析，原始记录已保留。"
        show-icon
      />
      <a-alert
        v-if="record.details.truncated"
        type="info"
        message="字段达到长度或数量限制，只显示一部分，完整内容见原始记录。"
        show-icon
      />
      <a-alert
        v-if="record.details.file && !record.details.file.complete"
        type="warning"
        message="只观察到文件的一部分，摘要不代表原文件，不参与情报匹配。"
        show-icon
      />
      <section v-for="section in sections" :key="section.title" class="traffic-section" :aria-label="section.title">
        <h2>{{ section.title }}</h2>
        <dl class="traffic-fields">
          <div v-for="field in section.fields" :key="field.label" :data-wide="field.wide || undefined">
            <dt>{{ field.label }}</dt>
            <dd>{{ field.value }}</dd>
          </div>
        </dl>
      </section>
      <CommunicationContent
        :target="{ kind: 'record', id: record.event_id, digest: record.raw_sha256 }"
        :original="record.event.original"
        :at="record['@timestamp']"
        :transport="record.network.transport"
        :source="record.source.ip"
        :destination="record.destination.ip"
      />
      <details class="traffic-more">
        <summary>会话时间、标识与原始记录</summary>
        <a-descriptions bordered :column="2" size="small">
          <a-descriptions-item label="会话开始">{{ formatTime(record.details.flow?.start) }}</a-descriptions-item>
          <a-descriptions-item label="会话结束">{{ formatTime(record.details.flow?.end) }}</a-descriptions-item>
          <a-descriptions-item label="会话状态">{{ record.details.flow?.state || '未提供' }}</a-descriptions-item>
          <a-descriptions-item label="结束原因">{{ record.details.flow?.reason || '未提供' }}</a-descriptions-item>
          <a-descriptions-item label="探针观察">{{ formatTime(record.observed_at) }}</a-descriptions-item>
          <a-descriptions-item label="平台接收">{{ formatTime(record.received_at) }}</a-descriptions-item>
          <a-descriptions-item label="探针"
            ><span class="technical">{{ record.sensor_id }}</span></a-descriptions-item
          >
          <a-descriptions-item label="流标识"
            ><span class="technical">{{ record.suricata.flow_id || '未提供' }}</span></a-descriptions-item
          >
          <a-descriptions-item label="探针注册标识"
            ><span class="technical">{{ record.sensor_registration_id || '未提供' }}</span></a-descriptions-item
          >
          <a-descriptions-item label="采集实例标识"
            ><span class="technical">{{ record.source_generation_id || '未提供' }}</span></a-descriptions-item
          >
          <a-descriptions-item label="Community ID" :span="2"
            ><span class="technical">{{ record.details.community_id || '未提供' }}</span></a-descriptions-item
          >
          <a-descriptions-item label="事件标识" :span="2"
            ><span class="technical">{{ record.event_id }}</span></a-descriptions-item
          >
        </a-descriptions>
        <ApplicationAttribution
          :attribution="record.application"
          :raw-digest="record.raw_sha256"
          :observed="record.observed_at"
        />
        <h3>原始 EVE</h3>
        <pre v-if="record.event.original" class="raw-data technical">{{ formatted }}</pre>
        <a-empty v-else description="当前账号未获原始载荷读取权限" />
      </details>
    </div>
  </a-drawer>
</template>
<style scoped>
.traffic-title h2 {
  margin: 0;
  overflow: hidden;
  font-size: 16px;
  white-space: nowrap;
  text-overflow: ellipsis;
}
.traffic-title p {
  display: flex;
  gap: 10px;
  margin: 2px 0 0;
  font-size: 13px;
  font-weight: 400;
  color: var(--muted);
}
.traffic-detail {
  display: grid;
  gap: var(--panel-inset);
}
.traffic-detail > * {
  min-width: 0;
}
.traffic-endpoints {
  display: flex;
  flex-wrap: wrap;
  gap: 12px 32px;
  align-items: center;
  padding: 12px 16px;
  background: var(--table-header);
  border-radius: 8px;
}
.traffic-endpoints > div {
  display: grid;
}
.traffic-direction {
  justify-items: center;
}
.traffic-volume {
  display: flex;
  gap: 28px;
  margin: 0 0 0 auto;
}
.traffic-volume dt,
.traffic-fields dt {
  font-size: 12px;
  color: var(--muted);
}
.traffic-volume dd {
  margin: 0;
  font-weight: 600;
}
.traffic-volume small {
  font-weight: 400;
  color: var(--muted);
}
.traffic-section h2 {
  margin: 0 0 var(--related-gap);
  font-size: 15px;
}
.traffic-fields {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: var(--section-gap) var(--panel-inset);
  margin: 0;
}
.traffic-fields > div {
  min-width: 0;
}
.traffic-fields > div[data-wide] {
  grid-column: 1 / -1;
}
.traffic-fields dd {
  margin: 0;
  overflow-wrap: anywhere;
}
.traffic-more > summary {
  font-size: 13px;
  color: var(--field-label);
  cursor: pointer;
}
.traffic-more > :not(summary) {
  margin-top: var(--related-gap);
}
.traffic-more .raw-data {
  max-height: none;
}
</style>
