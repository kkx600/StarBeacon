<script setup lang="ts">
import IPAddress from '../../components/IPAddress.vue';
import { Modal as AModal, Descriptions as ADescriptions } from 'ant-design-vue';
import { formatTime } from '@starbeacon/shared/types.ts';
import ApplicationProtocol from '@starbeacon/shared/components/ApplicationProtocol.vue';
import { transportName } from '@starbeacon/shared/protocolNames.ts';
import { formatBytes } from '@starbeacon/shared/utils/format.ts';
import { packetCountLabel, trafficKinds, type TrafficRecord } from './traffic';
import ApplicationAttribution from '@starbeacon/shared/components/ApplicationAttribution.vue';
const ADescriptionsItem = ADescriptions.Item;
defineProps<{ record: TrafficRecord | null }>();
const emit = defineEmits<{ close: [] }>();
const digests = [
  ['md5', 'MD5'],
  ['sha1', 'SHA-1'],
  ['sha256', 'SHA-256'],
] as const;
</script>
<template>
  <a-modal title="流量记录详情" :open="record !== null" :width="880" :footer="null" @cancel="emit('close')"
    ><div v-if="record" class="traffic-detail">
      <a-alert
        type="info"
        message="展示实际协议事件与会话摘要。双向计数按引擎客户端／服务端语义记录；事件时间不是网络出站时间，流标识不能单独用于跨探针关联。"
        show-icon
        class="section-gap"
      />
      <a-alert
        v-if="record.details.state === 'unavailable'"
        type="warning"
        message="协议展示元数据无法完整解析，基础事件保留；不以零值补齐缺失的会话计数。"
        show-icon
        class="section-gap"
      />
      <a-alert
        v-else-if="record.details.truncated"
        type="warning"
        message="展示字段达到长度或数量限制，部分元数据未完整展示；原始事件保持不变。"
        show-icon
        class="section-gap"
      />
      <a-descriptions bordered :column="1" size="small">
        <a-descriptions-item label="记录类型">{{ trafficKinds[record.event.kind] }}</a-descriptions-item>
        <a-descriptions-item label="应用协议 / 传输协议"
          ><ApplicationProtocol
            :protocol="record.network.protocol"
            :port="record.destination.port"
            :state="record.details.application"
          />
          / {{ transportName(record.network.transport) }}</a-descriptions-item
        >
        <a-descriptions-item label="事件 / 探针标识"
          ><span class="technical">{{ record.event_id }} / {{ record.sensor_id }}</span></a-descriptions-item
        >
        <a-descriptions-item label="流 / 注册 / 来源代次"
          ><span class="technical"
            >{{ record.suricata.flow_id || '未提供' }} / {{ record.sensor_registration_id || '未提供' }} /
            {{ record.source_generation_id || '未提供' }}</span
          ></a-descriptions-item
        >
        <a-descriptions-item label="源 IP / MAC"
          ><IPAddress :ip="record.source.ip" :port="record.source.port" inline /> /
          {{ record.source.mac || '无数据' }}</a-descriptions-item
        >
        <a-descriptions-item label="目的 IP / MAC"
          ><IPAddress :ip="record.destination.ip" :port="record.destination.port" inline /> /
          {{ record.destination.mac || '无数据' }}</a-descriptions-item
        >
        <a-descriptions-item label="会话源侧 MAC 集合">{{
          record.details.source_macs.join('、') || '无数据'
        }}</a-descriptions-item>
        <a-descriptions-item label="会话目的侧 MAC 集合">{{
          record.details.destination_macs.join('、') || '无数据'
        }}</a-descriptions-item>
        <a-descriptions-item label="事件 / 代理观察 / 平台接收时间"
          >{{ formatTime(record['@timestamp']) }} / {{ formatTime(record.observed_at) }} /
          {{ formatTime(record.received_at) }}</a-descriptions-item
        >
        <a-descriptions-item label="会话开始 / 结束"
          >{{ formatTime(record.details.flow?.start) }} /
          {{ formatTime(record.details.flow?.end) }}</a-descriptions-item
        >
        <a-descriptions-item label="会话状态 / 结束原因"
          >{{ record.details.flow?.state || '未提供' }} /
          {{ record.details.flow?.reason || '未提供' }}</a-descriptions-item
        >
        <a-descriptions-item label="客户端→服务端"
          >{{ formatBytes(record.details.flow?.bytes_to_server) }} ·
          {{ packetCountLabel(record.details.flow?.packets_to_server) }}</a-descriptions-item
        >
        <a-descriptions-item label="服务端→客户端"
          >{{ formatBytes(record.details.flow?.bytes_to_client) }} ·
          {{ packetCountLabel(record.details.flow?.packets_to_client) }}</a-descriptions-item
        >
        <a-descriptions-item label="HTTP 方法 / 主机 / 路径"
          >{{ record.http.method || '未提供' }} / {{ record.http.hostname || '未提供' }} /
          {{ record.http.path || '未提供' }}</a-descriptions-item
        >
        <a-descriptions-item label="报文来源 / 方向 / Community ID"
          >{{ record.details.packet_source || '未提供' }} / {{ record.details.direction || '未提供' }} /
          <span class="technical">{{ record.details.community_id || '未提供' }}</span></a-descriptions-item
        >
      </a-descriptions>
      <template v-if="record.details.tls"
        ><h2>TLS 可见元数据</h2>
        <a-alert
          type="info"
          message="SNI 与证书信息仅说明可见握手元数据，不证明密文已解密；ECH、会话恢复或捕获缺口可能导致字段缺失。"
          show-icon
          class="section-gap"
        /><a-descriptions bordered :column="1" size="small"
          ><a-descriptions-item label="SNI / 版本"
            >{{ record.details.tls.sni || '无数据' }} /
            {{ record.details.tls.version || '未提供' }}</a-descriptions-item
          ><a-descriptions-item label="证书主体 / 签发者"
            >{{ record.details.tls.subject || '无数据' }} /
            {{ record.details.tls.issuer || '无数据' }}</a-descriptions-item
          ><a-descriptions-item label="源记录证书指纹"
            ><span class="technical">{{ record.details.tls.fingerprint || '未提供' }}</span></a-descriptions-item
          ><a-descriptions-item label="客户端候选 ALPN">{{
            record.details.tls.client_alpns?.join('、') || '未提供'
          }}</a-descriptions-item
          ><a-descriptions-item label="服务端可见 ALPN">{{
            record.details.tls.server_alpns?.join('、') || '未提供'
          }}</a-descriptions-item
          ><a-descriptions-item v-if="record.details.tls.ja4" label="JA4 指纹"
            ><span class="technical">{{ record.details.tls.ja4 }}</span></a-descriptions-item
          ><a-descriptions-item v-if="record.details.tls.ech_observed" label="ECH 扩展"
            >已观察到扩展，内层握手未核实</a-descriptions-item
          ></a-descriptions
        ></template
      >
      <template v-if="record.details.quic">
        <h2>QUIC 可见元数据</h2>
        <a-descriptions bordered :column="1" size="small">
          <a-descriptions-item label="可见名称 / QUIC 版本"
            >{{ record.details.quic.sni || '未提供' }} /
            {{ record.details.quic.version || '未提供' }}</a-descriptions-item
          >
          <a-descriptions-item label="可见 ALPN">{{
            record.details.quic.visible_alpns?.join('、') || '未提供'
          }}</a-descriptions-item>
          <a-descriptions-item v-if="record.details.quic.ja4" label="JA4 指纹"
            ><span class="technical">{{ record.details.quic.ja4 }}</span></a-descriptions-item
          >
          <a-descriptions-item v-if="record.details.quic.ech_observed" label="ECH 扩展"
            >已观察到扩展，内层握手未核实</a-descriptions-item
          >
        </a-descriptions>
      </template>
      <template v-if="record.details.file">
        <h2>文件元数据</h2>
        <a-alert
          v-if="!record.details.file.complete"
          type="warning"
          message="只观察到文件的一部分，摘要不代表原文件，不参与情报匹配。"
          show-icon
          class="section-gap"
        />
        <a-descriptions bordered :column="1" size="small">
          <a-descriptions-item label="文件名 / 大小"
            >{{ record.details.file.name || '未提供' }} /
            {{ formatBytes(record.details.file.size) }}</a-descriptions-item
          >
          <a-descriptions-item v-for="[key, label] in digests" :key="key" :label="label"
            ><span class="technical">{{ record.details.file[key] || '未提供' }}</span></a-descriptions-item
          >
        </a-descriptions>
      </template>
      <template v-if="record.details.dns"
        ><h2>DNS 可见元数据</h2>
        <p>
          日志格式 {{ record.details.dns.version || '未提供' }} · {{ record.details.dns.type || '未提供' }} ·
          {{ record.details.dns.rcode || '未提供' }}
        </p>
        <ul v-if="record.details.dns.queries.length">
          <li v-for="(query, index) in record.details.dns.queries" :key="index" class="technical">
            {{ query.name }} · {{ query.type }}
          </li>
        </ul>
        <p v-else class="muted">当前记录未提供可解析的查询数组。</p></template
      >
      <ApplicationAttribution
        :attribution="record.application"
        :raw-digest="record.raw_sha256"
        :observed="record.observed_at"
      />
      <h2>原始 EVE</h2>
      <pre v-if="record.event.original" class="raw-data technical">{{ record.event.original }}</pre>
      <a-empty v-else description="当前账号未获原始载荷读取权限" /></div
  ></a-modal>
</template>
<style scoped>
.traffic-detail .technical {
  overflow-wrap: anywhere;
}
.traffic-detail h2 {
  font-size: 16px;
  margin: 12px 0 8px;
}
</style>
