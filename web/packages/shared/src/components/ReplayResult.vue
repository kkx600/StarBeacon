<script setup lang="ts">
import { computed } from 'vue';
import { Descriptions as ADescriptions } from 'ant-design-vue';
import { sampleOrigin } from '../utils/sample';
import { formatBytes, formatNumber } from '../utils/format';
import { protocolName, transportName } from '../protocolNames';
import { formatTime, type MetricSpec } from '../types';
import ListTable from './ListTable.vue';
import MetricBar from './MetricBar.vue';
import PageHelp from './PageHelp.vue';
import { tablePagination } from '../pagination';
const ADescriptionsItem = ADescriptions.Item;
const props = defineProps<{ result: Record<string, unknown>; local?: boolean }>();
const completed = computed(() => props.result.replay === 'completed');
const metadata = computed(() => props.result.sample_metadata as Record<string, unknown> | undefined);
const origin = computed(() => sampleOrigin(props.result.sample_origin));
interface HandshakeObservation {
  assessed_flows: number;
  complete_handshakes: number;
  incomplete_flows: number;
  reused_tuples: number;
  skipped_packets: number;
  limited: boolean;
  limit_reasons: string[];
  checksum_validation: string;
}
const handshake = computed(() => metadata.value?.tcp_handshake as HandshakeObservation | undefined);
const handshakeLimits: Record<string, string> = {
  ip_fragmentation: '分片帧未重组',
  decode_error: '存在解析失败帧',
  truncated_or_invalid_packet: '存在截断或无效帧',
  unsupported_network_layer: '部分网络封装未评估',
  vlan_depth: 'VLAN 层级超出上限',
  flow_limit: '超过 32,768 个流的评估上限',
  tuple_reuse_or_simultaneous_open: '存在五元组复用或同时打开',
};
type ReplayMatch = Record<string, unknown> & { key: number };
const alerts = computed<ReplayMatch[]>(() =>
  Array.isArray(props.result.alerts) ? props.result.alerts.map((row, index) => ({ ...row, key: index })) : [],
);
const count = (value: unknown) => (value == null ? null : formatNumber(Number(value)));
const metrics = computed<MetricSpec[]>(() => [
  { label: '处理包数', value: count(props.result.packets_processed), missingReason: '包数未确认' },
  { label: '命中总数', value: count(props.result.alert_count), missingReason: '命中数未确认' },
  {
    label: '命中规则',
    value: Array.isArray(props.result.matched_rules) ? matchedRules.value.length : null,
    suffix: '条',
    missingReason: '回执没有规则汇总',
  },
  { label: '会话', value: count(props.result.flow_count), missingReason: '回执没有会话统计' },
  {
    label: '耗时',
    value: props.result.duration_ms == null ? null : (Number(props.result.duration_ms) / 1000).toFixed(1),
    suffix: '秒',
    missingReason: '耗时未确认',
  },
]);
const packetTime = (value: unknown) =>
  formatTime(typeof value === 'string' ? value : null, { fraction: 'milliseconds' });
interface MatchedRule {
  signature_id: number;
  signature: string;
  severity: number;
  count: number;
}
// 旧回执没有规则汇总时不显示该表。
const matchedRules = computed<MatchedRule[]>(() =>
  Array.isArray(props.result.matched_rules) ? (props.result.matched_rules as MatchedRule[]) : [],
);
interface ReplayFlow {
  key: number;
  proto?: string;
  app_proto?: string;
  src_ip?: string;
  dest_ip?: string;
  dest_port?: number;
  flow?: { bytes_toserver?: number; bytes_toclient?: number; pkts_toserver?: number; pkts_toclient?: number };
}
const flows = computed<ReplayFlow[]>(() =>
  Array.isArray(props.result.flow_samples)
    ? (props.result.flow_samples as ReplayFlow[]).map((row, key) => ({ ...row, key }))
    : [],
);
const flowTotal = computed(() => Number(props.result.flow_count ?? flows.value.length));
const priorities: Record<number, string> = { 1: '高危', 2: '中危', 3: '低危' };
const ruleColumns = [
  { title: 'SID', dataIndex: 'signature_id', width: 100, className: 'technical', optional: 0 },
  { title: '规则名称', dataIndex: 'signature', width: 420, ellipsis: true },
  { title: '级别', key: 'severity', width: 80 },
  { title: '命中次数', dataIndex: 'count', width: 100, align: 'right' as const },
];
const flowColumns = [
  { title: '应用协议', key: 'protocol', width: 110 },
  { title: '传输', key: 'transport', width: 70 },
  { title: '源地址', dataIndex: 'src_ip', width: 180, className: 'technical', ellipsis: true },
  { title: '目的地址', dataIndex: 'dest_ip', width: 180, className: 'technical', ellipsis: true },
  { title: '包数', key: 'packets', width: 90, align: 'right' as const },
  { title: '流量', key: 'bytes', width: 100, align: 'right' as const },
];
const columns = [
  { title: 'SID', dataIndex: 'signature_id', width: 100, className: 'technical' },
  { title: '修订', dataIndex: 'rev', width: 62, className: 'technical' },
  { title: '规则名称', dataIndex: 'signature', width: 200, ellipsis: true },
  { title: '源 → 目的', key: 'address', width: 280, ellipsis: true },
  { title: '数据包序号', dataIndex: 'pcap_cnt', width: 124, className: 'technical' },
  { title: '捕获时间', key: 'time', width: 195, className: 'technical' },
];
</script>
<template>
  <a-alert
    :type="completed ? 'info' : 'error'"
    show-icon
    :message="
      completed
        ? result.match_status === 'matched'
          ? '重放完成，检测到规则命中'
          : '重放完成，未检测到规则命中'
        : '重放未完成，请核对失败原因与引擎日志'
    "
    class="section-gap"
    ><template #description>离线重放不向真实网络发包；检测结论受样本完整性和检测配置影响。</template></a-alert
  >
  <a-alert v-if="result.reason" type="error" show-icon :message="String(result.reason)" class="section-gap" />
  <a-alert
    v-if="origin"
    type="info"
    show-icon
    message="HTTP Raw 合成样本"
    description="三次握手、地址及包时间由离线封装生成。请求字节保持原样，无合成 HTTP 响应；结果不能证明真实网络通信或攻击成功。"
    class="section-gap"
  />
  <MetricBar :items="metrics" />
  <p class="page-description section-gap">
    未命中不能证明流量安全；TLS
    密文、截断、缺少握手、校验和与重组深度均可能影响检测结果。重放结果不自动授予规则发布资格。
  </p>
  <a-alert
    v-if="completed && result.match_status !== 'matched' && result.any_network === false"
    type="warning"
    show-icon
    message="样本地址不在内网范围时，限定方向的规则不会命中。可勾选“把样本中的地址都视为内部网络”后重新执行。"
    class="section-gap"
  />
  <template v-if="matchedRules.length">
    <h2 class="replay-heading">命中规则</h2>
    <ListTable
      :columns="ruleColumns"
      :data-source="matchedRules"
      row-key="signature_id"
      :pagination="tablePagination()"
      :scroll="{ x: 700 }"
      ><template #bodyCell="{ column, record }"
        ><template v-if="column.key === 'severity'">{{ priorities[record.severity] ?? '未知' }}</template></template
      ></ListTable
    >
  </template>
  <template v-if="flows.length">
    <h2 class="replay-heading">
      会话<small class="muted">共 {{ formatNumber(flowTotal) }} 个，显示前 {{ flows.length }} 个</small>
    </h2>
    <ListTable
      :columns="flowColumns"
      :data-source="flows"
      row-key="key"
      :pagination="tablePagination()"
      :scroll="{ x: 730 }"
      ><template #bodyCell="{ column, record }"
        ><template v-if="column.key === 'protocol'">{{
          protocolName(record.app_proto, record.dest_port) || '未识别'
        }}</template
        ><template v-else-if="column.key === 'transport'">{{ transportName(record.proto) }}</template
        ><template v-else-if="column.key === 'packets'">{{
          formatNumber((record.flow?.pkts_toserver ?? 0) + (record.flow?.pkts_toclient ?? 0))
        }}</template
        ><template v-else-if="column.key === 'bytes'">{{
          formatBytes((record.flow?.bytes_toserver ?? 0) + (record.flow?.bytes_toclient ?? 0))
        }}</template></template
      ></ListTable
    >
  </template>
  <div class="heading-with-help">
    <h2>命中明细</h2>
    <PageHelp title="命中明细"><p>最多展示前 30 条命中，命中总数及最多 200 条规则汇总保存在执行回执中。</p></PageHelp>
  </div>
  <ListTable :columns="columns" :data-source="alerts" row-key="key" :pagination="tablePagination()" :scroll="{ x: 961 }"
    ><template #bodyCell="{ column, record }"
      ><span v-if="column.key === 'address'" class="technical"
        >{{ record.src_ip }}:{{ record.src_port }} → {{ record.dest_ip }}:{{ record.dest_port }}</span
      ><template v-else-if="column.key === 'time'">{{ packetTime(record.timestamp) }}</template></template
    ></ListTable
  >
  <h2 class="replay-heading">样本与环境</h2>
  <a-descriptions bordered :column="1" size="small" class="section-gap">
    <a-descriptions-item label="样本摘要"
      ><span class="technical">{{ result.sample_sha256 ?? '未确认' }}</span></a-descriptions-item
    >
    <a-descriptions-item v-if="origin" label="HTTP Raw 来源"
      >{{ formatBytes(origin.raw_bytes) }} · {{ origin.encoder }}<br /><span class="technical">{{
        origin.raw_sha256
      }}</span></a-descriptions-item
    >
    <a-descriptions-item label="规则来源"
      >{{
        result.rule_mode === 'registered'
          ? local
            ? '当前装载的规则'
            : '登记规则快照'
          : local
            ? '本次输入规则'
            : '指定规则包'
      }}
      <span v-if="result.revision && !local">· 修订 {{ result.revision }}</span></a-descriptions-item
    >
    <a-descriptions-item label="内网范围">{{
      result.any_network ? '样本中的地址都视为内部网络' : '按检测配置中的内网范围'
    }}</a-descriptions-item>
    <a-descriptions-item label="规则摘要"
      ><span class="technical">{{ result.rules_sha256 ?? '未确认' }}</span></a-descriptions-item
    >
    <a-descriptions-item label="引擎 / 检测配置"
      >Suricata {{ result.engine_version ?? '未确认' }} · 离线限制配置 · 重组深度 1 MiB ·
      校验和检查</a-descriptions-item
    >

    <a-descriptions-item v-if="metadata" label="首包 / 末包时间"
      >{{ packetTime(metadata.first_packet_at) }} / {{ packetTime(metadata.last_packet_at) }}</a-descriptions-item
    >
    <a-descriptions-item v-if="metadata" label="样本完整性"
      >截断包 {{ metadata.truncated_packets }}<span v-if="!handshake"> · TCP 握手尚未评估</span></a-descriptions-item
    >
    <a-descriptions-item v-if="handshake" :label="origin ? '合成 TCP 握手观测' : 'TCP 握手观测'"
      ><template v-if="handshake.assessed_flows"
        >已观察 {{ handshake.complete_handshakes }} 组完整三次握手 · {{ handshake.incomplete_flows }} 个流缺少完整握手 ·
        评估 {{ handshake.assessed_flows }} 个流</template
      ><template v-else>未观察到可评估的 TCP 流</template>
      <p class="page-description">
        依据 SYN、SYN-ACK、ACK 方向及序号核对；不证明载荷完整或攻击成功。样本观测未校验 TCP
        校验和，引擎重放独立执行校验和检查。
      </p>
      <p v-if="handshake.limited" class="page-description">
        观测限制：{{
          handshake.limit_reasons.map(reason => handshakeLimits[reason] ?? '其他观测限制').join('；')
        }}。跳过 {{ handshake.skipped_packets }} 帧，五元组复用 {{ handshake.reused_tuples }} 处。
      </p></a-descriptions-item
    >
    <a-descriptions-item v-if="metadata" label="链路层 / MAC"
      >{{ metadata.link_type }} ·
      {{ Array.isArray(metadata.mac_addresses) ? metadata.mac_addresses.join('，') : '无数据' }}
      <p v-if="metadata.mac_addresses_limited" class="page-description">
        地址数量超过展示上限，仅列出前 32 个 MAC 地址。
      </p></a-descriptions-item
    >
  </a-descriptions>
</template>
<style scoped>
.replay-heading {
  display: flex;
  align-items: baseline;
  gap: var(--related-gap);
  margin: var(--section-gap) 0 var(--related-gap);
}
.replay-heading small {
  font-weight: 400;
}
</style>
