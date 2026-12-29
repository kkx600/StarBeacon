<script setup lang="ts">
import { Descriptions as ADescriptions, Modal as AModal } from 'ant-design-vue';
import { computed } from 'vue';
import MoreDetails from './MoreDetails.vue';
import StatePanel from './StatePanel.vue';
import {
  packetCapture,
  packetUnsealed,
  packetStates,
  packetCodes,
  retentionPolicyLabels,
  retentionDegradations,
  type PacketRecord,
} from '../packetArchives';
import { formatTime } from '../types';
import { formatNumber, formatBytes } from '../utils/format';
const ADescriptionsItem = ADescriptions.Item;
const props = defineProps<{ record: PacketRecord | null; pending: boolean; error: string; local?: boolean }>();
const emit = defineEmits<{ close: []; retry: [] }>();
const capture = computed(() => (props.record ? packetCapture(props.record) : null));
const unsealed = computed(() => (props.record ? packetUnsealed(props.record) : false));
</script>
<template>
  <a-modal title="原包归档详情" :open="record !== null" :width="880" :footer="null" @cancel="emit('close')">
    <StatePanel :loading="pending" :error="error" @retry="emit('retry')"
      ><div v-if="record && capture" class="packet-detail">
        <a-alert
          v-if="record.code"
          type="warning"
          show-icon
          class="section-gap"
          :message="packetCodes[record.code] ?? '原包尚未确认，请保留原件并核查采集器状态。'"
        />
        <a-alert
          v-if="unsealed"
          type="info"
          show-icon
          class="section-gap"
          message="仍在捕获中，包数和时间还会变化，封存后才能下载。"
        />
        <a-alert
          v-if="local && record.state === 'confirmed'"
          type="info"
          show-icon
          class="section-gap"
          message="已上传到平台，本机不再保留原包。请到平台查看和下载。"
        />
        <a-descriptions bordered :column="2" size="small">
          <a-descriptions-item label="捕获时间" :span="2"
            >{{ formatTime(capture.started_at) }} 至
            {{
              record.state === 'capturing' ? '正在捕获' : unsealed ? '尚未封存' : formatTime(capture.ended_at)
            }}</a-descriptions-item
          >
          <a-descriptions-item label="状态">{{ packetStates[record.state] }}</a-descriptions-item>
          <a-descriptions-item label="到期时间"
            >{{ formatTime(record.expires_at ?? record.acknowledgement?.expires_at)
            }}<template v-if="local && !record.acknowledgement">
              · 尚未上传成功的原包只受本机空间限制，不按平台的保留期删除</template
            ></a-descriptions-item
          >
          <a-descriptions-item label="网卡"
            ><span class="technical">{{ capture.interface }}</span></a-descriptions-item
          >
          <a-descriptions-item label="包数"
            ><template v-if="unsealed">尚未冻结</template
            ><template v-else
              >{{ formatNumber(capture.packets) }} 包 · {{ formatBytes(capture.packet_bytes) }}</template
            ></a-descriptions-item
          >
          <a-descriptions-item label="原始 / 存储大小"
            >{{ formatBytes(record.manifest?.encoding.raw_bytes ?? record.raw_bytes) }} /
            {{
              formatBytes(
                record.manifest?.encoding.stored_bytes ?? record.stored_bytes ?? record.acknowledgement?.stored_bytes,
              )
            }}</a-descriptions-item
          >
          <a-descriptions-item label="内核丢包"
            >{{
              unsealed ? '尚未冻结' : capture.counter_state === 'observed' ? `${capture.kernel_drops} 包` : '无可靠计数'
            }}
            · 不代表镜像源没有丢包</a-descriptions-item
          >
          <template v-if="capture.retention">
            <a-descriptions-item label="留存方式" :span="2">
              {{ retentionPolicyLabels[capture.retention.mode]
              }}{{ capture.retention.rules ? `，${capture.retention.rules} 条自定义规则` : '' }} ·
              {{ formatBytes(capture.retention.original_bytes) }} → {{ formatBytes(capture.retention.retained_bytes) }}
              <template v-if="capture.retention.retained_bytes < capture.retention.original_bytes">
                · 按策略截断</template
              >
            </a-descriptions-item>
            <a-descriptions-item v-if="capture.retention.omitted_sessions" label="会话明细" :span="2">
              列出 {{ formatNumber(record.manifest?.retention_sessions?.length ?? 0) }} 个，其余
              {{ formatNumber(capture.retention.omitted_sessions) }} 个合并计数
            </a-descriptions-item>
            <a-descriptions-item v-if="capture.retention.degradation" label="封段说明" :span="2">
              {{ retentionDegradations[capture.retention.degradation] }}
            </a-descriptions-item>
          </template>
        </a-descriptions>
        <MoreDetails>
          <a-descriptions bordered :column="1" size="small">
            <a-descriptions-item label="归档编号"
              ><span class="technical">{{ record.id }}</span></a-descriptions-item
            >
            <a-descriptions-item label="探针"
              ><span class="technical">{{ capture.sensor_id }}</span></a-descriptions-item
            >
            <a-descriptions-item label="探针注册标识"
              ><span class="technical">{{ capture.registration_id }}</span></a-descriptions-item
            >
            <a-descriptions-item label="捕获进程"
              ><span class="technical">{{ capture.run_id }}</span></a-descriptions-item
            >
            <a-descriptions-item label="网卡 MAC"
              ><span class="technical">{{ capture.interface_mac }}</span></a-descriptions-item
            >
            <a-descriptions-item label="首包 / 尾包时间"
              ><template v-if="unsealed">尚未冻结</template
              ><template v-else
                >{{ formatTime(capture.first_packet_at) }} / {{ formatTime(capture.last_packet_at) }}</template
              ></a-descriptions-item
            >
            <a-descriptions-item label="截断 / VLAN 卸载"
              ><template v-if="unsealed">尚未冻结</template
              ><template v-else
                >{{ formatNumber(capture.truncated_packets) }} 包 /
                {{ formatNumber(capture.vlan_offload_packets) }} 包</template
              ></a-descriptions-item
            >
            <a-descriptions-item label="捕获过滤器 / 混杂模式"
              ><span class="technical">{{ capture.bpf_filter || '未设置' }}</span> /
              {{ capture.promiscuous ? '启用' : '关闭' }}</a-descriptions-item
            >
            <a-descriptions-item v-if="capture.retention" label="留存策略修订">{{
              capture.retention.policy_revision || '无数据'
            }}</a-descriptions-item>
            <a-descriptions-item label="压缩方式"
              >{{
                record.manifest?.encoding.codec ??
                record.codec ??
                (unsealed ? '尚未编码' : record.state === 'confirmed' ? '详见主平台归档' : '编码信息无数据')
              }}<template v-if="record.manifest">
                · {{ record.manifest.encoding.frames.length }} 个独立块</template
              ></a-descriptions-item
            >
            <a-descriptions-item label="配置摘要"
              ><span class="technical">{{ capture.settings_sha256 }}</span></a-descriptions-item
            >
            <a-descriptions-item label="原始内容 SHA-256"
              ><span class="technical">{{
                record.manifest?.encoding.raw_sha256 ?? record.acknowledgement?.raw_sha256 ?? '尚未确认'
              }}</span></a-descriptions-item
            >
            <a-descriptions-item label="存储内容 SHA-256"
              ><span class="technical">{{
                record.manifest?.encoding.stored_sha256 ?? record.acknowledgement?.stored_sha256 ?? '尚未确认'
              }}</span></a-descriptions-item
            >
            <a-descriptions-item label="目录 SHA-256"
              ><span class="technical">{{ record.manifest_sha256 || '尚未冻结' }}</span></a-descriptions-item
            >
            <a-descriptions-item label="对象版本"
              ><span class="technical">{{
                record.object_version ?? record.acknowledgement?.object_version ?? '主平台尚未确认'
              }}</span></a-descriptions-item
            >
          </a-descriptions>
        </MoreDetails>
        <p class="muted packet-note">
          归档保存网卡实际收到的内容，一条连接可能跨多个归档。镜像源缺包、捕获中断和网卡卸载都可能造成缺口。
        </p>
      </div></StatePanel
    >
  </a-modal>
</template>
<style scoped>
.packet-note {
  margin: var(--section-gap) 0 0;
  font-size: 12px;
}
.packet-detail .technical {
  overflow-wrap: anywhere;
  word-break: break-word;
}
</style>
