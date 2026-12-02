<script setup lang="ts">
import { Descriptions as ADescriptions } from 'ant-design-vue';
import type { ProtocolEntry } from '../protocols';
const ADescriptionsItem = ADescriptions.Item;
defineProps<{
  entry: ProtocolEntry;
  offline?: 'enabled' | 'registered' | 'disabled';
  qualificationAvailable?: boolean;
}>();
const bindingMode: Record<string, string> = {
  yes: '显式启用',
  no: '显式禁用',
  'detection-only': '仅识别',
  unknown: '未显式配置',
};
const offlineState = { enabled: '已启用', registered: '已登记', disabled: '已禁用' };
</script>
<template>
  <a-descriptions bordered :column="1" size="small">
    <a-descriptions-item label="协议">{{ entry.name }} · {{ entry.protocol }}</a-descriptions-item>
    <a-descriptions-item label="本配置原生目录">{{
      entry.native_listed ? '已列出' : '未列出；可能受配置、构建或版本影响'
    }}</a-descriptions-item>
    <a-descriptions-item label="传输层配置"
      ><div v-for="binding in entry.bindings" :key="binding.transport">
        {{ binding.transport === 'unknown' ? '传输层待核查' : binding.transport.toUpperCase() }} ·
        {{ bindingMode[binding.mode] }}
      </div>
      <span v-if="!entry.bindings.length">不适用应用层解析器配置</span></a-descriptions-item
    >
    <a-descriptions-item v-if="!qualificationAvailable" label="效果资格">
      未完成独立正反例及非标准端口验收
    </a-descriptions-item>
    <a-descriptions-item v-if="offline" label="隔离取证解析器"
      >TShark 4.6.9 · {{ offlineState[offline] }}</a-descriptions-item
    >
    <a-descriptions-item v-if="entry.protocol === 'tls'" label="旁路可见字段"
      >握手版本、外层 SNI、可见 ALPN、可见证书与指纹</a-descriptions-item
    >
    <a-descriptions-item v-if="entry.protocol === 'quic'" label="旁路可见字段"
      >QUIC 版本、可解析握手中的外层 SNI 与 ALPN</a-descriptions-item
    >
  </a-descriptions>
  <p class="page-description section-gap">
    “原生目录已列出”时仍需验证事务解析状态；“已配置”也不证明当前流量存在、完整可见或规则有效。目录不授予文件下载、模型调用或设备动作权限。
  </p>
</template>
