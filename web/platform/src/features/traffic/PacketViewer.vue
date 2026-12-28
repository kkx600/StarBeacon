<script setup lang="ts">
import { computed, ref, shallowRef, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { LockOutlined, UnlockOutlined } from '@ant-design/icons-vue';
import { AutoComplete as AAutoComplete } from 'ant-design-vue';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { useFillHeight } from '@starbeacon/shared/composables/useFillHeight.ts';
import { formatBytes, formatNumber } from '@starbeacon/shared/utils/format.ts';
import { session } from '../../session';
import PacketPanes from './PacketPanes.vue';
import TlsKeysDrawer from './TlsKeysDrawer.vue';
import {
  commonFilters,
  decryptedFilter,
  packetViewerLink,
  type PacketFileKind,
  type PacketPage,
  type PacketTarget,
} from './packetView';

const route = useRoute(),
  router = useRouter();
const text = (value: unknown) => (typeof value === 'string' ? value : '');
const kinds: PacketFileKind[] = ['archive', 'sample', 'alert', 'record'];
const target = computed<PacketTarget>(() => {
  const kind = kinds.find(item => text(route.query[item])) ?? 'archive';
  return { kind, id: text(route.query[kind]), digest: text(route.query.sha256) || undefined };
});
// 告警和流量记录只打开所在的会话，可再转到整份原包。
const conversation = computed(() => target.value.kind === 'alert' || target.value.kind === 'record');
const filter = computed(() => text(route.query.filter));
const draft = ref(filter.value);
const page = shallowRef<PacketPage | null>(null),
  filterError = shallowRef(''),
  relative = shallowRef(false),
  keysOpen = shallowRef(false);
const panes = ref<InstanceType<typeof PacketPanes>>();

function apply(value = draft.value) {
  draft.value = value.trim();
  void router.replace({ query: { ...route.query, filter: draft.value || undefined, packet: undefined } });
}
watch(filter, value => (draft.value = value));
watch([target, filter], () => {
  page.value = null;
  filterError.value = '';
});
const suggestions = computed(() => {
  const value = draft.value.trim().toLowerCase();
  return commonFilters.filter(
    item => !value || value === filter.value || item.value.includes(value) || item.label.toLowerCase().includes(value),
  );
});

// 查看器占满剩余高度，三个区域各自滚动。
const root = ref<HTMLElement>(),
  height = useFillHeight(root);
function failed(message: string) {
  if (message.startsWith('过滤表达式')) filterError.value = message;
}
</script>

<template>
  <PageHeader
    title="逐包查看"
    description="与 Wireshark 使用同一解析引擎和显示过滤器语法。点协议树中的字段可定位字节，点字节可反查字段。"
    notice="翻页与选包不修改原包。平台保留最近打开的几份原包，5 分钟不使用后自动关闭。"
  >
    <span v-if="page" class="muted"
      >{{ filter ? `匹配 ${formatNumber(page.matched)} / ` : '' }}{{ formatNumber(page.total) }} 包 ·
      {{ formatBytes(page.bytes) }}</span
    >
    <a-button v-if="page?.tls_keys" @click="apply(decryptedFilter)">只看已解密</a-button>
    <a-button @click="keysOpen = true"
      ><LockOutlined v-if="!page?.tls_keys" /><UnlockOutlined v-else />TLS 解密{{
        page?.tls_keys ? `（${formatNumber(page.tls_keys)} 条密钥）` : ''
      }}</a-button
    >
    <a-button
      v-if="conversation && page?.origin?.archives?.[0]"
      @click="router.push(packetViewerLink('archive', page.origin.archives[0]))"
      >打开整份原包</a-button
    >
    <a-button v-if="!conversation" @click="router.push('/traffic/archives')">返回归档</a-button>
  </PageHeader>
  <StatePanel v-if="!target.id" empty title="没有选择原包" description="请从原包归档、全流量回溯或告警详情中打开。" />
  <div v-else ref="root" class="packet-viewer" :style="{ height: `${height}px` }">
    <form class="viewer-filter" @submit.prevent="apply()">
      <a-auto-complete
        v-model:value="draft"
        :options="suggestions"
        :status="filterError ? 'error' : undefined"
        class="viewer-expression"
        aria-label="显示过滤器"
        placeholder="显示过滤器，例如 http.request、ip.addr == 192.0.2.1、tcp.port == 443"
        :default-active-first-option="false"
        allow-clear
        @select="(value: unknown) => apply(String(value))"
      >
        <template #option="{ value, label }"
          ><div class="viewer-suggestion">
            <span>{{ label }}</span><code>{{ value }}</code>
          </div></template
        >
      </a-auto-complete>
      <a-button type="primary" html-type="submit">应用</a-button>
      <a-button :disabled="!filter && !draft" @click="apply('')">清除</a-button>
      <a-button @click="relative = !relative">{{ relative ? '显示捕获时间' : '显示相对时间' }}</a-button>
    </form>
    <p v-if="filterError" class="viewer-error" role="alert">{{ filterError }}</p>
    <PacketPanes
      ref="panes"
      :api="session.api"
      :target="target"
      :filter="filter"
      :relative="relative"
      :initial="Number(route.query.packet) || 0"
      @apply="apply"
      @loaded="value => (page = value)"
      @failed="failed"
    />
  </div>
  <TlsKeysDrawer :api="session.api" :open="keysOpen" @close="keysOpen = false" @changed="panes?.reload()" />
</template>

<style scoped>
.packet-viewer {
  display: flex;
  flex-direction: column;
  min-width: 0;
  overflow: hidden;
  background: var(--surface);
  border: 1px solid var(--line);
  border-radius: 8px;
}
.viewer-filter {
  display: flex;
  gap: 8px;
  padding: 10px 12px;
  border-bottom: 1px solid var(--line);
}
.viewer-expression {
  flex: 1;
  min-width: 0;
}
.viewer-suggestion {
  display: flex;
  gap: 16px;
  justify-content: space-between;
}
.viewer-suggestion code {
  overflow: hidden;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
  color: var(--muted);
  white-space: nowrap;
  text-overflow: ellipsis;
}
.viewer-error {
  padding: 6px 12px;
  margin: 0;
  color: var(--danger);
  background: var(--danger-surface);
}
</style>
