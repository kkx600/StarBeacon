<script setup lang="ts">
import { computed, ref, shallowRef, watch } from 'vue';
import { Descriptions as ADescriptions } from 'ant-design-vue';
import type { Alert } from '@starbeacon/shared/types.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';
import ApplicationAttribution from '@starbeacon/shared/components/ApplicationAttribution.vue';
import { session } from '../../session';
import CommunicationContent from '../traffic/CommunicationContent.vue';
import { conditionName, limitText, type AlertCondition, type AlertRule } from './ruleText';
import { protocolSections } from './protocolFields';

const ADescriptionsItem = ADescriptions.Item;
const props = defineProps<{ alert: Alert }>();
const original = computed(() => props.alert.event.original ?? '');
const event = computed<Record<string, unknown>>(() => {
  try {
    const value: unknown = JSON.parse(original.value);
    return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
  } catch {
    return {};
  }
});
const formatted = computed(() => {
  if (!Object.keys(event.value).length) return original.value;
  // 载荷已单独展示，这里只保留长度。
  const short = (value: unknown) =>
    typeof value === 'string' ? `（${formatNumber(value.length)} 个字符，见上方载荷）` : value;
  const { payload, packet, ...rest } = event.value;
  return JSON.stringify(
    { ...rest, ...(payload ? { payload: short(payload) } : {}), ...(packet ? { packet: short(packet) } : {}) },
    null,
    2,
  );
});

// 规则只对管理员开放，其他角色仍可查看载荷与协议信息。
const rule = shallowRef<AlertRule>(),
  ruleError = shallowRef('');
watch(
  () => props.alert.event_id + '/' + props.alert.raw_sha256,
  async (_value, _old, onCleanup) => {
    rule.value = undefined;
    ruleError.value = '';
    if (session.current.value?.role !== 'admin' || !/^\d+$/.test(props.alert.rule.id ?? '')) return;
    const current = new AbortController();
    onCleanup(() => current.abort());
    try {
      const value = await session.api.request<AlertRule>(
        `/alerts/${encodeURIComponent(props.alert.event_id)}/rule-match?` +
          new URLSearchParams({ sha256: props.alert.raw_sha256 }),
        { signal: current.signal },
      );
      if (current.signal.aborted) return;
      if (!Array.isArray(value?.conditions) || !Array.isArray(value.limits)) throw new Error('命中依据响应不完整');
      rule.value = value;
    } catch (cause) {
      if (!current.signal.aborted) ruleError.value = cause instanceof Error ? cause.message : '命中依据读取失败';
    }
  },
  { immediate: true },
);
const conditions = shallowRef<AlertCondition[]>([]),
  settled = shallowRef(false);
function located(value: AlertCondition[], done: boolean) {
  conditions.value = value;
  settled.value = done;
}
const content = ref<InstanceType<typeof CommunicationContent>>();
const target = computed(() => ({
  kind: 'alert' as const,
  id: props.alert.event_id,
  digest: props.alert.raw_sha256,
}));
// 地址、端口和标志类条件由告警自身的五元组即可确认，不需要跳转到字节。
const confirmed = (condition: AlertCondition) =>
  condition.kind === 'port' || condition.kind === 'flags' || (condition.kind === 'address' && !!condition.matched);
const hit = (condition: AlertCondition) => !condition.negated && (confirmed(condition) || !!condition.ranges.length);
const sections = computed(() => protocolSections(event.value));
const flow = computed(() => event.value.flow as Record<string, unknown> | undefined);
// 内置规则不说明条件内容，只提供跳转到标红位置的入口。
const marked = computed(() => conditions.value.find(item => item.ranges.length));
</script>

<template>
  <div class="alert-evidence">
    <section class="evidence-block" aria-label="命中依据">
      <h2>命中依据</h2>
      <p v-if="ruleError" class="muted">{{ ruleError }}</p>
      <p v-else-if="rule?.builtin" class="builtin-rule">
        <span>{{ rule.package_name }} · 修订 {{ rule.package_revision }}</span>
        <button v-if="marked" type="button" class="record-link" @click="content?.reveal(marked)">定位命中内容</button>
        <span class="muted">{{
          marked
            ? '平台内置规则不提供原文，命中的内容已在下方标红。'
            : settled
              ? '平台内置规则不提供原文，没有在内容中找到可以标出的位置。'
              : '平台内置规则不提供原文，正在查找命中的内容。'
        }}</span>
      </p>
      <template v-else-if="rule">
        <ul class="condition-list">
          <li v-for="(condition, index) in conditions" :key="index" :data-hit="hit(condition) || undefined">
            <span class="condition-name">{{ conditionName(condition) }}</span>
            <code :title="condition.text">{{ condition.text }}</code>
            <span v-if="condition.negated" class="muted">排除条件</span>
            <span v-else-if="confirmed(condition)" class="condition-hit">已命中</span>
            <button
              v-else-if="condition.ranges.length"
              type="button"
              class="record-link"
              @click="content?.reveal(condition)"
            >
              {{ condition.ranges.length > 1 ? `定位 ${condition.ranges.length} 处` : '定位' }}
            </button>
            <span v-else class="muted">{{ settled ? '未在内容中找到' : '正在查找' }}</span>
          </li>
          <li v-for="item in rule.limits" :key="item.name + item.value">
            <span class="condition-name">{{ limitText(item).label }}</span>
            <span class="condition-limit">{{ limitText(item).text }}</span>
            <span class="muted">限定条件</span>
          </li>
        </ul>
        <details class="rule-text">
          <summary>
            规则原文 · {{ rule.package_name }} 修订 {{ rule.package_revision
            }}<template v-if="rule.confidence"> · 可信度 {{ rule.confidence }}</template
            ><template v-if="rule.updated_at"> · 更新于 {{ rule.updated_at }}</template>
          </summary>
          <pre class="raw-data technical">{{ rule.text }}</pre>
        </details>
      </template>
      <p v-else class="muted">
        规则 {{ alert.rule.id }} · 修订 {{ alert.rule.revision }}。{{
          session.current.value?.role === 'admin' ? '正在读取命中依据。' : '命中依据仅管理员可以查看。'
        }}
      </p>
    </section>

    <CommunicationContent
      ref="content"
      :target="target"
      :original="original"
      :at="alert['@timestamp']"
      :transport="alert.network.transport"
      :conditions="rule?.conditions"
      @located="located"
    />

    <section v-for="section in sections" :key="section.title" class="evidence-block" :aria-label="section.title">
      <h2>{{ section.title }}</h2>
      <dl class="protocol-fields">
        <div v-for="field in section.fields" :key="field.label" :data-wide="field.wide || undefined">
          <dt>{{ field.label }}</dt>
          <dd>{{ field.value }}</dd>
        </div>
      </dl>
    </section>
    <details class="rule-text">
      <summary>标识与原始记录</summary>
      <a-descriptions bordered :column="2" size="small">
        <a-descriptions-item label="观察时间">{{ formatTime(alert.observed_at) }}</a-descriptions-item>
        <a-descriptions-item label="平台接收时间">{{ formatTime(alert.received_at) }}</a-descriptions-item>
        <a-descriptions-item label="探针"
          ><span class="technical">{{ alert.sensor_id }}</span></a-descriptions-item
        >
        <a-descriptions-item label="流标识"
          ><span class="technical">{{ alert.suricata.flow_id ?? '未提供' }}</span></a-descriptions-item
        >
        <a-descriptions-item v-if="flow" label="会话流量" :span="2"
          >客户端到服务端 {{ flow.pkts_toserver ?? '—' }} 包 / {{ flow.bytes_toserver ?? '—' }} B，服务端到客户端
          {{ flow.pkts_toclient ?? '—' }} 包 / {{ flow.bytes_toclient ?? '—' }} B</a-descriptions-item
        >
        <a-descriptions-item label="事件标识" :span="2"
          ><span class="technical">{{ alert.event_id }}</span></a-descriptions-item
        >
        <a-descriptions-item label="原始摘要" :span="2"
          ><span class="technical">{{ alert.raw_sha256 }}</span></a-descriptions-item
        >
      </a-descriptions>
      <ApplicationAttribution
        v-if="alert.application"
        :attribution="alert.application"
        :raw-digest="alert.raw_sha256"
        :observed="alert.observed_at"
      />
      <h3>原始 EVE</h3>
      <pre v-if="original" class="raw-data technical">{{ formatted }}</pre>
      <a-empty v-else description="当前账号未获原始载荷读取权限" />
    </details>
  </div>
</template>

<style scoped>
.alert-evidence {
  position: relative;
  display: grid;
  gap: var(--panel-inset);
}
.alert-evidence > :deep(*) {
  min-width: 0;
  margin-top: 0;
}
.evidence-block h2,
.rule-text h3 {
  margin: 0 0 var(--related-gap);
  font-size: 15px;
}
.builtin-rule {
  display: flex;
  flex-wrap: wrap;
  gap: 4px var(--field-gap);
  align-items: baseline;
  margin: 0;
  font-size: 13px;
}
.condition-list {
  margin: 0;
  padding: 0;
  overflow: hidden;
  border: 1px solid var(--line);
  border-radius: 8px;
  list-style: none;
}
.condition-list li {
  display: grid;
  grid-template-columns: 150px minmax(0, 1fr) auto;
  gap: var(--field-gap);
  align-items: baseline;
  padding: 8px var(--section-gap);
  font-size: 13px;
}
.condition-list li + li {
  border-top: 1px solid var(--line);
}
.condition-name {
  color: var(--field-label);
}
.condition-list code {
  max-height: 60px;
  overflow: auto;
  overflow-wrap: anywhere;
  color: var(--text);
  font-size: 12px;
}
.condition-list li[data-hit] code {
  color: var(--danger);
  font-weight: 600;
}
.condition-hit {
  color: var(--danger);
  font-size: 12px;
}
.condition-limit {
  overflow-wrap: anywhere;
}
.condition-list .muted {
  font-size: 12px;
}
.rule-text > summary {
  color: var(--field-label);
  font-size: 13px;
  cursor: pointer;
}
.evidence-block .rule-text {
  margin-top: var(--related-gap);
}
.rule-text > :not(summary) {
  margin: var(--related-gap) 0 0;
}
.rule-text .raw-data {
  max-height: none;
}
.protocol-fields {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: var(--section-gap) var(--panel-inset);
  margin: 0;
}
.protocol-fields > div {
  min-width: 0;
}
.protocol-fields > div[data-wide] {
  grid-column: 1 / -1;
}
.protocol-fields dt {
  color: var(--muted);
  font-size: 12px;
}
.protocol-fields dd {
  margin: 0;
  overflow-wrap: anywhere;
}
</style>
