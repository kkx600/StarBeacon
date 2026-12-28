<script setup lang="ts">
import { computed, ref, shallowRef, watch } from 'vue';
import { Radio, Descriptions as ADescriptions } from 'ant-design-vue';
import type { Alert } from '@starbeacon/shared/types.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { eveBytes } from '@starbeacon/shared/evidence.ts';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';
import ApplicationAttribution from '@starbeacon/shared/components/ApplicationAttribution.vue';
import ByteViewer from '@starbeacon/shared/components/ByteViewer.vue';
import { session } from '../../session';
import { conditionName, limitText, locateRule, readRule, type LocatedCondition } from './ruleMatch';
import { protocolSections } from './protocolFields';

interface MatchedRule {
  rule: { sid: number; revision: number; message: string; text: string };
  package_id: string;
  package_name: string;
  package_revision: number;
}
const ADescriptionsItem = ADescriptions.Item;
const props = defineProps<{ alert: Alert }>();
const RadioGroup = Radio.Group,
  RadioButton = Radio.Button;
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

// 规则原文只对管理员开放，其他角色仍可查看载荷与协议信息。
const rule = shallowRef<MatchedRule>(),
  ruleError = shallowRef('');
watch(
  () => props.alert.rule.id + '/' + props.alert.rule.revision,
  async (_value, _old, onCleanup) => {
    rule.value = undefined;
    ruleError.value = '';
    if (session.current.value?.role !== 'admin' || !/^\d+$/.test(props.alert.rule.id ?? '')) return;
    const current = new AbortController();
    onCleanup(() => current.abort());
    try {
      const value = await session.api.request<MatchedRule>(
        `/rules/${props.alert.rule.id}?` + new URLSearchParams({ revision: props.alert.rule.revision ?? '0' }),
        { signal: current.signal },
      );
      if (current.signal.aborted) return;
      if (typeof value?.rule?.text !== 'string') throw new Error('规则原文响应不完整');
      rule.value = value;
    } catch (cause) {
      if (!current.signal.aborted) ruleError.value = cause instanceof Error ? cause.message : '规则原文读取失败';
    }
  },
  { immediate: true },
);
const reading = computed(() => (rule.value ? readRule(rule.value.rule.text) : undefined));
const available = (kind: 'payload' | 'packet') => {
  if (!event.value[kind]) return;
  const value = eveBytes(original.value, kind);
  return value.state === 'available' && value.kind === kind ? value.bytes : undefined;
};
const payload = computed(() => available('payload')),
  packet = computed(() => available('packet'));
const conditions = computed<LocatedCondition[]>(() =>
  reading.value
    ? locateRule(
        reading.value,
        { payload: payload.value, packet: packet.value },
        { source: props.alert.source.ip ?? '', destination: props.alert.destination.ip ?? '' },
      )
    : [],
);
const kind = ref<'payload' | 'packet'>('payload');
// 有应用载荷先看载荷；名单和端口类规则的依据在包头里，直接显示数据包。
watch(
  [() => props.alert.event_id, conditions],
  () => {
    const inPayload = conditions.value.some(item => item.place === 'payload' && item.ranges.length);
    const inPacket = conditions.value.some(item => item.place === 'packet' && item.ranges.length);
    kind.value =
      payload.value && (inPayload || !inPacket || !packet.value) ? 'payload' : packet.value ? 'packet' : 'payload';
  },
  { immediate: true },
);
const highlights = computed(() =>
  conditions.value.filter(item => item.place === kind.value).flatMap(item => item.ranges),
);
const viewer = ref<InstanceType<typeof ByteViewer>>();
async function reveal(condition: LocatedCondition) {
  const range = condition.ranges[0];
  if (!range) return;
  if (kind.value !== condition.place) {
    kind.value = condition.place;
    await Promise.resolve();
  }
  await viewer.value?.reveal(range.offset);
}
const sections = computed(() => protocolSections(event.value));
const flow = computed(() => event.value.flow as Record<string, unknown> | undefined);
const confidence = computed(() => reading.value?.metadata.confidence),
  updated = computed(() => reading.value?.metadata.updated_at?.replaceAll('_', '-'));
</script>

<template>
  <div class="alert-evidence">
    <section class="evidence-block" aria-label="命中依据">
      <h2>命中依据</h2>
      <p v-if="ruleError" class="muted">{{ ruleError }}</p>
      <template v-else-if="reading">
        <ul class="condition-list">
          <li v-for="(condition, index) in conditions" :key="index">
            <span class="condition-name">{{ conditionName(condition) }}</span>
            <code :title="condition.text">{{ condition.text }}</code>
            <button v-if="condition.ranges.length" type="button" class="record-link" @click="reveal(condition)">
              {{ condition.ranges.length > 1 ? `定位 ${condition.ranges.length} 处` : '定位' }}
            </button>
            <span v-else class="muted">{{
              condition.negated
                ? '排除条件'
                : condition.kind === 'address' && condition.matched
                  ? '已核对'
                  : '未在导出内容中找到'
            }}</span>
          </li>
          <li v-for="item in reading.limits" :key="item.name + item.value">
            <span class="condition-name">{{ limitText(item).label }}</span>
            <span class="condition-limit">{{ limitText(item).text }}</span>
            <span class="muted">限定条件</span>
          </li>
        </ul>
        <details class="rule-text">
          <summary>
            规则原文 · {{ rule!.package_name }} 修订 {{ rule!.package_revision
            }}<template v-if="confidence"> · 可信度 {{ confidence }}</template
            ><template v-if="updated"> · 更新于 {{ updated }}</template>
          </summary>
          <pre class="raw-data technical">{{ rule!.rule.text }}</pre>
        </details>
      </template>
      <p v-else class="muted">
        规则 {{ alert.rule.id }} · 修订 {{ alert.rule.revision }}。{{
          session.current.value?.role === 'admin' ? '正在读取规则原文。' : '规则原文仅管理员可以查看。'
        }}
      </p>
    </section>

    <ByteViewer ref="viewer" :original="original" :kind="kind" :highlights="highlights" title="通信内容" />
    <RadioGroup
      v-if="payload && packet"
      v-model:value="kind"
      size="small"
      class="evidence-kind"
      aria-label="通信内容来源"
    >
      <RadioButton value="payload">应用载荷</RadioButton>
      <RadioButton value="packet">触发数据包</RadioButton>
    </RadioGroup>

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
.evidence-kind {
  margin-top: calc(-1 * var(--related-gap));
}
</style>
