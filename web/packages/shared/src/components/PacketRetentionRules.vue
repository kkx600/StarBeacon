<script setup lang="ts">
import { Select as ASelect } from 'ant-design-vue';
import UnitNumber from './UnitNumber.vue';
import {
  keepLabels,
  maxRetentionRules,
  normalizePort,
  normalizePrefix,
  ruleProtocolLabels,
  type RetentionKeep,
  type RetentionRuleDraft,
} from '../packetRetention';

defineProps<{ disabled?: boolean }>();
const rules = defineModel<RetentionRuleDraft[]>({ required: true });
const protocols = Object.entries(ruleProtocolLabels).map(([value, label]) => ({ value, label }));
const choices = Object.entries(keepLabels).map(([value, label]) => ({ value, label }));
const sizes = [
  { label: 'KiB', factor: 1024 },
  { label: 'MiB', factor: 1048576 },
];
const notes: Record<RetentionKeep, string> = {
  all: '匹配的会话保留全部报文。',
  prefix: '每个方向各保留开头的这些字节，可填 1 KiB 至 64 MiB。',
  metadata: '原包先写入本地磁盘，封段时删除，只留下会话记录。',
  none: '抓包时直接丢弃，之后命中告警也没有原包。告警和会话记录不受影响。',
};
let sequence = 0;

function add() {
  rules.value = [
    ...rules.value,
    { key: `new-${++sequence}`, networks: [], ports: [], protocols: [], keep: 'all', bytes: undefined },
  ];
}
function change(index: number, patch: Partial<RetentionRuleDraft>) {
  rules.value = rules.value.map((rule, at) => (at === index ? { ...rule, ...patch } : rule));
}
function move(from: number, to: number) {
  const next = [...rules.value];
  next.splice(to, 0, ...next.splice(from, 1));
  rules.value = next;
}
const remove = (index: number) => (rules.value = rules.value.filter((_, at) => at !== index));
const texts = (value: unknown, normalize: (item: string) => string | undefined) =>
  Array.isArray(value) ? [...new Set(value.map(item => normalize(String(item)) ?? String(item).trim()))] : [];
// 抓包时还不知道协议，改为不写入时清除协议条件。
const keep = (index: number, value: RetentionKeep) =>
  change(index, {
    keep: value,
    bytes: value === 'prefix' ? (rules.value[index]!.bytes ?? 1048576) : undefined,
    ...(value === 'none' ? { protocols: [] } : {}),
  });
</script>

<template>
  <section class="retention-rules" aria-labelledby="retention-rules-title">
    <div class="rules-title">
      <h3 id="retention-rules-title">自定义规则</h3>
      <a-button size="small" :disabled="disabled || rules.length >= maxRetentionRules" @click="add">添加规则</a-button>
    </div>
    <p class="muted">按顺序使用第一条符合的规则，都不符合时使用留存策略。命中告警的会话完整保留。</p>
    <fieldset v-for="(rule, index) in rules" :key="rule.key" class="retention-rule">
      <legend>规则 {{ index + 1 }}</legend>
      <div class="rule-actions">
        <a-button size="small" :disabled="disabled || index === 0" @click="move(index, index - 1)">上移</a-button>
        <a-button size="small" :disabled="disabled || index === rules.length - 1" @click="move(index, index + 1)"
          >下移</a-button
        >
        <a-button size="small" :disabled="disabled" @click="remove(index)">移除</a-button>
      </div>
      <div class="rule-fields">
        <a-form-item label="网段" :html-for="`retention-rule-networks-${index}`">
          <ASelect
            :id="`retention-rule-networks-${index}`"
            mode="tags"
            :open="false"
            :value="rule.networks"
            :token-separators="[' ', ',', '，', '\n']"
            placeholder="不限，可填 IP 或 CIDR"
            :disabled="disabled"
            @update:value="value => change(index, { networks: texts(value, normalizePrefix) })"
          />
        </a-form-item>
        <a-form-item label="端口" :html-for="`retention-rule-ports-${index}`">
          <ASelect
            :id="`retention-rule-ports-${index}`"
            mode="tags"
            :open="false"
            :value="rule.ports"
            :token-separators="[' ', ',', '，', '\n']"
            placeholder="不限，可填 443 或 8000-8100"
            :disabled="disabled"
            @update:value="value => change(index, { ports: texts(value, normalizePort) })"
          />
        </a-form-item>
        <a-form-item label="协议" :html-for="`retention-rule-protocols-${index}`">
          <ASelect
            :id="`retention-rule-protocols-${index}`"
            mode="multiple"
            :value="rule.protocols"
            :options="protocols"
            :placeholder="rule.keep === 'none' ? '抓包时还不能识别协议' : '不限'"
            :disabled="disabled || rule.keep === 'none'"
            @update:value="value => change(index, { protocols: texts(value, item => item) })"
          />
        </a-form-item>
        <a-form-item label="处理方式" :html-for="`retention-rule-keep-${index}`" :extra="notes[rule.keep]">
          <div class="rule-keep">
            <ASelect
              :id="`retention-rule-keep-${index}`"
              :value="rule.keep"
              :options="choices"
              :disabled="disabled"
              @update:value="value => keep(index, value as RetentionKeep)"
            />
            <UnitNumber
              v-if="rule.keep === 'prefix'"
              :model-value="rule.bytes"
              label="每个方向保留的大小"
              :units="sizes"
              :min="1024"
              :max="67108864"
              :disabled="disabled"
              @update:model-value="value => change(index, { bytes: value })"
            />
          </div>
        </a-form-item>
      </div>
    </fieldset>
  </section>
</template>

<style scoped>
.retention-rules {
  margin-bottom: var(--section-gap);
}
.rules-title {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--related-gap);
}
.rules-title h3 {
  margin: 0;
  font-size: 14px;
  font-weight: 600;
}
.retention-rule {
  position: relative;
  min-width: 0;
  margin: 0 0 var(--related-gap);
  padding: var(--related-gap) var(--field-gap) 0;
  border: 1px solid var(--line);
}
.retention-rule legend {
  width: auto;
  margin: 0;
  padding: 0 var(--related-gap);
  border: 0;
  font-size: 13px;
  font-weight: 600;
}
.rule-actions {
  display: flex;
  justify-content: flex-end;
  gap: var(--related-gap);
}
.rule-fields {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  column-gap: var(--field-gap);
}
.rule-keep {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: var(--related-gap);
}
@media (max-width: 720px) {
  .rule-fields {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
