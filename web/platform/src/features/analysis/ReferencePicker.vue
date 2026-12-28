<script setup lang="ts">
import { computed, onScopeDispose, shallowRef, watch } from 'vue';
import { Checkbox, Input, Modal, RadioButton, RadioGroup } from 'ant-design-vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { formatTime, type SearchResult } from '@starbeacon/shared/types.ts';
import { isRecord } from '@starbeacon/shared/utils/validate.ts';
import { session } from '../../session';
import type { ReferenceKind } from './attachments';

export interface ReferenceChoice {
  kind: ReferenceKind;
  id: string;
  name: string;
  detail: string;
  sha256?: string;
}
const props = defineProps<{ open: boolean; limit: number }>();
const emit = defineEmits<{ close: []; choose: [items: ReferenceChoice[]] }>();
const kinds = [
  { value: 'alert', label: '告警' },
  { value: 'incident', label: '事件' },
  { value: 'asset', label: '资产' },
  { value: 'rule', label: '规则' },
] as const;
const hints: Record<ReferenceKind, string> = {
  alert: '按规则名称、地址查找最近 7 天的告警',
  incident: '按标题筛选最近的事件',
  asset: '按名称或地址查找资产',
  rule: '输入规则编号，例如 2013926',
};
const kind = shallowRef<ReferenceKind>('alert'),
  keyword = shallowRef(''),
  rows = shallowRef<ReferenceChoice[]>([]),
  chosen = shallowRef<ReferenceChoice[]>([]),
  pending = shallowRef(false),
  error = shallowRef('');
const levels: Record<string, string> = { critical: '严重', high: '高危', medium: '中危', low: '低危' };
let controller: AbortController | undefined;
let timer: ReturnType<typeof setTimeout> | undefined;

const field = (value: unknown) => (typeof value === 'string' ? value : '');
async function read(signal: AbortSignal): Promise<ReferenceChoice[]> {
  const text = keyword.value.trim();
  if (kind.value === 'alert') {
    const end = new Date();
    const result = await session.api.request<SearchResult>('/alerts/search', {
      method: 'POST',
      signal,
      body: {
        start: new Date(end.getTime() - 7 * 86400000).toISOString(),
        end: end.toISOString(),
        page: 1,
        page_size: 20,
        keyword: text,
        source_ip: '',
        destination_ip: '',
        protocol: '',
        method: '',
        path: '',
        severity: '',
      },
    });
    return (result.items ?? []).map(item => ({
      kind: 'alert',
      id: item.event_id,
      sha256: item.raw_sha256,
      name: item.rule.name || '未命名规则',
      detail: [
        levels[item.severity],
        `${item.source.ip ?? ''} → ${item.destination.ip ?? ''}`,
        formatTime(item['@timestamp']),
      ]
        .filter(Boolean)
        .join(' · '),
    }));
  }
  if (kind.value === 'rule') {
    if (!/^\d{1,10}$/.test(text)) return [];
    const result = await session.api.request<{ rule: { sid: number; message: string }; package_name: string }>(
      '/rules/' + text,
      { signal },
    );
    return [
      {
        kind: 'rule',
        id: String(result.rule.sid),
        name: result.rule.message,
        detail: `${result.rule.sid} · ${result.package_name}`,
      },
    ];
  }
  const path =
    kind.value === 'incident'
      ? '/incidents?' + new URLSearchParams({ status: '', severity: '', before: '', limit: '50' })
      : '/inventory/assets?' + new URLSearchParams({ keyword: text, limit: '20' });
  const result = await session.api.request<{ items?: unknown[] }>(path, { signal });
  return (result.items ?? []).filter(isRecord).flatMap(item => {
    const content = isRecord(item.spec) ? item.spec : isRecord(item.data) ? item.data : {};
    const name = field(content.title) || field(content.name) || field(item.id);
    if (kind.value === 'incident' && text && !name.toLowerCase().includes(text.toLowerCase())) return [];
    const extra =
      kind.value === 'incident' ? levels[field(content.severity)] : field(content.ip) || field(content.address);
    return [
      {
        kind: kind.value,
        id: field(item.id),
        name,
        detail: [extra, formatTime(field(item.created_at))].filter(Boolean).join(' · '),
      },
    ];
  });
}
async function search() {
  controller?.abort();
  const request = new AbortController();
  controller = request;
  pending.value = true;
  error.value = '';
  try {
    const found = await read(request.signal);
    if (!request.signal.aborted) rows.value = found;
  } catch (cause) {
    if (!request.signal.aborted) {
      rows.value = [];
      error.value = cause instanceof Error ? cause.message : '记录读取失败';
    }
  } finally {
    if (controller === request) pending.value = false;
  }
}
watch(
  () => [props.open, kind.value] as const,
  ([open]) => {
    if (!open) return;
    rows.value = [];
    void search();
  },
);
watch(
  () => props.open,
  open => {
    if (!open) return;
    keyword.value = '';
    chosen.value = [];
  },
  { flush: 'sync' },
);
// 停止输入后再查询，回车立即查询。
watch(keyword, () => {
  clearTimeout(timer);
  if (props.open) timer = setTimeout(() => void search(), 400);
});
onScopeDispose(() => {
  clearTimeout(timer);
  controller?.abort();
});
const key = (item: ReferenceChoice) => `${item.kind}/${item.id}`;
const picked = computed(() => new Set(chosen.value.map(key)));
function toggle(item: ReferenceChoice) {
  if (picked.value.has(key(item))) chosen.value = chosen.value.filter(row => key(row) !== key(item));
  else if (chosen.value.length < props.limit) chosen.value = [...chosen.value, item];
}
function confirm() {
  emit('choose', chosen.value);
  emit('close');
}
</script>

<template>
  <Modal
    :open="open"
    title="引用平台记录"
    :width="640"
    :ok-text="chosen.length ? `添加 ${chosen.length} 项` : '添加'"
    cancel-text="取消"
    :ok-button-props="{ disabled: !chosen.length }"
    @ok="confirm"
    @cancel="emit('close')"
  >
    <div class="reference-tools">
      <RadioGroup v-model:value="kind" button-style="solid" aria-label="记录类型">
        <RadioButton v-for="item in kinds" :key="item.value" :value="item.value">{{ item.label }}</RadioButton>
      </RadioGroup>
      <Input
        v-model:value="keyword"
        :placeholder="hints[kind]"
        :aria-label="hints[kind]"
        :maxlength="128"
        allow-clear
        @press-enter="search"
      />
    </div>
    <StatePanel
      :loading="pending"
      :error="error"
      :empty="!rows.length"
      :description="kind === 'rule' && !keyword.trim() ? '输入规则编号后显示对应规则' : '没有找到记录'"
      @retry="search"
    >
      <ul class="reference-list">
        <li v-for="item in rows" :key="key(item)">
          <label>
            <Checkbox
              :checked="picked.has(key(item))"
              :disabled="!picked.has(key(item)) && chosen.length >= limit"
              @change="toggle(item)"
            />
            <span
              ><strong>{{ item.name }}</strong
              ><small>{{ item.detail }}</small></span
            >
          </label>
        </li>
      </ul>
    </StatePanel>
    <p class="muted reference-note">引用告警会附上规则原文和所在会话的通信内容，发送前可以在附件中查看。</p>
  </Modal>
</template>

<style scoped>
.reference-tools {
  display: flex;
  gap: var(--field-gap);
  margin-bottom: var(--section-gap);
}
.reference-tools > :first-child {
  flex: none;
}
.reference-list {
  max-height: 340px;
  padding: 0;
  margin: 0;
  overflow-y: auto;
  list-style: none;
}
.reference-list :deep(.ant-checkbox-wrapper) {
  display: flex;
  align-items: center;
  padding: 8px 10px;
  border-radius: 6px;
}
.reference-list :deep(.ant-checkbox-wrapper:hover) {
  background: var(--row-hover);
}
.reference-list :deep(.ant-checkbox-wrapper > span:last-child) {
  display: grid;
  min-width: 0;
}
.reference-list strong {
  overflow: hidden;
  font-weight: 500;
  white-space: nowrap;
  text-overflow: ellipsis;
}
.reference-list small {
  color: var(--muted);
}
.reference-note {
  margin: 12px 0 0;
  font-size: 12px;
}
</style>
