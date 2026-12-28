<script setup lang="ts">
import { onScopeDispose, shallowRef } from 'vue';
import type { RulePackage } from '@starbeacon/shared/types.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';
import { session } from '../../session';

interface BuiltinRuleSet {
  package_id: string;
  revision: number;
  name: string;
  version: string;
  rules: number;
  released_at: string;
  installed_at: string;
  notice: string;
}
interface BuiltinRulesState {
  installed: BuiltinRuleSet | null;
  reason?: string;
}

// 平台内置规则只显示版本与数量，内容由平台加密保存，不向页面提供。
const emit = defineEmits<{ publish: [value: RulePackage] }>();
const message = useFeedback();
const state = shallowRef<BuiltinRulesState>(),
  pending = shallowRef(true),
  busy = shallowRef(false),
  error = shallowRef(''),
  input = shallowRef<HTMLInputElement>();
const controller = new AbortController();
onScopeDispose(() => controller.abort());

async function refresh() {
  pending.value = true;
  error.value = '';
  try {
    state.value = await session.api.request<BuiltinRulesState>('/builtin-rules', { signal: controller.signal });
  } catch (cause) {
    if (!controller.signal.aborted) error.value = cause instanceof Error ? cause.message : '内置规则读取失败';
  } finally {
    pending.value = false;
  }
}
async function upload(event: Event) {
  const target = event.target as HTMLInputElement,
    file = target.files?.[0];
  target.value = '';
  if (!file || busy.value) return;
  error.value = '';
  if (!file.name.toLowerCase().endsWith('.sbrules') || file.size > 32 * 1024 * 1024) {
    error.value = '请选择发布者提供的 .sbrules 内置规则文件。';
    return;
  }
  busy.value = true;
  try {
    const result = await session.api.request<BuiltinRulesState>('/builtin-rules', {
      method: 'POST',
      file,
      signal: controller.signal,
    });
    state.value = result;
    message.success(`内置规则 ${result.installed?.version ?? ''} 已保存，发布后在探针上生效`);
  } catch (cause) {
    if (!controller.signal.aborted) error.value = cause instanceof Error ? cause.message : '上传失败，请重试';
  } finally {
    busy.value = false;
  }
}
async function publish() {
  const installed = state.value?.installed;
  if (!installed || busy.value) return;
  busy.value = true;
  error.value = '';
  try {
    const { items } = await session.api.request<{ items: RulePackage[] }>('/rule-packages', {
      signal: controller.signal,
    });
    const found = items.find(item => item.id === installed.package_id);
    if (!found) throw new Error('没有找到内置规则对应的规则包，请刷新后重试');
    emit('publish', found);
  } catch (cause) {
    if (!controller.signal.aborted) error.value = cause instanceof Error ? cause.message : '规则包读取失败';
  } finally {
    busy.value = false;
  }
}
void refresh();
defineExpose({ refresh });
</script>

<template>
  <section class="panel" aria-label="平台内置规则">
    <div class="panel-header">
      <h2>平台内置规则</h2>
      <div class="builtin-actions">
        <input ref="input" type="file" accept=".sbrules" hidden @change="upload" />
        <a-button :disabled="pending || !!state?.reason" :loading="busy" @click="input?.click()">上传新版本</a-button>
        <a-button type="primary" :disabled="busy || !state?.installed" @click="publish">发布到探针</a-button>
      </div>
    </div>
    <div class="panel-body">
      <a-alert v-if="error" type="error" show-icon :message="error" class="section-gap" />
      <p v-if="pending" class="muted builtin-note">正在读取内置规则</p>
      <template v-else-if="state?.installed">
        <dl class="builtin-facts">
          <div>
            <dt>版本</dt>
            <dd>{{ state.installed.version }}</dd>
          </div>
          <div>
            <dt>规则数量</dt>
            <dd>{{ formatNumber(state.installed.rules) }} 条</dd>
          </div>
          <div>
            <dt>发布时间</dt>
            <dd>{{ formatTime(state.installed.released_at) }}</dd>
          </div>
          <div>
            <dt>保存到平台</dt>
            <dd>{{ formatTime(state.installed.installed_at) }} · 修订 {{ state.installed.revision }}</dd>
          </div>
        </dl>
        <p class="muted builtin-note">
          规则原文由平台加密保存，不在页面和接口中提供。误报可以在规则包列表的“告警例外”中处理，更新版本时例外会保留。
        </p>
        <details v-if="state.installed.notice" class="builtin-notice">
          <summary>来源与许可</summary>
          <pre class="raw-data">{{ state.installed.notice }}</pre>
        </details>
      </template>
      <p v-else-if="!error" class="muted builtin-note">
        还没有内置规则。{{
          state?.reason ? state.reason + '。' : '可以上传发布者提供的 .sbrules 文件，'
        }}也可以在规则管理中使用自己的规则包。
      </p>
    </div>
  </section>
</template>

<style scoped>
.builtin-actions {
  display: flex;
  gap: var(--field-gap);
}
.builtin-facts {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: var(--section-gap);
  margin: 0 0 var(--related-gap);
}
.builtin-facts dt {
  color: var(--muted);
  font-size: 12px;
}
.builtin-facts dd {
  margin: 0;
  overflow-wrap: anywhere;
}
.builtin-note {
  margin: 0;
  font-size: 13px;
}
.builtin-notice {
  margin-top: var(--related-gap);
  font-size: 13px;
}
.builtin-notice summary {
  cursor: pointer;
}
</style>
