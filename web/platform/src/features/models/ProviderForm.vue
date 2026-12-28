<script setup lang="ts">
import { computed, onScopeDispose, reactive, shallowRef } from 'vue';
import { AutoComplete, Modal, RadioButton, RadioGroup, Select, Switch, InputNumber } from 'ant-design-vue';
import { session } from '../../session';
import {
  defaultContext,
  generativeKind,
  providerNames,
  searchChoices,
  searchStyles,
  type CatalogModel,
  type ModelCapabilities,
  type ModelProvider,
  type ModelChange,
  type ProviderKind,
  type SearchStyle,
} from './models';
import { modelPresets, presetFor, tokenSize, type ModelPreset } from './presets';

const props = defineProps<{ record: ModelProvider | null; pending: boolean; error: string }>();
const emit = defineEmits<{ save: [change: ModelChange]; close: [] }>();
const id = props.record?.id ?? 'model_' + crypto.randomUUID().replaceAll('-', '');
const credential = shallowRef<'keep' | 'replace' | 'clear'>(props.record ? 'keep' : 'replace'),
  formError = shallowRef(''),
  priced = shallowRef(!!props.record?.price),
  preset = shallowRef(props.record ? presetFor(props.record.base_url, props.record.allow_external).key : ''),
  catalog = shallowRef<CatalogModel[]>([]),
  reading = shallowRef(false),
  catalogNote = shallowRef('');
const money = 1_000_000;
const model = reactive({
  name: props.record?.name ?? '',
  kind: props.record?.kind ?? ('openai_responses' as ProviderKind),
  baseURL: props.record?.base_url ?? '',
  model: props.record?.model ?? '',
  key: '',
  enabled: props.record?.enabled ?? true,
  external: props.record?.allow_external ?? false,
  // 新建时默认不验证，便于接入使用自签名证书的内网服务；已有模型保持原设置。
  verify: props.record ? !props.record.skip_tls_verify : false,
  context: props.record ? props.record.context_tokens || defaultContext : 131072,
  tokens: props.record?.max_output_tokens ?? 8192,
  vision: props.record?.vision ?? false,
  search: props.record?.web_search as SearchStyle | undefined,
  searchDefault: props.record?.search_by_default ?? false,
  effort: (props.record?.effort ?? '') as ModelCapabilities['effort'] | '',
  structured: (props.record?.structured_output ?? '') as ModelCapabilities['structured_output'] | '',
  legacyTokens: props.record?.legacy_token_field ?? false,
  timeout: props.record?.timeout_seconds ?? 120,
  daily: props.record?.daily_requests ?? 200,
  currency: props.record?.price?.currency ?? 'CNY',
  inputPrice: (props.record?.price?.input_micros_per_million ?? 0) / money,
  outputPrice: (props.record?.price?.output_micros_per_million ?? 0) / money,
  triageJob: (props.record?.triage_job_micros ?? 0) / money,
  triageDay: (props.record?.triage_day_micros ?? 0) / money,
});
const contextSizes = [32768, 65536, 131072, 200000, 262144, 1_000_000];
const generative = computed(() => generativeKind(model.kind)),
  current = computed(() => modelPresets.find(item => item.key === preset.value)),
  protocols = [
    { value: 'openai_responses', label: 'OpenAI Responses' },
    { value: 'openai_chat', label: 'OpenAI Chat Completions' },
    { value: 'anthropic_messages', label: 'Claude Messages' },
  ] as const,
  modelOptions = computed(() =>
    catalog.value.map(item => ({
      value: item.id,
      label: [item.name ?? item.id, item.context_tokens && tokenSize(item.context_tokens)].filter(Boolean).join(' · '),
    })),
  ),
  plain = computed(() => /^http:/i.test(model.baseURL.trim())),
  searchOptions = computed(() => searchChoices(model.kind).map(value => ({ value, label: searchStyles[value] })));

function choose(item: ModelPreset) {
  preset.value = item.key;
  formError.value = catalogNote.value = '';
  catalog.value = [];
  if (item.base_url || !props.record) model.baseURL = item.base_url;
  model.external = item.external;
  setKind(item.kind);
  model.vision = item.capabilities.vision ?? false;
  model.search = item.capabilities.web_search;
  model.structured = item.capabilities.structured_output ?? '';
  model.legacyTokens = item.capabilities.legacy_token_field ?? false;
  if (!model.search) model.searchDefault = false;
}
// 联网和结构化输出的写法随协议变化，切换后去掉不适用的选择。
function setKind(kind: ProviderKind) {
  model.kind = kind;
  if (model.search && !searchChoices(kind).includes(model.search)) model.search = searchChoices(kind)[0];
  if (kind !== 'openai_chat') model.legacyTokens = false;
  if (kind === 'anthropic_messages' && model.structured === 'json_object') model.structured = '';
}
function toggleSearch(on: unknown) {
  model.search = on ? (current.value?.capabilities.web_search ?? searchChoices(model.kind)[0]) : undefined;
  if (model.search && !searchChoices(model.kind).includes(model.search)) model.search = searchChoices(model.kind)[0];
  if (!on) model.searchDefault = false;
}
let controller: AbortController | undefined;
onScopeDispose(() => controller?.abort());
async function readCatalog() {
  if (reading.value) return;
  controller?.abort();
  const request = new AbortController();
  controller = request;
  reading.value = true;
  catalogNote.value = '';
  try {
    const keep = credential.value === 'keep' && props.record;
    const result = await session.api.request<{ items: CatalogModel[] }>('/models/catalog', {
      method: 'POST',
      signal: request.signal,
      body: {
        provider_id: keep ? props.record!.id : '',
        kind: model.kind,
        base_url: model.baseURL.trim(),
        api_key: keep ? '' : model.key,
        allow_external: model.external,
        skip_tls_verify: !model.verify,
      },
    });
    if (request.signal.aborted) return;
    if (!Array.isArray(result.items)) throw new Error('模型列表没有完整返回');
    catalog.value = result.items;
    catalogNote.value = result.items.length
      ? `已读取 ${result.items.length} 个模型，点击输入框选择`
      : '提供方没有返回模型';
  } catch (cause) {
    if (!request.signal.aborted)
      catalogNote.value = cause instanceof Error ? cause.message : '暂时读不到模型列表，请手动填写';
  } finally {
    if (controller === request) reading.value = false;
  }
}
// 选中列表中的模型时，用提供方公布的参数更新上下文、输出上限和图片能力。
function pick(value: unknown) {
  const item = catalog.value.find(row => row.id === value);
  if (!item) return;
  if (item.context_tokens) model.context = item.context_tokens;
  if (item.vision !== undefined) model.vision = item.vision;
  if (item.max_output_tokens) model.tokens = Math.min(model.tokens, item.max_output_tokens);
}
function save() {
  if (props.pending) return;
  formError.value = '';
  let url: URL;
  try {
    url = new URL(model.baseURL.trim());
  } catch {
    formError.value = '请输入完整的 API 地址，例如 https://api.example.com/v1。';
    return;
  }
  if (
    !['https:', 'http:'].includes(url.protocol) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    url.pathname.includes('..')
  ) {
    formError.value = 'API 地址以 https:// 或 http:// 开头，不能包含账号、查询参数或片段。';
    return;
  }
  const known = presetFor(url.href, model.external);
  if (plain.value && known.base_url) {
    formError.value = `${known.name} 是公网服务，需要使用 https://。http:// 只能用于内网地址。`;
    return;
  }
  if (
    credential.value === 'keep' &&
    props.record &&
    (props.record.base_url !== model.baseURL.trim() || props.record.kind !== model.kind)
  ) {
    formError.value = '地址或协议已改变，请重新填写 API Key，避免把原密钥发往新地址。';
    return;
  }
  if (!model.model.trim()) {
    formError.value = '请选择或填写模型。';
    return;
  }
  if ([model.context, model.tokens, model.timeout, model.daily].some(value => value == null)) {
    formError.value = '请填写上下文、输出上限、超时和每日请求上限。';
    return;
  }
  if (model.tokens + 2048 > model.context) {
    formError.value = '最大输出需要比上下文大小至少小 2,048，给输入留出空间。';
    return;
  }
  if (
    priced.value &&
    (!/^[A-Z]{3}$/.test(model.currency) ||
      [model.inputPrice, model.outputPrice, model.triageJob, model.triageDay].some(value => value == null) ||
      (model.triageDay !== 0 && model.triageJob > model.triageDay))
  ) {
    formError.value = '请填写币种和价格，单次研判上限须在每日预算内。';
    return;
  }
  emit('save', {
    id,
    expected_revision: props.record?.revision ?? 0,
    replace_key: credential.value !== 'keep',
    config: {
      name: model.name.trim() || `${current.value?.name ?? '模型'} ${model.model.trim()}`.slice(0, 128),
      kind: model.kind,
      base_url: model.baseURL.trim(),
      model: model.model.trim(),
      api_key: credential.value === 'replace' ? model.key.trim() : '',
      enabled: model.enabled,
      allow_external: model.external,
      skip_tls_verify: !model.verify,
      max_output_tokens: model.tokens,
      timeout_seconds: model.timeout,
      daily_requests: model.daily,
      context_tokens: model.context,
      ...(generative.value
        ? {
            vision: model.vision,
            ...(model.search ? { web_search: model.search, search_by_default: model.searchDefault } : {}),
            ...(model.structured ? { structured_output: model.structured } : {}),
            ...(model.legacyTokens ? { legacy_token_field: true } : {}),
            ...(model.effort ? { effort: model.effort } : {}),
          }
        : {}),
      ...(priced.value
        ? {
            price: {
              currency: model.currency,
              input_micros_per_million: Math.round(model.inputPrice * money),
              output_micros_per_million: Math.round(model.outputPrice * money),
            },
            triage_job_micros: Math.round(model.triageJob * money),
            triage_day_micros: Math.round(model.triageDay * money),
          }
        : {}),
    },
  });
}
</script>
<template>
  <Modal
    :open="true"
    :title="record ? `编辑 ${record.name}` : '添加模型'"
    :width="760"
    :footer="null"
    :mask-closable="false"
    :closable="!pending"
    :keyboard="!pending"
    @cancel="emit('close')"
  >
    <a-alert v-if="error || formError" type="error" :message="error || formError" show-icon class="section-gap" />
    <a-form :model="model" layout="vertical" :disabled="pending" @finish="save">
      <h3 class="form-section-title">服务商</h3>
      <div class="provider-presets" role="group" aria-label="服务商">
        <button
          v-for="item in modelPresets"
          :key="item.key"
          type="button"
          :aria-pressed="item.key === preset"
          :disabled="pending"
          @click="choose(item)"
        >
          <strong>{{ item.name }}</strong><small>{{ item.hint }}</small>
        </button>
      </div>

      <h3 class="form-section-title">连接</h3>
      <a-form-item label="接口协议">
        <RadioGroup
          v-if="generative"
          :value="model.kind"
          button-style="solid"
          @update:value="value => setKind(value as ProviderKind)"
        >
          <RadioButton v-for="item in protocols" :key="item.value" :value="item.value">{{ item.label }}</RadioButton>
        </RadioGroup>
        <Select
          v-else
          id="provider-protocol"
          :value="model.kind"
          aria-label="接口协议"
          :options="Object.entries(providerNames).map(([value, label]) => ({ value, label }))"
          @update:value="value => setKind(value as ProviderKind)"
        />
      </a-form-item>
      <div class="provider-fields">
        <a-form-item label="API 地址" html-for="provider-url"
          ><a-input
            id="provider-url"
            v-model:value="model.baseURL"
            :maxlength="4096"
            :placeholder="
              preset === 'private'
                ? 'http://192.168.1.20:11434/v1'
                : model.kind === 'anthropic_messages'
                  ? 'https://api.anthropic.com'
                  : 'https://models.example.com/v1'
            "
            autocomplete="off" /></a-form-item
        ><a-form-item v-if="credential === 'replace'" label="API Key" html-for="provider-key"
          ><a-input-password
            id="provider-key"
            v-model:value="model.key"
            :maxlength="4096"
            autocomplete="new-password"
            placeholder="内网服务不要求认证时可留空" /></a-form-item
        ><a-form-item v-else label="API Key" html-for="provider-credential-mode">
          <div class="provider-key">
            <span>{{ credential === 'clear' ? '保存后清除' : record?.has_key ? '已保存，不回显' : '未设置' }}</span>
            <a-button type="link" size="small" @click="credential = 'replace'">重新填写</a-button>
            <a-button
              v-if="record?.has_key && credential === 'keep'"
              type="link"
              size="small"
              @click="credential = 'clear'"
              >清除</a-button
            >
          </div>
        </a-form-item>
      </div>
      <label class="provider-switch">
        <Switch v-model:checked="model.external" size="small" aria-label="允许连接公网" />
        <span>允许连接公网</span>
        <small>关闭时只能访问部署时授权的内网地址</small>
      </label>
      <p v-if="plain" class="provider-plain">http:// 只能连接内网地址，API Key 和提问内容在网络中不加密。</p>
      <label v-else class="provider-switch">
        <Switch v-model:checked="model.verify" size="small" aria-label="验证证书" />
        <span>验证证书</span>
        <small>{{
          model.verify ? '只接受受信任机构签发的证书' : '可以连接自签名服务，但识别不出冒充的服务。公网服务商建议开启'
        }}</small>
      </label>

      <h3 class="form-section-title">模型</h3>
      <div class="provider-fields">
        <a-form-item label="模型" html-for="provider-model">
          <div class="provider-model">
            <AutoComplete
              id="provider-model"
              v-model:value="model.model"
              :options="modelOptions"
              :placeholder="current?.example ?? '填写提供方支持的模型名称'"
              :filter-option="
                (text: string, option: { value: string; label: string }) =>
                  catalog.some(item => item.id === text) ||
                  (option.value + option.label).toLowerCase().includes(text.toLowerCase())
              "
              @select="pick"
            />
            <a-button :loading="reading" :disabled="!generative || !model.baseURL.trim()" @click="readCatalog"
              >获取列表</a-button
            >
          </div>
          <span v-if="catalogNote" class="field-hint" role="status">{{ catalogNote }}</span>
        </a-form-item>
        <a-form-item label="显示名称" html-for="provider-name"
          ><a-input
            id="provider-name"
            v-model:value="model.name"
            :maxlength="128"
            placeholder="留空时使用服务商和模型名称"
        /></a-form-item>
      </div>
      <template v-if="generative">
        <a-form-item label="上下文大小（Token）" html-for="provider-context">
          <div class="provider-context">
            <InputNumber
              id="provider-context"
              v-model:value="model.context"
              aria-label="上下文大小"
              :min="4096"
              :max="4000000"
              :precision="0"
            />
            <button
              v-for="size in contextSizes"
              :key="size"
              type="button"
              :aria-pressed="model.context === size"
              :disabled="pending"
              @click="model.context = size"
            >
              {{ tokenSize(size) }}
            </button>
          </div>
          <span class="field-hint">问题、附件和历史对话加上回答不能超过这个大小，超出的历史会自动省略。</span>
        </a-form-item>
        <div class="provider-abilities">
          <label class="provider-switch">
            <Switch v-model:checked="model.vision" size="small" aria-label="图片识别" />
            <span>图片识别</span><small>多模态模型开启后可以发送截图</small>
          </label>
          <label class="provider-switch">
            <Switch :checked="!!model.search" size="small" aria-label="联网搜索" @update:checked="toggleSearch" />
            <span>联网搜索</span><small>由提供方搜索网页，可能另外计费</small>
          </label>
          <label v-if="model.search" class="provider-switch">
            <Switch v-model:checked="model.searchDefault" size="small" aria-label="默认联网" />
            <span>新对话默认联网</span><small>对话中仍可随时关闭</small>
          </label>
        </div>
      </template>

      <details class="provider-advanced">
        <summary>输出、限额与费用</summary>
        <div class="provider-fields">
          <a-form-item label="最大输出（Token）" html-for="provider-tokens"
            ><InputNumber
              id="provider-tokens"
              v-model:value="model.tokens"
              aria-label="最大输出 Token"
              :min="64"
              :max="131072"
              :precision="0" /></a-form-item
          ><a-form-item v-if="generative" label="思考强度" html-for="provider-effort"
            ><Select
              id="provider-effort"
              v-model:value="model.effort"
              :options="[
                { value: '', label: '使用模型默认' },
                { value: 'low', label: '低，回答更快' },
                { value: 'medium', label: '中' },
                { value: 'high', label: '高，分析更深入' },
              ]" /></a-form-item
          ><a-form-item v-if="model.search && searchOptions.length > 1" label="联网方式" html-for="provider-search"
            ><Select id="provider-search" v-model:value="model.search" :options="searchOptions" /></a-form-item
          ><a-form-item v-if="generative" label="结构化输出" html-for="provider-structured"
            ><Select
              id="provider-structured"
              v-model:value="model.structured"
              :options="[
                { value: '', label: '严格 JSON Schema（推荐）' },
                ...(model.kind === 'anthropic_messages' ? [] : [{ value: 'json_object', label: '只支持 JSON 对象' }]),
                { value: 'prompt', label: '不支持，靠提示词约束' },
              ]" /></a-form-item
          ><a-form-item v-if="model.kind === 'openai_chat'" label="输出上限参数" html-for="provider-limit-field"
            ><Select
              id="provider-limit-field"
              :value="model.legacyTokens ? 'max_tokens' : 'max_completion_tokens'"
              :options="[{ value: 'max_completion_tokens' }, { value: 'max_tokens' }]"
              @update:value="value => (model.legacyTokens = value === 'max_tokens')" /></a-form-item
          ><a-form-item label="请求超时（秒）" html-for="provider-timeout"
            ><InputNumber
              id="provider-timeout"
              v-model:value="model.timeout"
              aria-label="请求超时（秒）"
              :min="5"
              :max="600"
              :precision="0" /></a-form-item
          ><a-form-item label="每日请求上限" html-for="provider-daily"
            ><InputNumber
              id="provider-daily"
              v-model:value="model.daily"
              aria-label="每日请求上限"
              :min="1"
              :max="10000"
              :precision="0"
          /></a-form-item>
        </div>
        <label class="provider-switch">
          <Switch v-model:checked="priced" size="small" aria-label="记录费用" />
          <span>记录费用</span><small>填写单价后，按用量计算费用并限制研判预算</small>
        </label>
        <div v-if="priced" class="provider-fields provider-price">
          <a-form-item label="币种" html-for="provider-currency"
            ><a-input id="provider-currency" v-model:value="model.currency" :maxlength="3" /></a-form-item
          ><a-form-item label="每百万输入 Token" html-for="provider-input-price"
            ><InputNumber
              id="provider-input-price"
              v-model:value="model.inputPrice"
              :min="0"
              :max="1000"
              :precision="6" /></a-form-item
          ><a-form-item label="每百万输出 Token" html-for="provider-output-price"
            ><InputNumber
              id="provider-output-price"
              v-model:value="model.outputPrice"
              :min="0"
              :max="1000"
              :precision="6" /></a-form-item
          ><a-form-item label="单次研判上限，0 不限" html-for="provider-triage-job"
            ><InputNumber
              id="provider-triage-job"
              v-model:value="model.triageJob"
              :min="0"
              :max="1000000"
              :precision="6" /></a-form-item
          ><a-form-item label="每日研判上限，0 不限" html-for="provider-triage-day"
            ><InputNumber
              id="provider-triage-day"
              v-model:value="model.triageDay"
              :min="0"
              :max="1000000"
              :precision="6"
          /></a-form-item>
        </div>
      </details>
      <div class="dialog-actions">
        <label class="provider-switch provider-enabled">
          <Switch v-model:checked="model.enabled" size="small" aria-label="启用" /><span>启用</span>
        </label>
        <a-button :disabled="pending" @click="emit('close')">取消</a-button
        ><a-button type="primary" html-type="submit" :loading="pending">保存</a-button>
      </div>
    </a-form>
  </Modal>
</template>
<style scoped>
.provider-presets {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(128px, 1fr));
  gap: 8px;
}
.provider-presets button {
  display: grid;
  gap: 2px;
  padding: 10px 12px;
  color: var(--text);
  text-align: left;
  cursor: pointer;
  background: var(--surface);
  border: 1px solid var(--control-border);
  border-radius: 8px;
}
.provider-presets strong {
  font-size: 14px;
}
.provider-presets small {
  font-size: 12px;
  color: var(--muted);
}
.provider-presets button:hover {
  border-color: var(--primary);
}
.provider-presets button[aria-pressed='true'] {
  background: var(--nav-selected);
  border-color: var(--primary);
  box-shadow: 0 0 0 1px var(--primary);
}
.provider-fields {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0 20px;
}
.provider-fields :deep(.ant-input-number) {
  width: 100%;
}
.provider-key {
  display: flex;
  gap: var(--related-gap);
  align-items: center;
  min-height: 32px;
  color: var(--field-label);
}
.provider-switch {
  display: flex;
  gap: var(--related-gap);
  align-items: center;
  min-height: 28px;
  cursor: pointer;
}
.provider-plain {
  margin: 4px 0 0;
  font-size: 12px;
  color: var(--warning);
}
.provider-switch small {
  font-size: 12px;
  color: var(--muted);
}
.provider-abilities {
  display: grid;
  gap: 4px;
}
.provider-model,
.provider-context {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
.provider-model > :first-child {
  flex: 1;
  min-width: 0;
}
.provider-context > :first-child {
  width: 160px;
}
.provider-context button {
  padding: 0 12px;
  font-size: 13px;
  color: var(--field-label);
  cursor: pointer;
  background: var(--surface);
  border: 1px solid var(--control-border);
  border-radius: 6px;
}
.provider-context button:hover,
.provider-context button[aria-pressed='true'] {
  color: var(--link);
  border-color: var(--primary);
}
.provider-context button[aria-pressed='true'] {
  background: var(--nav-selected);
}
.provider-advanced {
  padding-top: 12px;
  margin-top: 16px;
  border-top: 1px solid var(--line);
}
.provider-advanced > summary {
  margin-bottom: 12px;
  font-weight: 600;
  cursor: pointer;
}
.provider-price {
  margin-top: 12px;
}
.provider-enabled {
  margin-right: auto;
}
</style>
