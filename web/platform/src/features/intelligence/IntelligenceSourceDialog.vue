<script setup lang="ts">
import { computed, reactive, ref, shallowRef, watch } from 'vue';
import { Modal as AModal, Select as ASelect } from 'ant-design-vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import { formatTime } from '@starbeacon/shared/types.ts';
import {
  formats,
  reports,
  states,
  useIntelAction,
  type Preview,
  type Source,
  type Sync,
  type Version,
} from './intelligence';

const props = defineProps<{ action: 'create' | 'details' | 'preview' | 'sync'; source?: Source }>();
const emit = defineEmits<{ close: []; changed: [source: Source]; synced: [receipt: Sync] }>();
const action = useIntelAction();
const { busy, error } = action;
const form = reactive({
  name: '',
  owner: '',
  license: '',
  residency: '',
  sharing: 'restricted',
  trust: 'unverified',
  format: 'stix_2_1' as Source['format'],
  endpoint: '',
  method: 'get',
  auth: 'none',
  username: '',
  secret: '',
});
const mode = ref<'full' | 'incremental'>('incremental'),
  raw = ref(''),
  sample = shallowRef<Preview>();
const intent = ref<Source['state']>(),
  validation = ref('');
const sourcePath = computed(() => `/sources/${encodeURIComponent(props.source?.id ?? '')}`);
const title = computed(
  () => ({ create: '接入情报源', details: '情报源详情', preview: '试导入', sync: '同步情报源' })[props.action],
);
const formatOptions = Object.entries(formats).map(([value, label]) => ({ value, label }));
const parsedModeOptions = [
  { label: '增量同步', value: 'incremental' },
  { label: '全量替换', value: 'full' },
];
const modeOptions = computed(() =>
  props.action === 'sync' && props.source?.method === 'search' ? parsedModeOptions.slice(0, 1) : parsedModeOptions,
);
const sharingOptions = [
  { label: '仅本租户', value: 'tenant' },
  { label: '受限', value: 'restricted' },
];
const trustOptions = [
  { label: '待验证', value: 'unverified' },
  { label: '可信', value: 'trusted' },
];
const authOptions = computed(() => [
  { label: '无需凭据', value: 'none' },
  { label: '令牌', value: 'token' },
  ...(form.format === 'stix_2_1' ? [{ label: '用户名和密码', value: 'basic' }] : []),
]);
const methods = [
  { label: '读取 JSON 地址', value: 'get' },
  { label: 'MISP 属性查询接口', value: 'search' },
];
const indicatorColumns = [
  { title: '指标编号', key: 'upstream_id', dataIndex: 'upstream_id', ellipsis: true, width: 165 },
  { title: '类型', dataIndex: 'kind', width: 85, ellipsis: true },
  { title: '值', dataIndex: 'value', ellipsis: true },
  { title: '状态', key: 'state', width: 90 },
];
watch(raw, () => {
  sample.value = undefined;
  validation.value = '';
  error.value = '';
});
watch(
  () => form.format,
  () => {
    form.method = 'get';
    form.auth = 'none';
    form.username = '';
    form.secret = '';
  },
);
function close() {
  if (!busy.value) emit('close');
}
function fail(text: string) {
  validation.value = text;
}
async function saveSource() {
  validation.value = '';
  const { name, owner, license, residency, sharing, trust, format, endpoint, method, auth, username, secret } = form;
  if (![name, owner, license, residency].every(v => v.trim())) {
    fail('请填写名称、维护人、授权和数据驻留位置');
    return;
  }
  if (endpoint.trim() && auth !== 'none' && !secret) {
    fail('请输入情报源凭据');
    return;
  }
  const body = {
    name,
    owner,
    license,
    residency,
    sharing,
    trust,
    format,
    ...(endpoint.trim()
      ? {
          endpoint: endpoint.trim(),
          method: format === 'stix_2_1' ? 'get' : method,
          auth,
          ...(auth === 'basic' ? { username } : {}),
          ...(auth !== 'none' ? { secret } : {}),
        }
      : {}),
  };
  const saved = await action.submit<Source>('/sources', body);
  if (saved) {
    form.secret = '';
    emit('changed', saved);
  }
}
async function readFile(e: Event) {
  const target = e.currentTarget as HTMLInputElement;
  const file = target.files?.[0];
  if (!file) return;
  if (file.size > 1536 * 1024) {
    fail('情报文件不能大于 1.5 MiB');
    target.value = '';
    return;
  }
  try {
    raw.value = await file.text();
  } catch {
    fail('暂时无法读取文件');
  }
}
async function preview() {
  if (!raw.value.trim()) {
    fail('请粘贴或选择情报 JSON 文件');
    return;
  }
  validation.value = '';
  const value = await action.submit<Preview>(sourcePath.value + '/preview', { document: raw.value }, 'POST', false);
  if (value) sample.value = value;
}
async function synchronize(offline: boolean) {
  if (!props.source || (offline && !sample.value)) return;
  validation.value = '';
  const receipt = await action.submit<Sync>(sourcePath.value + '/sync', {
    expected_revision: props.source.revision,
    mode: mode.value,
    ...(offline ? { document: raw.value } : {}),
  });
  if (!receipt) return;
  if (receipt.state === 'failed') {
    fail(reports[receipt.code ?? ''] ?? '同步失败');
    return;
  }
  emit('synced', receipt);
}
function requestState(value: Source['state']) {
  intent.value = value;
  error.value = '';
}
async function changeState() {
  if (!props.source || !intent.value) return;
  const saved = await action.submit<Source>(
    sourcePath.value,
    { state: intent.value, expected_revision: props.source.revision },
    'PATCH',
    false,
  );
  if (saved) emit('changed', saved);
}
function versionKey(item: Version) {
  return `${item.upstream_id}:${item.version}`;
}
</script>

<template>
  <a-modal
    :open="true"
    :title="title"
    :width="660"
    :closable="!busy"
    :mask-closable="!busy"
    :keyboard="!busy"
    @cancel="close"
  >
    <a-alert v-if="error || validation" type="error" show-icon :message="error || validation" class="form-feedback" />
    <a-form v-if="props.action === 'create'" layout="vertical" class="source-fields">
      <a-form-item label="名称" html-for="intel-name" required
        ><a-input id="intel-name" v-model:value="form.name" :maxlength="120" :disabled="busy"
      /></a-form-item>
      <a-form-item label="维护人" html-for="intel-owner" required
        ><a-input id="intel-owner" v-model:value="form.owner" :maxlength="120" :disabled="busy"
      /></a-form-item>
      <a-form-item label="使用授权" html-for="intel-license" required
        ><a-input id="intel-license" v-model:value="form.license" :maxlength="512" :disabled="busy"
      /></a-form-item>
      <a-form-item label="数据驻留位置" html-for="intel-residency" required
        ><a-input id="intel-residency" v-model:value="form.residency" :maxlength="120" :disabled="busy"
      /></a-form-item>
      <a-form-item label="分享限制" html-for="intel-sharing"
        ><a-select id="intel-sharing" v-model:value="form.sharing" :options="sharingOptions" :disabled="busy"
      /></a-form-item>
      <a-form-item label="可信度" html-for="intel-trust"
        ><a-select id="intel-trust" v-model:value="form.trust" :options="trustOptions" :disabled="busy"
      /></a-form-item>
      <a-form-item label="来源格式" html-for="intel-format"
        ><a-select id="intel-format" v-model:value="form.format" :options="formatOptions" :disabled="busy"
      /></a-form-item>
      <a-form-item v-if="form.format === 'misp_json'" label="同步方式" html-for="intel-method"
        ><a-select id="intel-method" v-model:value="form.method" :options="methods" :disabled="busy"
      /></a-form-item>
      <a-form-item
        class="wide"
        label="同步地址"
        html-for="intel-endpoint"
        extra="留空时使用离线导入。TAXII 2.1 请填写集合的 /objects/ 地址。"
      >
        <a-input
          id="intel-endpoint"
          v-model:value="form.endpoint"
          :maxlength="2048"
          autocomplete="off"
          :disabled="busy"
        />
      </a-form-item>
      <template v-if="form.endpoint.trim()">
        <a-form-item label="认证方式" html-for="intel-auth"
          ><a-select id="intel-auth" v-model:value="form.auth" :options="authOptions" :disabled="busy"
        /></a-form-item>
        <a-form-item v-if="form.auth === 'basic'" label="用户名" html-for="intel-auth-user" required
          ><a-input id="intel-auth-user" v-model:value="form.username" autocomplete="off" :disabled="busy"
        /></a-form-item>
        <a-form-item v-if="form.auth !== 'none'" label="凭据" html-for="intel-secret" required
          ><a-input-password id="intel-secret" v-model:value="form.secret" autocomplete="new-password" :disabled="busy"
        /></a-form-item>
      </template>
    </a-form>
    <template v-else-if="props.action === 'details' && props.source">
      <dl class="source-details">
        <dt>来源编号</dt>
        <dd>{{ props.source.id }}</dd>
        <dt>名称</dt>
        <dd>{{ props.source.name }}</dd>
        <dt>格式</dt>
        <dd>{{ formats[props.source.format] }}</dd>
        <dt>许可与分享限制</dt>
        <dd>{{ props.source.license }} · {{ props.source.sharing === 'restricted' ? '受限' : '仅本租户' }}</dd>
        <dt>维护人</dt>
        <dd>{{ props.source.owner }}</dd>
        <dt>数据驻留位置</dt>
        <dd>{{ props.source.residency }}</dd>
        <dt>可信度</dt>
        <dd>{{ props.source.trust === 'trusted' ? '可信' : '待验证' }}</dd>
        <dt>同步地址</dt>
        <dd>{{ props.source.endpoint || '离线导入' }}</dd>
        <dt>凭据</dt>
        <dd>{{ props.source.has_credential ? '已配置' : '未配置' }}</dd>
        <dt>状态</dt>
        <dd>{{ states[props.source.state] }} · 修订 {{ props.source.revision }}</dd>
        <dt>更新时间</dt>
        <dd>{{ formatTime(props.source.updated_at) }}</dd>
      </dl>
      <a-alert
        v-if="intent"
        type="warning"
        show-icon
        :message="
          intent === 'withdrawn'
            ? '撤回会停止后续同步与实时匹配。历史命中仍可查看。'
            : intent === 'paused'
              ? '停用后将暂停同步和实时匹配。'
              : '启用后恢复同步和实时匹配。'
        "
      />
    </template>
    <template v-else>
      <p v-if="props.source" class="source-name">{{ props.source.name }} · {{ formats[props.source.format] }}</p>
      <a-form layout="vertical">
        <template v-if="props.action === 'preview'">
          <a-form-item label="情报 JSON" html-for="intel-document" required>
            <a-textarea id="intel-document" v-model:value="raw" :rows="5" spellcheck="false" :disabled="busy" />
          </a-form-item>
          <a-form-item label="或选择 JSON 文件" html-for="intel-file">
            <input id="intel-file" type="file" accept=".json,application/json" :disabled="busy" @change="readFile" />
          </a-form-item>
        </template>
        <a-form-item v-if="props.action === 'sync' || sample" label="同步方式" html-for="intel-mode">
          <a-select id="intel-mode" v-model:value="mode" :options="modeOptions" :disabled="busy" />
        </a-form-item>
      </a-form>
      <a-alert
        v-if="mode === 'full'"
        type="warning"
        show-icon
        message="全量替换会撤回本次文档中缺失的当前指标。"
        class="form-feedback"
      />
      <div v-if="sample">
        <p>支持 {{ sample.supported }} 项 · 不支持 {{ sample.skipped }} 项 · 上游撤回 {{ sample.withdrawn }} 项</p>
        <ListTable
          v-if="sample.items.length"
          :columns="indicatorColumns"
          :data-source="sample.items"
          :row-key="versionKey"
        >
          <template #bodyCell="{ column, record }">
            <code v-if="column.key === 'upstream_id'" :title="record.upstream_id">{{ record.upstream_id }}</code>
            <template v-else-if="column.key === 'state'">{{ states[record.state] }}</template>
          </template>
        </ListTable>
      </div>
    </template>
    <template #footer>
      <a-button :disabled="busy" @click="close">关闭</a-button>
      <a-button v-if="props.action === 'create'" type="primary" :loading="busy" @click="saveSource">接入</a-button>
      <template v-else-if="props.action === 'details' && props.source?.state !== 'withdrawn'">
        <template v-if="intent">
          <a-button :disabled="busy" @click="intent = undefined">返回</a-button>
          <a-button type="primary" :danger="intent === 'withdrawn'" :loading="busy" @click="changeState"
            >确认{{ intent === 'withdrawn' ? '撤回' : states[intent] }}</a-button
          >
        </template>
        <template v-else>
          <a-button @click="requestState(props.source?.state === 'paused' ? 'active' : 'paused')">{{
            props.source?.state === 'paused' ? '启用' : '停用'
          }}</a-button>
          <a-button danger @click="requestState('withdrawn')">撤回</a-button>
        </template>
      </template>
      <template v-else-if="props.action === 'preview'">
        <a-button :loading="busy" @click="preview">试导入</a-button>
        <a-button
          v-if="sample"
          type="primary"
          :disabled="props.source?.state !== 'active'"
          :loading="busy"
          @click="synchronize(true)"
          >导入</a-button
        >
      </template>
      <a-button v-else-if="props.action === 'sync'" type="primary" :loading="busy" @click="synchronize(false)"
        >同步</a-button
      >
    </template>
  </a-modal>
</template>

<style scoped>
.source-fields {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  column-gap: var(--field-gap);
}
.wide {
  grid-column: 1 / -1;
}
.source-details {
  display: grid;
  grid-template-columns: 116px minmax(0, 1fr);
  gap: var(--related-gap) var(--field-gap);
}
.source-details dt {
  color: var(--muted);
}
.source-details dd {
  margin: 0;
  overflow-wrap: anywhere;
}
.source-name {
  margin: 0 0 var(--field-gap);
  color: var(--muted);
}
.form-feedback {
  margin-bottom: var(--field-gap);
}
</style>
