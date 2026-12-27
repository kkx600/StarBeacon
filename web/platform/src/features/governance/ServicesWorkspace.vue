<script setup lang="ts">
import { reactive, ref, shallowRef, watch } from 'vue';
import {
  Checkbox as ACheckbox,
  InputNumber as AInputNumber,
  InputPassword as AInputPassword,
  Modal as AModal,
  Select as ASelect,
} from 'ant-design-vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import PageHelp from '@starbeacon/shared/components/PageHelp.vue';
import { tablePagination } from '@starbeacon/shared/pagination.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import { session } from '../../session';
import { useGovernance } from './governance';

const ACheckboxGroup = ACheckbox.Group;
interface Service {
  id: string;
  name: string;
  kind: 'api' | 'connector';
  revision: number;
  scopes: string[];
  expires_at: string;
  revoked_at?: string;
}
interface Receipt {
  service: Service;
  token?: string;
}
const feedback = useFeedback();
const { data, pending, saving, error, refresh, write } = useGovernance(signal =>
  session.api.request<{ items: Service[] }>('/governance/services', { signal }),
);
const dialog = shallowRef<{ action: 'create' | 'rotate' | 'revoke'; service?: Service }>();
const token = ref('');
const form = reactive({
  name: '',
  kind: 'api',
  scopes: ['alerts.read'],
  days: 30,
  connector: { sensor_id: '', registration_id: '', connector_id: '', device_id: '' },
});
const identifiers = [
  { key: 'sensor_id', label: '探针编号' },
  { key: 'registration_id', label: '注册代次' },
  { key: 'connector_id', label: '连接器编号' },
  { key: 'device_id', label: '设备编号' },
] as const;
const types = [
  { value: 'api', label: 'API 密钥' },
  { value: 'connector', label: '设备连接器' },
];
const scopes = [
  { value: 'alerts.read', label: '检索告警' },
  { value: 'traffic.read', label: '检索流量' },
];
const scopeLabels = new Map(
  scopes.concat([{ value: 'connector.read', label: '读取联动观测' }]).map(x => [x.value, x.label]),
);
const columns = [
  { title: '服务编号', dataIndex: 'id', width: 155, className: 'technical', ellipsis: true },
  { title: '服务名称', dataIndex: 'name', width: 137, ellipsis: true },
  { title: '类型', key: 'kind', width: 112 },
  { title: '授权', key: 'scopes', width: 145 },
  { title: '有效截止', key: 'expires', width: 160 },
  { title: '状态', key: 'state', width: 88 },
  { title: '操作', key: 'actions', width: 130, fixed: 'right' as const },
];
const dialogTitles = { create: '创建服务身份', rotate: '轮换凭据', revoke: '撤销凭据' };
const state = (service: Service) =>
  service.revoked_at ? '已撤销' : Date.parse(service.expires_at) <= Date.now() ? '已过期' : '启用';
function open(action: 'create' | 'rotate' | 'revoke', service?: Service) {
  form.days = 30;
  if (action === 'create') {
    form.name = '';
    form.kind = 'api';
    form.scopes = ['alerts.read'];
    form.connector = { sensor_id: '', registration_id: '', connector_id: '', device_id: '' };
  }
  error.value = '';
  dialog.value = { action, service };
}
async function save() {
  const draft = dialog.value;
  if (!draft) return;
  const connector = form.kind === 'connector';
  const result = await write<Receipt>(
    draft.action === 'create'
      ? {
          path: '/governance/services',
          body: {
            name: form.name.trim(),
            kind: form.kind,
            scopes: connector ? ['connector.read'] : form.scopes,
            days: form.days,
            ...(connector ? { connector: form.connector } : {}),
          },
        }
      : {
          path: '/governance/services/' + encodeURIComponent(draft.service!.id),
          body: {
            action: draft.action,
            expected_revision: draft.service!.revision,
            days: draft.action === 'rotate' ? form.days : 0,
          },
        },
  );
  if (result) {
    dialog.value = undefined;
    token.value = result.token ?? '';
  }
}
async function copyToken() {
  try {
    await navigator.clipboard.writeText(token.value);
    feedback.success('凭据已复制');
  } catch {
    feedback.error('未能复制，请展开后手动复制');
  }
}
watch(
  () => [session.current.value?.tenant_id, session.current.value?.id].join('/'),
  () => {
    dialog.value = undefined;
    token.value = '';
  },
);
</script>

<template>
  <section class="panel table-panel">
    <div class="table-toolbar">
      <div class="heading-with-help">
        <h2>服务身份</h2>
        <PageHelp title="服务身份"><p>凭据只在创建或轮换成功时显示。轮换完成后旧凭据即失效。</p></PageHelp>
      </div>
      <a-button type="primary" @click="open('create')">创建服务身份</a-button>
    </div>
    <StatePanel
      :loading="pending"
      :error="dialog ? '' : error"
      :empty="!data?.items?.length"
      description="暂无服务身份。"
      @retry="refresh"
    >
      <ListTable
        :columns="columns"
        :data-source="data?.items ?? []"
        :scroll="{ x: 930 }"
        :pagination="tablePagination()"
      >
        <template #bodyCell="{ column, record }">
          <span v-if="column.key === 'kind'">{{ record.kind === 'api' ? 'API 密钥' : '设备连接器' }}</span>
          <span v-else-if="column.key === 'scopes'">{{
            record.scopes.map((s: string) => scopeLabels.get(s) ?? s).join('、')
          }}</span>
          <span v-else-if="column.key === 'expires'">{{ formatTime(record.expires_at) }}</span>
          <StatusTag
            v-else-if="column.key === 'state'"
            :value="state(record)"
            :tone="state(record) === '启用' ? 'success' : 'neutral'"
          />
          <div v-else-if="column.key === 'actions' && !record.revoked_at" class="table-row-actions">
            <a-button type="link" size="small" @click="open('rotate', record)">轮换</a-button>
            <a-button type="link" size="small" danger @click="open('revoke', record)">撤销</a-button>
          </div>
        </template>
      </ListTable>
    </StatePanel>
  </section>
  <AModal
    v-if="dialog"
    open
    :title="dialogTitles[dialog.action]"
    :confirm-loading="saving"
    :mask-closable="false"
    ok-text="确认"
    cancel-text="取消"
    @ok="save"
    @cancel="dialog = undefined"
  >
    <a-alert v-if="error" :message="error" type="error" show-icon class="section-gap" />
    <a-form layout="vertical">
      <template v-if="dialog.action === 'create'">
        <a-form-item label="服务名称" html-for="service-name" required
          ><a-input id="service-name" v-model:value="form.name" :maxlength="64"
        /></a-form-item>
        <a-form-item label="身份类型" html-for="service-kind"
          ><ASelect id="service-kind" v-model:value="form.kind" :options="types"
        /></a-form-item>
        <a-form-item v-if="form.kind === 'api'" label="授权" required
          ><ACheckboxGroup v-model:value="form.scopes" :options="scopes"
        /></a-form-item>
        <template v-else>
          <a-form-item
            v-for="field in identifiers"
            :key="field.key"
            :label="field.label"
            :html-for="'service-' + field.key"
          >
            <a-input :id="'service-' + field.key" v-model:value="form.connector[field.key]" :maxlength="64" />
          </a-form-item>
        </template>
      </template>
      <p v-else>{{ dialog.service?.name }}</p>
      <a-form-item v-if="dialog.action !== 'revoke'" label="有效期（天）" html-for="service-days" required
        ><AInputNumber id="service-days" v-model:value="form.days" :min="1" :max="90" :precision="0"
      /></a-form-item>
      <p v-else>撤销后，关联服务将无法使用此凭据。</p>
    </a-form>
  </AModal>
  <AModal v-if="token" open title="服务凭据" :footer="null" :mask-closable="false" @cancel="token = ''">
    <p>请保存凭据。关闭窗口后无法再次读取。</p>
    <AInputPassword aria-label="新服务凭据" :value="token" readonly autocomplete="off" />
    <div class="dialog-actions">
      <a-button @click="token = ''">关闭</a-button>
      <a-button type="primary" @click="copyToken">复制凭据</a-button>
    </div>
  </AModal>
</template>
