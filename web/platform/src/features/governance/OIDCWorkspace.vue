<script setup lang="ts">
import { computed, reactive, shallowRef, watch } from 'vue';
import { InputNumber as AInputNumber, Modal as AModal, Select as ASelect, Switch as ASwitch } from 'ant-design-vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import PageHelp from '@starbeacon/shared/components/PageHelp.vue';
import { tablePagination } from '@starbeacon/shared/pagination.ts';
import { session } from '../../session';
import { readDirectory, useGovernance } from './governance';

interface Link {
  user_id: string;
  subject: string;
  enabled: boolean;
  revision: number;
}
interface Mapping {
  group: string;
  role_id: string;
  priority: number;
  enabled: boolean;
  revision: number;
}
interface Federation {
  issuer: string;
  links: Link[];
  groups: Mapping[];
}
const { data, pending, saving, error, refresh, write } = useGovernance(async signal => {
  const [federation, directory] = await Promise.all([
    session.api.request<Federation>('/governance/oidc', { signal }),
    readDirectory(signal),
  ]);
  return { federation, directory };
});
const editing = shallowRef<'link' | 'group'>();
const link = reactive<Link>({ user_id: '', subject: '', enabled: true, revision: 0 });
const group = reactive<Mapping>({ group: '', role_id: '', priority: 100, enabled: true, revision: 0 });
const users = computed(() =>
  (data.value?.directory.members ?? [])
    .filter(u => u.id !== session.current.value?.id)
    .map(u => ({ value: u.id, label: u.username })),
);
const roles = computed(() =>
  (data.value?.directory.roles ?? []).filter(r => r.enabled).map(r => ({ value: r.id, label: r.name })),
);
const links = [
  { title: '用户编号', dataIndex: 'user_id', width: 160, className: 'technical', ellipsis: true },
  { title: '本地账号', key: 'user', width: 127, ellipsis: true },
  { title: '外部主体编号', dataIndex: 'subject', width: 235, className: 'technical', ellipsis: true },
  { title: '状态', key: 'state', width: 90 },
  { title: '操作', key: 'action', width: 90 },
];
const groups = [
  { title: '外部组路径', dataIndex: 'group', width: 180, className: 'technical', ellipsis: true },
  { title: '角色', key: 'role', width: 150 },
  { title: '优先级', dataIndex: 'priority', width: 88 },
  { title: '状态', key: 'state', width: 92 },
  { title: '操作', key: 'action', width: 92 },
];
const label = (options: { value: string; label: string }[], id: string) =>
  options.find(v => v.value === id)?.label ?? id;
function openLink(row?: Link) {
  Object.assign(link, row ?? { user_id: '', subject: '', enabled: true, revision: 0 });
  error.value = '';
  editing.value = 'link';
}
function openGroup(row?: Mapping) {
  Object.assign(group, row ?? { group: '', role_id: '', priority: 100, enabled: true, revision: 0 });
  error.value = '';
  editing.value = 'group';
}
async function save() {
  let result: { ok: boolean } | undefined;
  if (editing.value === 'link') {
    result = await write({
      path: '/governance/oidc/links',
      body: {
        user_id: link.user_id,
        subject: link.subject.trim(),
        enabled: link.enabled,
        expected_revision: link.revision,
      },
    });
  } else if (editing.value === 'group') {
    result = await write({
      path: '/governance/oidc/groups',
      body: {
        group: group.group.trim(),
        role_id: group.role_id,
        priority: group.priority,
        enabled: group.enabled,
        expected_revision: group.revision,
      },
    });
  }
  if (result) editing.value = undefined;
}
watch(
  () => [session.current.value?.tenant_id, session.current.value?.id].join('/'),
  () => {
    editing.value = undefined;
  },
);
</script>

<template>
  <StatePanel :loading="pending && !data" :error="editing ? '' : error" @retry="refresh">
    <section v-if="data" class="panel">
      <div class="panel-header"><h2>统一登录</h2></div>
      <div class="panel-body">
        <p v-if="data.federation.issuer">
          <span class="technical">{{ data.federation.issuer }}</span>
        </p>
        <p v-else>当前租户未配置身份提供方。请联系部署管理员。</p>
      </div>
    </section>
    <section v-if="data" class="panel table-panel">
      <div class="table-toolbar">
        <div class="heading-with-help">
          <h2>账号绑定</h2>
          <PageHelp title="账号绑定"
            ><p>外部主体编号来自身份提供方。绑定后，该账号通过统一登录完成多因素认证。</p></PageHelp
          >
        </div>
        <a-button type="primary" :disabled="!data.federation.issuer" @click="openLink()">绑定账号</a-button>
      </div>
      <ListTable
        :columns="links"
        :data-source="data.federation.links ?? []"
        row-key="user_id"
        :pagination="tablePagination()"
        :scroll="{ x: 700 }"
      >
        <template #bodyCell="{ column, record }">
          <span v-if="column.key === 'user'">{{ label(users, record.user_id) }}</span>
          <StatusTag
            v-else-if="column.key === 'state'"
            :value="record.enabled ? '启用' : '停用'"
            :tone="record.enabled ? 'success' : 'neutral'"
          />
          <a-button
            v-else-if="column.key === 'action'"
            type="link"
            size="small"
            :disabled="!data.federation.issuer"
            @click="openLink(record)"
            >编辑</a-button
          >
        </template>
      </ListTable>
    </section>
    <section v-if="data" class="panel table-panel">
      <div class="table-toolbar">
        <div class="heading-with-help">
          <h2>外部组映射</h2>
          <PageHelp title="外部组映射"
            ><p>优先级数字越小越先匹配。相同优先级按组路径排序。映射变更后，相关用户重新登录刷新授权。</p></PageHelp
          >
        </div>
        <a-button type="primary" :disabled="!data.federation.issuer" @click="openGroup()">新增映射</a-button>
      </div>
      <ListTable
        :columns="groups"
        :data-source="data.federation.groups ?? []"
        row-key="group"
        :pagination="tablePagination()"
        :scroll="{ x: 665 }"
      >
        <template #bodyCell="{ column, record }">
          <span v-if="column.key === 'role'">{{ label(roles, record.role_id) }}</span>
          <StatusTag
            v-else-if="column.key === 'state'"
            :value="record.enabled ? '启用' : '停用'"
            :tone="record.enabled ? 'success' : 'neutral'"
          />
          <a-button
            v-else-if="column.key === 'action'"
            type="link"
            size="small"
            :disabled="!data.federation.issuer"
            @click="openGroup(record)"
            >编辑</a-button
          >
        </template>
      </ListTable>
    </section>
  </StatePanel>
  <AModal
    v-if="editing"
    open
    :title="editing === 'link' ? '设置账号绑定' : '设置外部组映射'"
    :confirm-loading="saving"
    :mask-closable="false"
    ok-text="保存"
    cancel-text="取消"
    @ok="save"
    @cancel="editing = undefined"
  >
    <a-alert v-if="error" :message="error" type="error" show-icon class="section-gap" />
    <a-form v-if="editing === 'link'" layout="vertical">
      <a-form-item label="本地账号" html-for="oidc-user"
        ><ASelect id="oidc-user" v-model:value="link.user_id" :disabled="!!link.revision" :options="users"
      /></a-form-item>
      <a-form-item label="外部主体编号" html-for="oidc-subject"
        ><a-input id="oidc-subject" v-model:value="link.subject" :maxlength="255"
      /></a-form-item>
      <a-form-item label="启用绑定" html-for="oidc-link-enabled"
        ><ASwitch id="oidc-link-enabled" v-model:checked="link.enabled"
      /></a-form-item>
    </a-form>
    <a-form v-else layout="vertical">
      <a-form-item label="外部组完整路径" html-for="oidc-group"
        ><a-input
          id="oidc-group"
          v-model:value="group.group"
          :disabled="!!group.revision"
          placeholder="/安全运营"
          :maxlength="256"
      /></a-form-item>
      <a-form-item label="角色" html-for="oidc-role"
        ><ASelect id="oidc-role" v-model:value="group.role_id" :options="roles"
      /></a-form-item>
      <a-form-item label="优先级" html-for="oidc-priority"
        ><AInputNumber id="oidc-priority" v-model:value="group.priority" :min="1" :max="1000" :precision="0"
      /></a-form-item>
      <a-form-item label="启用映射" html-for="oidc-group-enabled"
        ><ASwitch id="oidc-group-enabled" v-model:checked="group.enabled"
      /></a-form-item>
    </a-form>
  </AModal>
</template>
