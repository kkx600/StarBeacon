<script setup lang="ts">
import PageActions from '@starbeacon/shared/components/PageActions.vue';
import { computed, ref, shallowRef, watch } from 'vue';
import { Checkbox as ACheckbox, Modal as AModal, Select as ASelect, Switch as ASwitch } from 'ant-design-vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { tablePagination } from '@starbeacon/shared/pagination.ts';
import { session } from '../../session';
import { capabilityNames, readDirectory, useGovernance, type Member, type Role } from './governance';

const ACheckboxGroup = ACheckbox.Group;
const { data, pending, saving, error, refresh, write } = useGovernance(readDirectory);
const editor = shallowRef<Role>();
const member = shallowRef<Member>();
const chosen = ref('');
const selection = computed(() =>
  (data.value?.roles ?? []).filter(r => r.enabled).map(r => ({ value: r.id, label: r.name })),
);
const labels = new Map<string, string>(Object.entries(capabilityNames));
const options = Object.entries(capabilityNames).map(([value, label]) => ({ value, label }));
const roleColumns = [
  { title: '角色编号', dataIndex: 'id', width: 158, className: 'technical', ellipsis: true },
  { title: '角色名称', dataIndex: 'name', width: 130 },
  { title: '资产组', dataIndex: 'asset_group_id', width: 125, ellipsis: true },
  { title: '权限', key: 'permissions', width: 275, ellipsis: true },
  { title: '状态', key: 'state', width: 80 },
  { title: '操作', key: 'actions', width: 80, fixed: 'right' as const },
];
const memberColumns = [
  { title: '用户编号', dataIndex: 'id', width: 165, className: 'technical', ellipsis: true },
  { title: '账号', dataIndex: 'username', width: 160, ellipsis: true },
  { title: '角色', key: 'role', width: 160 },
  { title: '授权来源', key: 'source', width: 116 },
  { title: '操作', key: 'actions', width: 110, fixed: 'right' as const },
];

function openRole(row?: Role) {
  editor.value = row
    ? { ...row, permissions: [...row.permissions] }
    : {
        id: 'role_' + crypto.randomUUID().replaceAll('-', ''),
        name: '',
        enabled: true,
        builtin: false,
        revision: 0,
        permissions: [],
      };
  error.value = '';
}
function patch(patch: Partial<Role>) {
  if (editor.value) editor.value = { ...editor.value, ...patch };
}
async function saveRole() {
  const row = editor.value;
  if (!row) return;
  const result = await write<Role>({
    path: '/governance/roles',
    body: {
      id: row.id,
      name: row.name.trim(),
      enabled: row.enabled,
      expected_revision: row.revision,
      permissions: row.permissions,
      asset_group_id: row.asset_group_id?.trim() ?? '',
    },
  });
  if (result) editor.value = undefined;
}
function openAssignment(row: Member) {
  member.value = row;
  chosen.value = row.role_id;
  error.value = '';
}
async function assign() {
  if (!member.value || !chosen.value) return;
  const result = await write<{ ok: boolean }>({
    path: '/governance/role-assignments',
    body: { user_id: member.value.id, role_id: chosen.value, expected_revision: member.value.revision },
  });
  if (result) member.value = undefined;
}
watch(
  () => [session.current.value?.tenant_id, session.current.value?.id].join('/'),
  () => {
    editor.value = undefined;
    member.value = undefined;
  },
);
const displayPermissions = (row: Role) =>
  row.builtin && row.id === 'admin' ? '全部租户权限' : row.permissions.map(key => labels.get(key) ?? key).join('、');
</script>

<template>
  <section class="panel table-panel">
    <PageActions><a-button type="primary" @click="openRole()">创建角色</a-button></PageActions>
    <div class="table-toolbar"><h2>角色</h2></div>
    <StatePanel :loading="pending" :error="editor || member ? '' : error" @retry="refresh">
      <ListTable
        :columns="roleColumns"
        :data-source="data?.roles ?? []"
        :scroll="{ x: 850 }"
        :pagination="tablePagination()"
      >
        <template #bodyCell="{ column, record }">
          <span v-if="column.key === 'permissions'" :title="displayPermissions(record)">{{
            displayPermissions(record)
          }}</span>
          <StatusTag
            v-else-if="column.key === 'state'"
            :value="record.enabled ? '启用' : '停用'"
            :tone="record.enabled ? 'success' : 'neutral'"
          />
          <a-button
            v-else-if="column.key === 'actions' && !record.builtin"
            type="link"
            size="small"
            @click="openRole(record)"
            >编辑</a-button
          >
        </template>
      </ListTable>
    </StatePanel>
  </section>
  <section v-if="data" class="panel table-panel">
    <div class="table-toolbar"><h2>成员角色</h2></div>
    <ListTable
      :columns="memberColumns"
      :data-source="data.members"
      :scroll="{ x: 725 }"
      :pagination="tablePagination()"
    >
      <template #bodyCell="{ column, record }">
        <span v-if="column.key === 'role'">{{
          data.roles.find(role => role.id === record.role_id)?.name ?? '无数据'
        }}</span>
        <span v-else-if="column.key === 'source'">{{ record.federated ? '外部组' : '本地分配' }}</span>
        <a-button
          v-else-if="column.key === 'actions' && !record.federated && record.id !== session.current.value?.id"
          type="link"
          size="small"
          @click="openAssignment(record)"
          >分配角色</a-button
        >
      </template>
    </ListTable>
  </section>
  <AModal
    v-if="editor"
    open
    :title="editor.revision ? '编辑角色' : '创建角色'"
    :confirm-loading="saving"
    :mask-closable="false"
    ok-text="保存"
    cancel-text="取消"
    @ok="saveRole"
    @cancel="editor = undefined"
  >
    <a-alert v-if="error" :message="error" type="error" show-icon class="section-gap" />
    <a-form layout="vertical">
      <a-form-item label="角色名称" html-for="role-name" required>
        <a-input
          id="role-name"
          :value="editor.name"
          :maxlength="64"
          @update:value="(value: string) => patch({ name: value })"
        />
      </a-form-item>
      <a-form-item label="静态资产组编号" html-for="role-group">
        <a-input
          id="role-group"
          :value="editor.asset_group_id"
          :maxlength="64"
          placeholder="留空时使用租户范围"
          @update:value="(value: string) => patch({ asset_group_id: value })"
        />
      </a-form-item>
      <a-form-item label="权限" required>
        <ACheckboxGroup
          class="role-permissions"
          :value="editor.permissions"
          :options="options"
          @update:value="value => patch({ permissions: value.map(String) })"
        />
      </a-form-item>
      <a-form-item label="启用角色" html-for="role-enabled">
        <ASwitch
          id="role-enabled"
          :checked="editor.enabled"
          @update:checked="value => patch({ enabled: value === true })"
        />
      </a-form-item>
    </a-form>
  </AModal>
  <AModal
    v-if="member"
    open
    title="分配角色"
    :confirm-loading="saving"
    :mask-closable="false"
    ok-text="保存"
    cancel-text="取消"
    @ok="assign"
    @cancel="member = undefined"
  >
    <a-alert v-if="error" :message="error" type="error" show-icon class="section-gap" />
    <a-form layout="vertical">
      <p>{{ member.username }}</p>
      <a-form-item label="角色" html-for="assignment-role" required
        ><ASelect id="assignment-role" v-model:value="chosen" :options="selection"
      /></a-form-item>
    </a-form>
  </AModal>
</template>
<style scoped>
.role-permissions {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: var(--related-gap);
}
</style>
