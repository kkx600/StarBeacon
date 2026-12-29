<script setup lang="ts">
import RefreshControl from '@starbeacon/shared/components/RefreshControl.vue';
import { usePageTitle } from '@starbeacon/shared/utils/usePageTitle.ts';
const pageTitle = usePageTitle('探针管理');
import { useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import { computed, reactive, ref, shallowRef, watch } from 'vue';
import { RouterLink } from 'vue-router';
import { Select as ASelect } from 'ant-design-vue';
import type { Sensor } from '@starbeacon/shared/types.ts';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import ListFilters from '@starbeacon/shared/components/ListFilters.vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import SensorTable from './SensorTable.vue';
import CaptureStatusTable from './CaptureStatusTable.vue';
import SensorDetail from './SensorDetail.vue';
import ProbeLifecycleDialog from './ProbeLifecycleDialog.vue';
import CaptureDialog from './CaptureDialog.vue';
import ResponseDialog from './ResponseDialog.vue';
import TaskWorkspace from './TaskWorkspace.vue';
import ProbePKIWorkspace from './ProbePKIWorkspace.vue';
import QualityEventsWorkspace from './QualityEventsWorkspace.vue';
import GroupTable from './GroupTable.vue';
import ProtocolCoverage from './ProtocolCoverage.vue';
import ManagementForm from './ManagementForm.vue';
import { useSensors } from './useSensors';
import { useSensorGroups } from './useSensorGroups';
import { useSensorMutation } from './useSensorMutation';
import type { ManagementInput, ManagementTarget, SensorGroup } from './management';
import WorkspaceTabs from '@starbeacon/shared/components/WorkspaceTabs.vue';
import { useWorkspaceView } from '@starbeacon/shared/utils/useWorkspaceView.ts';
import { session } from '../../session';
const message = useFeedback();
const admin = computed(() => session.current.value?.role === 'admin');
const { view, change: changeView } = useWorkspaceView(
  admin.value
    ? ['devices', 'groups', 'quality', 'protocols', 'tasks', 'identity']
    : ['devices', 'groups', 'quality', 'protocols'],
);
const views = computed(() => [
  { key: 'devices', label: '探针列表' },
  { key: 'groups', label: '探针分组' },
  { key: 'quality', label: '采集状态' },
  { key: 'protocols', label: '协议能力' },
  ...(admin.value
    ? [
        { key: 'identity', label: '注册与证书' },
        { key: 'tasks', label: '任务记录' },
      ]
    : []),
]);
const sensors = useSensors(),
  groups = useSensorGroups(),
  mutation = useSensorMutation();
const tasksWorkspace = ref<InstanceType<typeof TaskWorkspace> | null>(null),
  qualityWorkspace = ref<InstanceType<typeof QualityEventsWorkspace> | null>(null),
  coverageWorkspace = ref<InstanceType<typeof ProtocolCoverage> | null>(null);
const { items, pending, error, saving, cursors, nextCursor, pageSize } = sensors;
const {
  page: groupPage,
  pending: groupPending,
  error: groupError,
  cursors: groupCursors,
  pageSize: groupPageSize,
  choices,
  choicesPending,
  choicesError,
} = groups;
const { busy, unconfirmed, error: actionError } = mutation;
const selected = shallowRef<Sensor | null>(null),
  captureSensor = shallowRef<Sensor | null>(null),
  editing = shallowRef<ManagementTarget | null>(null),
  formOpen = shallowRef(false),
  draft = shallowRef<ManagementInput | undefined>();
const responseSensor = shallowRef<Sensor | null>(null);
const lifecycleSensor = shallowRef<Sensor | null>(null);
const certificateSensor = shallowRef('');
function showCertificates(sensor: Sensor) {
  selected.value = null;
  certificateSensor.value = sensor.id;
  changeView('identity');
}
const filters = reactive({ keyword: '', groupID: '', status: '' }),
  groupFilters = reactive({ keyword: '', active: '' }),
  selectedGroupName = shallowRef('');
const locked = computed(() => busy.value || unconfirmed.value);
const filterGroups = computed(() => [
  { value: '', label: '全部分组' },
  { value: 'ungrouped', label: '未分组' },
  ...choices.value.map(g => ({ value: g.id, label: g.name })),
  ...(filters.groupID && filters.groupID !== 'ungrouped' && !choices.value.some(g => g.id === filters.groupID)
    ? [{ value: filters.groupID, label: selectedGroupName.value || '所选分组' }]
    : []),
]);
function configure(sensor: Sensor) {
  selected.value = null;
  captureSensor.value = sensor;
}
async function change(sensor: Sensor) {
  try {
    if (await sensors.toggle(sensor)) message.success('探针状态保存成功');
  } catch (e) {
    message.error(e instanceof Error ? e.message : '保存失败');
  }
}
function edit(target: ManagementTarget) {
  if (locked.value) return;
  selected.value = null;
  mutation.clearError();
  editing.value = target;
  draft.value = undefined;
  formOpen.value = true;
}
function restoreAttempt() {
  const frozen = mutation.pendingInput();
  if (!frozen || !editing.value) return;
  draft.value = frozen.input;
  formOpen.value = true;
}
function members(group: SensorGroup) {
  selectedGroupName.value = group.name;
  filters.groupID = group.id;
  filters.keyword = '';
  filters.status = '';
  sensors.search('', group.id, '');
  changeView('devices');
}
async function saved(value: unknown) {
  if (!value) return;
  formOpen.value = false;
  editing.value = null;
  draft.value = undefined;
  message.success('探针管理操作已确认');
  await Promise.all([sensors.refresh(), groups.refresh(), groups.loadChoices()]);
}
async function save(kind: 'group' | 'metadata', id: string, input: ManagementInput) {
  await saved(await mutation.save(kind, id, input));
}
async function confirm() {
  await saved(await mutation.confirm());
}
function refresh() {
  if (view.value === 'protocols') {
    void coverageWorkspace.value?.refresh();
    return;
  }
  if (view.value === 'tasks') {
    tasksWorkspace.value?.refresh();
    return;
  }
  if (view.value === 'groups') {
    void groups.refresh();
    void groups.loadChoices();
  } else {
    void sensors.refresh();
    void qualityWorkspace.value?.refresh();
  }
}
function reset() {
  filters.keyword = '';
  filters.groupID = '';
  filters.status = '';
  selectedGroupName.value = '';
  sensors.search('', '', '');
}
watch(
  () => [session.current.value?.tenant_id, session.current.value?.id].join('/'),
  () => {
    editing.value = null;
    selected.value = null;
    captureSensor.value = null;
    responseSensor.value = null;
    lifecycleSensor.value = null;
    formOpen.value = false;
    draft.value = undefined;
    reset();
    groupFilters.keyword = '';
    groupFilters.active = '';
  },
);
watch(admin, value => {
  if (!value && ['identity', 'tasks'].includes(view.value)) changeView('devices');
});
</script>
<template>
  <WorkspaceTabs :active="view" :items="views" label="探针管理功能" @change="changeView" />
  <PageHeader
    :title="pageTitle"
    :description="
      view === 'quality'
        ? '查看各探针的镜像流量、丢包和检测覆盖，核对持续存在的限制。'
        : view === 'protocols'
          ? '对照各探针能识别和记录哪些协议，找出配置不一致的站点。'
          : '查看连接与健康状态，维护当前租户的探针分组与部署信息。'
    "
  >
    <RouterLink
      v-if="view === 'devices' && admin"
      class="record-link"
      :to="{ path: '/system/settings', query: { section: 'sensor-health' } }"
      >探针健康设置</RouterLink
    >
    <RefreshControl
      v-if="view !== 'identity' && view !== 'tasks'"
      :loading="view === 'groups' ? groupPending : pending"
      @refresh="refresh"
    /><a-button v-if="unconfirmed" type="primary" @click="restoreAttempt">核对原提交</a-button
    ><a-button
      v-else-if="view === 'groups' && admin"
      type="primary"
      :disabled="busy"
      @click="edit({ kind: 'group', record: null })"
      >创建分组</a-button
    >
  </PageHeader>
  <a-alert v-if="actionError && !formOpen" type="error" :message="actionError" show-icon class="section-gap" />
  <template v-if="view === 'devices'">
    <a-form
      :model="filters"
      layout="horizontal"
      @finish="sensors.search(filters.keyword, filters.groupID, filters.status)"
    >
      <ListFilters label="探针筛选" :columns="4">
        <a-form-item label="关键词" html-for="sensor-list-keyword"
          ><a-input
            id="sensor-list-keyword"
            v-model:value="filters.keyword"
            aria-label="探针关键词"
            :maxlength="128"
            placeholder="名称、标识或站点"
        /></a-form-item>
        <a-form-item label="探针分组" html-for="sensor-list-group"
          ><a-select
            id="sensor-list-group"
            v-model:value="filters.groupID"
            aria-label="筛选探针分组"
            :options="filterGroups"
            :loading="choicesPending"
            show-search
            option-filter-prop="label"
        /></a-form-item>
        <a-form-item label="连接状态" html-for="sensor-list-status"
          ><a-select
            id="sensor-list-status"
            v-model:value="filters.status"
            aria-label="筛选探针状态"
            :options="[
              { value: '', label: '全部状态' },
              { value: 'online', label: '在线' },
              { value: 'offline', label: '离线' },
              { value: 'disabled', label: '停用' },
            ]"
        /></a-form-item>
        <template #actions>
          <a-button type="primary" html-type="submit" :loading="pending">查询</a-button>
          <a-button :disabled="pending" @click="reset">重置</a-button>
        </template>
      </ListFilters>
    </a-form>
    <a-alert v-if="choicesError" type="warning" show-icon :message="choicesError" class="section-gap"
      ><template #action
        ><a-button size="small" :loading="choicesPending" @click="groups.loadChoices">刷新分组</a-button></template
      ></a-alert
    >
    <section class="panel table-panel">
      <StatePanel
        :loading="pending"
        :error="error"
        :empty="!items.length"
        description="当前条件下没有探针。请调整筛选条件，或完成采集器身份登记后连接平台。"
        @retry="sensors.refresh"
        ><SensorTable
          :items="items"
          :admin="admin"
          :saving="saving || locked"
          @view="selected = $event"
          @toggle="change"
          @edit="edit({ kind: 'metadata', record: $event })"
      /></StatePanel>
      <ListPager
        mode="cursor"
        :page="cursors.length"
        :page-size="pageSize"
        :count="pending || error ? undefined : items.length"
        :has-previous="cursors.length > 1"
        :has-next="!error && !!nextCursor"
        :disabled="pending"
        @previous="sensors.previous"
        @next="sensors.next"
        @update:page-size="sensors.changePageSize"
      />
    </section>
  </template>
  <template v-else-if="view === 'groups'">
    <a-form
      :model="groupFilters"
      layout="horizontal"
      @finish="groups.search(groupFilters.keyword, groupFilters.active)"
    >
      <ListFilters label="探针分组筛选" :columns="3">
        <a-form-item label="分组名称" html-for="sensor-group-keyword"
          ><a-input
            id="sensor-group-keyword"
            v-model:value="groupFilters.keyword"
            aria-label="分组关键词"
            :maxlength="128" /></a-form-item
        ><a-form-item label="分组状态" html-for="sensor-group-status"
          ><a-select
            id="sensor-group-status"
            v-model:value="groupFilters.active"
            aria-label="筛选分组状态"
            :options="[
              { value: '', label: '全部状态' },
              { value: 'true', label: '启用' },
              { value: 'false', label: '停用' },
            ]"
        /></a-form-item>
        <template #actions>
          <a-button type="primary" html-type="submit" :loading="groupPending">查询</a-button
          ><a-button
            :disabled="groupPending"
            @click="
              groupFilters.keyword = '';
              groupFilters.active = '';
              groups.search('', '');
            "
            >重置</a-button
          >
        </template>
      </ListFilters>
    </a-form>
    <section class="panel table-panel">
      <StatePanel
        :loading="groupPending"
        :error="groupError"
        :empty="!groupPage.items.length"
        description="没有找到分组。创建分组后，可以把探针归到对应站点。"
        @retry="groups.refresh"
        ><GroupTable
          :items="groupPage.items"
          :admin="admin"
          :locked="locked"
          @edit="edit({ kind: 'group', record: $event })"
          @members="members"
      /></StatePanel>
      <ListPager
        mode="cursor"
        :page="groupCursors.length"
        :page-size="groupPageSize"
        :count="groupPending || groupError ? undefined : groupPage.items.length"
        :has-previous="groupCursors.length > 1"
        :has-next="!groupError && !!groupPage.next_cursor"
        :disabled="groupPending"
        @previous="groups.previous"
        @next="groups.next"
        @update:page-size="groups.changePageSize"
      />
    </section>
  </template>
  <ProbePKIWorkspace v-else-if="view === 'identity' && admin" :sensor-id="certificateSensor" />
  <template v-else-if="view === 'quality'">
    <section class="panel table-panel section-gap">
      <div class="table-toolbar">
        <h2>各探针采集状态</h2>
      </div>
      <StatePanel
        :loading="pending"
        :error="error"
        :empty="!items.length"
        description="还没有接入探针。完成采集器身份登记并连接平台后，这里显示采集状态。"
        @retry="sensors.refresh"
        ><CaptureStatusTable :items="items" @view="selected = $event"
      /></StatePanel>
      <ListPager
        v-if="cursors.length > 1 || nextCursor"
        mode="cursor"
        :page="cursors.length"
        :page-size="pageSize"
        :count="pending || error ? undefined : items.length"
        :has-previous="cursors.length > 1"
        :has-next="!error && !!nextCursor"
        :disabled="pending"
        @previous="sensors.previous"
        @next="sensors.next"
        @update:page-size="sensors.changePageSize"
      />
    </section>
    <QualityEventsWorkspace ref="qualityWorkspace" />
  </template>
  <ProtocolCoverage v-else-if="view === 'protocols'" ref="coverageWorkspace" :groups="filterGroups" />
  <TaskWorkspace v-else ref="tasksWorkspace" />
  <SensorDetail
    :sensor="selected"
    @close="selected = null"
    @submitted="
      selected = null;
      changeView('tasks');
    "
    @configure="configure"
    @respond="
      selected = null;
      responseSensor = $event;
    "
    @certificates="showCertificates"
    @lifecycle="
      selected = null;
      lifecycleSensor = $event;
    "
  />
  <ProbeLifecycleDialog
    v-if="admin && lifecycleSensor"
    :sensor="lifecycleSensor"
    @close="lifecycleSensor = null"
    @changed="sensors.refresh"
  />
  <CaptureDialog
    :sensor="captureSensor"
    @close="captureSensor = null"
    @submitted="
      captureSensor = null;
      changeView('tasks');
    "
  />
  <ResponseDialog
    :sensor="responseSensor"
    @close="responseSensor = null"
    @submitted="
      responseSensor = null;
      changeView('tasks');
    "
  />
  <ManagementForm
    v-if="formOpen && editing"
    :key="(draft ? 'frozen_' : '') + editing.kind + (editing.record?.id ?? 'create')"
    :target="editing"
    :draft="draft"
    :groups="choices"
    :groups-pending="choicesPending"
    :groups-error="choicesError"
    :busy="busy"
    :unconfirmed="unconfirmed"
    :error="actionError"
    @save="save"
    @confirm="confirm"
    @close="formOpen = false"
    @reload-groups="groups.loadChoices"
  />
</template>
