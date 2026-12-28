<script setup lang="ts">
import { statusTerms } from '../../../web/packages/shared/src/terms.ts';
import ListFilters from '../../../web/packages/shared/src/components/ListFilters.vue';
import ListTable from '../../../web/packages/shared/src/components/ListTable.vue';
import HelpNote from '../components/HelpNote.vue';
import { tablePagination } from '../../../web/packages/shared/src/pagination';
import { computed, ref, watch, shallowRef } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { collectorPages } from '../data/collector';
import {
  collectorPreviewScreen,
  collectorPreviewWorkspace,
  collectorPrototypeScreens,
  collectorTargetTabs,
  collectorPreviewDestination,
} from '../data/collectorNavigation';
import CollectorCapabilityPreview from '../components/CollectorCapabilityPreview.vue';
import type { CollectorAction, CollectorInterface, CollectorTask } from '../data/collector';
import { useCollector } from '../composables/useCollector';
import { usePreview } from '../composables/usePreview';
import PageHeader from '../../../web/packages/shared/src/components/PageHeader.vue';
import { helpEntries } from '../composables/pageHelp';
import MetricBar from '../../../web/packages/shared/src/components/MetricBar.vue';
import StatePanel from '../../../web/packages/shared/src/components/StatePanel.vue';
import StatusTag from '../../../web/packages/shared/src/components/StatusTag.vue';
import { statusTone } from '../../../web/packages/shared/src/statusTones';
import { taskTones } from '../data/statuses';
import ReplayPreview from '../components/ReplayPreview.vue';
import TableWorkspace from '../components/TableWorkspace.vue';
import { pageById } from '../data/catalog';
import { formatQuantity } from '../../../web/packages/shared/src/utils/format';
import CollectorForm from '../components/CollectorForm.vue';
import SyslogPreview from '../components/SyslogPreview.vue';
import CollectorResponsesPreview from '../components/CollectorResponsesPreview.vue';
import ProtocolCapabilitiesDialog from '../../../web/packages/shared/src/components/ProtocolCapabilitiesDialog.vue';
import ProbeIdentitySummary from '../../../web/packages/shared/src/components/ProbeIdentitySummary.vue';
import { protocolObservation } from '../data/protocols';
import DetectionQualityPreview from '../components/DetectionQualityPreview.vue';
import EngineHealthSummary from '../../../web/packages/shared/src/components/EngineHealthSummary.vue';
import { engineHealthExample } from '../data/engineHealth';
const route = useRoute();
const router = useRouter();
const { state, setState } = usePreview();
const { state: collector, device } = useCollector();
const delivered = computed(() => collectorPreviewScreen(route.path, String(route.params.id ?? ''), route.query));
const page = computed(() =>
  collectorPages.find(item => item.id === (route.meta.collectorPage ?? delivered.value?.page ?? route.params.id)),
);
const workspace = computed(() => collectorPreviewWorkspace(page.value?.id ?? '', delivered.value));
const tabs = computed(() => [
  ...collectorPrototypeScreens
    .filter(item => item.workspace === workspace.value)
    .map(item => ({ key: item.view, title: item.title, path: item.path, view: undefined as string | undefined })),
  ...collectorTargetTabs.filter(item => item.workspace === workspace.value),
]);
const activeTab = computed(() => delivered.value?.view ?? `${page.value?.id}-${localTab.value}`);
const detailOpen = ref(false);
const actionOpen = ref(false);
const selected = ref<CollectorInterface | CollectorTask>();
const action = ref<CollectorAction>('network');
const localTab = ref('interfaces');
const keyword = ref('');
const statusFilter = ref('全部状态');
const interfaceTones = { 链路正常: statusTerms.正常, 链路断开: statusTerms.离线, 本机回环: 'neutral' } as const;
const serviceTones = { 运行中: statusTerms.运行中, 未授权: 'neutral' } as const;
const archivePage = { ...pageById.get('packet-archives')!, readOnly: true, primary: '刷新归档' };
const pageTabs: Record<string, string[]> = {
  network: ['interfaces', 'capture', 'archives', 'replay-samples', 'replay-tasks', 'responses', 'syslog'],
  updates: ['rules', 'system'],
  maintenance: ['services', 'audits'],
};
watch(
  () => [page.value?.id, route.query.view, delivered.value?.view],
  () => {
    const current = delivered.value?.view;
    if (current) {
      localTab.value = current === 'samples' ? 'replay-samples' : current === 'tasks' ? 'replay-tasks' : current;
      return;
    }
    const allowed = pageTabs[page.value?.id ?? ''] ?? ['interfaces'];
    const value = route.query.view;
    localTab.value = typeof value === 'string' && allowed.includes(value) ? value : allowed[0]!;
  },
  { immediate: true },
);
function changeTab(value: string | number) {
  const key =
    String(value) === 'replay-samples' ? 'samples' : String(value) === 'replay-tasks' ? 'tasks' : String(value);
  const target = tabs.value.find(item => item.key === key);
  if (!target) return;
  const destination = collectorPreviewDestination(target.path, route.query, route.hash);
  void router.push({ ...destination, query: { ...destination.query, view: target.view } });
}
const protocolsOpen = ref(false);
const qualityOpen = shallowRef(false);
const protocolExample = protocolObservation();
const identityExample = {
  mode: 'managed' as const,
  sensor_id: 'probe_office_01',
  registration_id: 'reg_office_example',
  fingerprint_sha256: '34a890f1698b34dd865b8afea927fca870f8d7d9f71550affd7f6d3809573d99',
  not_before: '2026-10-17T06:00:00Z',
  renew_after: '2026-10-17T22:00:00Z',
  not_after: '2026-10-18T06:00:00Z',
};
const protocolReport = computed(() =>
  state.value === 'empty'
    ? undefined
    : state.value === 'error' || state.value === 'loading'
      ? {
          schema_version: 1,
          state: state.value === 'loading' ? 'pending' : 'unavailable',
          source: 'unavailable',
          capture_active: false,
          observed_at: protocolExample.observed_at,
          error_code: state.value === 'loading' ? 'inspection_pending' : 'native_protocol_inventory_unavailable',
          protocols: [],
          limits: [],
        }
      : protocolExample,
);
const serviceId = ref('suricata');
const defaultActions: Record<string, CollectorAction> = {
  overview: 'service',
  network: 'network',
  connection: 'connection',
  updates: 'rule-sync',
  maintenance: 'maintenance',
};
const primaryAction = computed<CollectorAction>(() =>
  page.value?.id === 'updates' && localTab.value === 'system'
    ? 'upgrade'
    : (defaultActions[page.value?.id ?? 'overview'] ?? 'service'),
);
const primaryLabel = computed(() => (primaryAction.value === 'upgrade' ? '创建升级申请' : (page.value?.primary ?? '')));
const nicColumns = [
  { title: '网卡名称', key: 'identity', width: 140, className: 'mono' },
  { title: 'MAC 地址', dataIndex: 'mac', width: 160, ellipsis: true, className: 'mono' },
  { title: '用途', dataIndex: 'role', width: 100 },
  { title: '链路状态', key: 'status', width: 130 },
  { title: 'IP 地址', key: 'address', width: 210, ellipsis: true, className: 'mono' },
  { title: '速率 / MTU', key: 'speed', width: 158 },
  { title: '观测流量', dataIndex: 'rx', width: 140 },
  { title: '操作', key: 'action', width: 80, fixed: 'right' as const },
];
const taskColumns = [
  { title: '任务编号', dataIndex: 'id', width: 152, ellipsis: true, className: 'mono' },
  { title: '任务', key: 'identity', width: 175 },
  { title: '来源', dataIndex: 'source', width: 165 },
  { title: '目标 / 对象', dataIndex: 'target', width: 220 },
  { title: '状态', key: 'status', width: 180 },
  { title: '创建时间', dataIndex: 'time', width: 170 },
  { title: '操作', key: 'action', width: 80, fixed: 'right' as const },
];
const servicesColumns = [
  { title: '服务', dataIndex: 'name', width: 190 },
  { title: '版本', dataIndex: 'version', width: 160 },
  { title: '状态', key: 'status', width: 130 },
  { title: '职责', dataIndex: 'description', width: 350 },
  { title: '操作', key: 'action', width: 85 },
];
const auditColumns = [
  { title: '记录编号', dataIndex: 'id', width: 145, ellipsis: true, className: 'mono' },
  { title: '时间', dataIndex: 'time', width: 170 },
  { title: '操作者', dataIndex: 'actor', width: 195 },
  { title: '操作', dataIndex: 'action', width: 185 },
  { title: '对象', dataIndex: 'object', width: 210 },
  { title: '结果', dataIndex: 'result', width: 245 },
];
const interfaces = computed(() =>
  collector.interfaces.filter(
    item =>
      `${item.name} ${item.mac} ${item.ipv4} ${item.role}`.includes(keyword.value.trim()) &&
      (statusFilter.value === '全部状态' || item.status === statusFilter.value),
  ),
);
const tasks = computed(() =>
  collector.tasks.filter(
    item =>
      `${item.name} ${item.id} ${item.target} ${item.source}`.includes(keyword.value.trim()) &&
      (statusFilter.value === '全部状态' || item.status === statusFilter.value),
  ),
);
const hasFilters = computed(() => !!keyword.value.trim() || statusFilter.value !== '全部状态');
const selectedNic = computed(() => (selected.value && 'mac' in selected.value ? selected.value : undefined));
const selectedTask = computed(() => (selected.value && 'steps' in selected.value ? selected.value : undefined));
const metrics = computed(() => [
  { label: 'CPU 使用率', value: '22', suffix: '%' },
  { label: '内存使用率', value: '35', suffix: '%', note: '共 16 GiB' },
  { label: '磁盘使用率', value: '48', suffix: '%', note: '可分配 300 GiB' },
  { label: '镜像流量', value: '482', suffix: 'Mbit/s', note: 'eth0 · 丢包率 0.00%' },
]);
watch(
  () => [page.value?.id, state.value, localTab.value],
  () => {
    protocolsOpen.value = false;
    qualityOpen.value = false;
    detailOpen.value =
      !delivered.value &&
      state.value === 'detail' &&
      localTab.value !== 'archives' &&
      localTab.value !== 'responses' &&
      localTab.value !== 'syslog';
    actionOpen.value =
      !delivered.value &&
      state.value === 'action' &&
      localTab.value !== 'archives' &&
      localTab.value !== 'responses' &&
      localTab.value !== 'syslog';
    action.value = primaryAction.value;
    selected.value =
      page.value?.id === 'network'
        ? collector.interfaces[0]
        : page.value?.id === 'updates'
          ? collector.tasks[1]
          : undefined;
    keyword.value = '';
    statusFilter.value = '全部状态';
  },
  { immediate: true },
);
function openAction(value: CollectorAction, service = 'suricata') {
  action.value = value;
  serviceId.value = service;
  actionOpen.value = true;
}
function showDetail(item?: CollectorInterface | CollectorTask) {
  selected.value = item;
  detailOpen.value = true;
}
function closeDetail() {
  detailOpen.value = false;
  if (state.value === 'detail') setState('data');
}
function closeAction() {
  actionOpen.value = false;
  if (state.value === 'action') setState('data');
}
async function onRequested(task: CollectorTask) {
  actionOpen.value = false;
  if (state.value === 'action') await router.replace({ query: { ...route.query, state: 'data' } });
  selected.value = task;
  detailOpen.value = true;
}
function clearFilters() {
  keyword.value = '';
  statusFilter.value = '全部状态';
}
</script>
<template>
  <div v-if="page" class="page-surface" :data-page-id="`collector-${page.id}`" :data-page-state="state">
    <nav v-if="tabs.length > 1" class="workspace-views" aria-label="采集器工作区功能">
      <a-tabs :active-key="activeTab" @change="changeTab">
        <a-tab-pane v-for="tab in tabs" :key="tab.key" :tab="tab.title" />
      </a-tabs>
    </nav>
    <PageHeader
      :help-entries="helpEntries"
      :title="delivered?.title ?? page.title"
      :description="delivered?.description ?? page.description"
      ><a-button
        v-if="delivered && ['overview', 'interfaces', 'capture', 'responses', 'syslog'].includes(delivered.view)"
        @click="setState('data')"
        >刷新</a-button
      ><a-button v-if="delivered || page.id === 'network'" @click="qualityOpen = true">检测质量</a-button
      ><a-button v-if="delivered || page.id === 'network'" @click="protocolsOpen = true">协议能力</a-button
      ><a-button
        v-if="
          !delivered &&
          !localTab.startsWith('replay-') &&
          localTab !== 'archives' &&
          localTab !== 'responses' &&
          localTab !== 'syslog'
        "
        @click="showDetail()"
        >{{ page.id === 'network' ? '查看配置' : page.id === 'updates' ? '版本明细' : '查看详情' }}</a-button
      ><a-button
        v-if="
          !delivered &&
          !localTab.startsWith('replay-') &&
          localTab !== 'archives' &&
          localTab !== 'responses' &&
          localTab !== 'syslog'
        "
        type="primary"
        @click="openAction(primaryAction)"
        >{{ primaryLabel }}</a-button
      ></PageHeader
    >
    <div class="collector-context">
      <span
        ><b>{{ device.name }}</b> · {{ device.id }}</span
      ><span>{{ device.zone }} · 快照 {{ device.snapshot }}</span>
    </div>
    <HelpNote
      message="采集器合成示例"
      :description="
        delivered
          ? '此视图复用工程组件或对应工作区交互；观测和任务均为固定示例，不访问本机、主平台或真实设备。'
          : '此视图展示目标设计。当前工程已交付运行状态、网卡、采集目标、原包、Syslog、通信身份、重放、任务和联动设备核对；此处的管理网络、接入编辑、升级及维护动作不代表已经交付。'
      "
    />
    <CollectorCapabilityPreview
      v-if="delivered && ['overview', 'interfaces', 'capture', 'identity', 'tasks'].includes(delivered.view)"
      :view="delivered.view"
      :state="state"
      @state="setState"
    />
    <ReplayPreview
      v-else-if="localTab === 'replay-samples'"
      local
      embedded
      :tasks="false"
      :state="state"
      @state="setState"
      @view="changeTab"
    />
    <TableWorkspace
      v-else-if="page.id === 'network' && localTab === 'archives'"
      :page="archivePage"
      :state="state"
      embedded
      local-archives
      @state="setState"
    />
    <SyslogPreview
      v-else-if="page.id === 'network' && localTab === 'syslog'"
      local
      :state="state"
      @state="setState"
    /><CollectorResponsesPreview
      v-else-if="page.id === 'network' && localTab === 'responses'"
      :state="state"
      @state="setState"
    />
    <StatePanel
      v-else-if="state === 'loading' || state === 'error'"
      :loading="state === 'loading'"
      :error="state === 'error' && '本地管理服务未返回数据。当前配置与执行结果未知，请重试或检查管理服务。'"
      :title="state === 'error' ? '采集器数据暂时无法加载' : undefined"
      @retry="setState('data')"
    />
    <StatePanel
      v-else-if="state === 'empty'"
      empty
      :title="
        {
          overview: '尚未完成采集器初始化',
          network: '尚未配置采集网络',
          connection: '尚未注册主控平台',
          updates: '暂无同步或升级任务',
          maintenance: '暂无本地维护记录',
        }[page.id]
      "
      :description="
        {
          overview: '完成管理网络、镜像网卡和平台接入后，查看本机运行状态。',
          network: '选择管理口与镜像采集口，设置地址并校验配置。',
          connection: '配置主控平台地址和受信 CA，使用平台签发的注册密钥注册设备。',
          updates: '设备注册后可接收平台任务；离线环境可通过签名制品包执行升级。',
          maintenance: '时间、缓冲和服务维护操作会在此形成审计记录。',
        }[page.id]
      "
      :action="page.id === 'overview' ? '配置管理网络' : page.primary"
      @action="openAction(page.id === 'overview' ? 'network' : defaultActions[page.id]!)"
    />
    <template v-else>
      <template v-if="page.id === 'overview'">
        <MetricBar :items="metrics" />
        <p class="field-hint">以下原生进程与规则装载观测为合成示例，不代表真实设备资格。</p>
        <EngineHealthSummary :report="engineHealthExample(route.query.engine)" />
        <section class="panel collector-section">
          <div class="panel-heading">
            <h2>采集与上报链路</h2>
            <StatusTag value="在线" :tone="statusTerms.在线" />
          </div>
          <a-descriptions bordered :column="{ xs: 1, sm: 1, md: 2 }" size="small"
            ><a-descriptions-item label="采集模式">旁路镜像 · {{ collector.capture.backend }}</a-descriptions-item
            ><a-descriptions-item label="镜像采集口">{{ collector.capture.interfaces.join('、') }}</a-descriptions-item
            ><a-descriptions-item label="管理口"
              >{{ collector.network.interface }} · {{ collector.network.ipv4 }}</a-descriptions-item
            ><a-descriptions-item label="主控平台"
              >{{ collector.connection.host }}:{{ collector.connection.port }}</a-descriptions-item
            ><a-descriptions-item label="引擎 / 规则"
              >{{ collector.engineActive }} / {{ collector.ruleActive }}</a-descriptions-item
            ><a-descriptions-item label="心跳 / 证书"
              >{{ collector.connection.heartbeat }} 秒 / {{ collector.certificate }}</a-descriptions-item
            ><a-descriptions-item label="事件 WAL">0 条待上传 · 已确认水位 demo-eve-094500</a-descriptions-item
            ><a-descriptions-item label="PCAP 归档">无上传积压（示例）· 对象留存 180 天</a-descriptions-item
            ><a-descriptions-item label="本机时钟"
              >误差 +3 ms（示例）· {{ collector.maintenance.timezone }}</a-descriptions-item
            ><a-descriptions-item label="联动权限">未授权本机执行设备写动作</a-descriptions-item></a-descriptions
          >
          <p class="field-hint">心跳、采集健康和数据持久确认是不同状态。当前为合成快照，不代表实时监控或性能验收。</p>
        </section>
        <section class="panel table-panel">
          <div class="table-toolbar">
            <h2>最近任务</h2>
            <router-link to="/collector/updates">查看同步与升级</router-link>
          </div>
          <ListTable
            :columns="taskColumns"
            :data-source="collector.tasks.slice(0, 4)"
            row-key="id"
            :pagination="false"
            :scroll="{ x: 1142 }"
            ><template #bodyCell="{ column, record }"
              ><button
                v-if="column.key === 'identity'"
                class="record-link"
                :title="record.name"
                @click="showDetail(record)"
              >
                {{ record.name }}</button
              ><StatusTag
                v-else-if="column.key === 'status'"
                :value="record.status"
                :tone="statusTone(taskTones, record.status)"
              /><a-button v-else-if="column.key === 'action'" type="link" size="small" @click="showDetail(record)"
                >查看</a-button
              ></template
            ></ListTable
          >
        </section>
      </template>
      <template v-else-if="page.id === 'network'">
        <template v-if="localTab === 'interfaces'">
          <section class="panel collector-section">
            <div class="panel-heading">
              <h2>平台通信身份</h2>
            </div>
            <ProbeIdentitySummary :identity="identityExample" :now="Date.parse('2026-10-17T06:30:00Z')" />
          </section>
          <section class="panel collector-config-strip">
            <div>
              <span>管理口</span><b>{{ collector.network.interface }} · {{ collector.network.ipv4 }}</b>
            </div>
            <div>
              <span>IPv4 网关</span><b>{{ collector.network.gateway }}</b>
            </div>
            <div>
              <span>DNS</span><b>{{ collector.network.dns }}</b>
            </div>
            <div>
              <span>变更确认窗口</span><b>{{ collector.network.rollbackSeconds }} 秒</b>
            </div>
          </section>
          <ListFilters label="网卡筛选" :columns="2">
            <label for="collector-preview-nic-keyword"
              ><span>网卡关键词</span
              ><a-input
                id="collector-preview-nic-keyword"
                v-model:value="keyword"
                aria-label="检索网卡"
                placeholder="网卡、MAC、IP 或用途"
                allow-clear /></label
            ><label for="collector-preview-nic-status"
              ><span>链路状态</span
              ><a-select
                id="collector-preview-nic-status"
                v-model:value="statusFilter"
                aria-label="网卡链路状态"
                :options="
                  ['全部状态', '链路正常', '链路断开', '本机回环'].map(value => ({ value, label: value }))
                " /></label
            ><template #actions><a-button @click="clearFilters">清除筛选</a-button></template>
          </ListFilters>
          <section class="panel table-panel">
            <div class="table-toolbar">
              <h2>
                本机网卡 <span class="muted">{{ interfaces.length }} 张</span>
              </h2>
              <a-button @click="openAction('capture')">选择镜像网卡</a-button>
            </div>
            <ListTable
              :columns="nicColumns"
              :data-source="interfaces"
              row-key="id"
              :pagination="tablePagination()"
              :scroll="{ x: 1118 }"
              ><template #bodyCell="{ column, record }"
                ><button
                  v-if="column.key === 'identity'"
                  class="record-link"
                  :title="record.name"
                  @click="showDetail(record)"
                >
                  {{ record.name }}</button
                ><StatusTag
                  v-else-if="column.key === 'status'"
                  :value="record.status"
                  :tone="statusTone(interfaceTones, record.status)"
                /><span v-else-if="column.key === 'address'" :title="`${record.ipv4} / ${record.ipv6}`"
                  >{{ record.ipv4 }} / {{ record.ipv6 }}</span
                ><template v-else-if="column.key === 'speed'"
                  >{{ formatQuantity(record.speed) }} / {{ record.mtu }}</template
                ><span v-else-if="column.dataIndex === 'rx'" class="tabular">{{ formatQuantity(record.rx) }}</span
                ><a-button v-else-if="column.key === 'action'" type="link" size="small" @click="showDetail(record)"
                  >查看</a-button
                ></template
              ><template #emptyText>
                <StatePanel
                  empty
                  :description="hasFilters ? '暂无符合条件的网卡' : '尚未发现可用网卡'"
                  :action="hasFilters ? '清除筛选' : undefined"
                  @action="clearFilters"
                /> </template
            ></ListTable>
          </section>
          <p class="collector-footnote">
            镜像口不配置业务 IP、网关或 DHCP。VLAN、Bond 和虚拟接口需按设备能力识别，当前样机仅提供物理网卡与回环接口。
          </p>
        </template>
        <section v-else class="panel collector-section">
          <div class="panel-heading">
            <h2>实际采集配置</h2>
            <a-button @click="openAction('capture')">编辑采集配置</a-button>
          </div>
          <a-descriptions bordered :column="{ xs: 1, sm: 1, md: 2 }" size="small"
            ><a-descriptions-item label="镜像采集口">{{ collector.capture.interfaces.join('、') }}</a-descriptions-item
            ><a-descriptions-item label="捕获后端 / 部署模式">AF_PACKET / 旁路</a-descriptions-item
            ><a-descriptions-item label="HOME_NET">{{ collector.capture.homeNet }}</a-descriptions-item
            ><a-descriptions-item label="BPF 过滤">{{ collector.capture.bpf || '不额外过滤' }}</a-descriptions-item
            ><a-descriptions-item label="捕获长度上限">{{ collector.capture.snaplen }} 字节</a-descriptions-item
            ><a-descriptions-item label="混杂模式">{{
              collector.capture.promisc ? '开启' : '关闭'
            }}</a-descriptions-item
            ><a-descriptions-item label="线程 / cluster-id"
              >每接口 {{ collector.capture.threads }} 线程 / 从
              {{ collector.capture.clusterBase }} 顺序分配</a-descriptions-item
            ><a-descriptions-item label="GRO / LRO（eth0）">关闭 / 关闭（示例回读）</a-descriptions-item
            ><a-descriptions-item label="TCP 重组深度">{{ collector.capture.streamMiB }} MiB</a-descriptions-item
            ><a-descriptions-item label="HTTP / 文件深度"
              >{{ collector.capture.httpMiB }} / {{ collector.capture.fileMiB }} MiB</a-descriptions-item
            ></a-descriptions
          ><HelpNote
            message="捕获长度与检测深度分别生效。深度限制、缺包和 TLS 密文会影响检测；保存完整原包不代表已检查全部明文。"
          />
          <p class="field-hint">
            BPF、网卡卸载、RSS 与 NUMA
            设置需由实际引擎和驱动校验。配置变化可能重启捕获进程，必须保留检测缺口与流量回读。
          </p>
        </section>
      </template>
      <template v-else-if="page.id === 'connection'">
        <section class="panel collector-section">
          <div class="panel-heading">
            <h2>主控平台连接</h2>
            <StatusTag value="在线" :tone="statusTerms.在线" />
          </div>
          <a-descriptions bordered :column="{ xs: 1, sm: 1, md: 2 }" size="small"
            ><a-descriptions-item label="上报地址"
              >{{ collector.connection.host }}:{{ collector.connection.port }}</a-descriptions-item
            ><a-descriptions-item label="TLS 服务名">{{ collector.connection.serverName }}</a-descriptions-item
            ><a-descriptions-item label="通信认证">双向 TLS · 强制校验服务端身份</a-descriptions-item
            ><a-descriptions-item label="受信 CA / 本机证书引用"
              >{{ collector.connection.caRef }} / {{ collector.connection.clientRef }}</a-descriptions-item
            ><a-descriptions-item label="设备身份">{{ device.id }} · {{ device.tenant }}</a-descriptions-item
            ><a-descriptions-item label="制品地址">{{ collector.connection.artifactUrl }}</a-descriptions-item
            ><a-descriptions-item label="心跳周期">{{ collector.connection.heartbeat }} 秒</a-descriptions-item
            ><a-descriptions-item label="批次 / 重试起始间隔"
              >{{ collector.connection.batch }} 条 / {{ collector.connection.retrySeconds }} 秒</a-descriptions-item
            ><a-descriptions-item label="事件上报确认">平台持久接收水位 demo-eve-094500（示例）</a-descriptions-item
            ><a-descriptions-item label="PCAP 上传"
              >签名授权上传 · 不保存对象管理员密钥</a-descriptions-item
            ></a-descriptions
          >
          <div class="collector-action-row">
            <a-button @click="openAction('enroll')">使用注册密钥</a-button
            ><a-button @click="showDetail()">查看证书</a-button
            ><a-button @click="openAction('certificate')">申请证书轮换</a-button>
          </div>
        </section>
        <section class="panel collector-section">
          <div class="panel-heading"><h2>注册与身份边界</h2></div>
          <p>
            注册密钥由主平台签发，绑定租户、站点、网络域与有效期，使用后换取本机设备证书。平台的设备记录不等于注册认证已经完成。
          </p>
          <p>
            当前设备已注册。重新注册或迁移前需要核对待上传事件、PCAP
            归属和活动响应动作；这些操作由主控平台授权，本地不能直接修改租户。
          </p>
          <p class="field-hint">
            注册密钥为仅写字段；证书私钥不回显、不导出，不进入任务摘要和日志。此原型不进行真实连接或认证。
          </p>
        </section>
      </template>
      <template v-else-if="page.id === 'updates'">
        <section class="panel collector-section">
          <div class="panel-heading">
            <h2>{{ localTab === 'rules' ? '规则版本' : '系统版本' }}</h2>
          </div>
          <a-descriptions bordered :column="{ xs: 1, sm: 1, md: 2 }" size="small"
            ><template v-if="localTab === 'rules'"
              ><a-descriptions-item label="平台目标规则包">{{ collector.ruleDesired }}</a-descriptions-item
              ><a-descriptions-item label="实际生效规则包">{{ collector.ruleActive }}</a-descriptions-item
              ><a-descriptions-item label="实际规则数 / 引擎"
                >12840 条 / {{ collector.engineActive }}</a-descriptions-item
              ><a-descriptions-item label="同步状态"
                ><StatusTag value="存在待同步版本" :tone="statusTerms.需关注" /></a-descriptions-item
              ><a-descriptions-item label="规则来源">平台签名制品 · 不允许本地覆盖已发布包</a-descriptions-item
              ><a-descriptions-item label="同步方式"
                >{{ collector.syncMode }} · 每 {{ collector.syncMinutes }} 分钟核对版本</a-descriptions-item
              ><a-descriptions-item label="自动重载"
                >{{ collector.autoApply ? '校验通过后允许' : '需人工申请' }} · 仍需回读实际版本</a-descriptions-item
              ></template
            ><template v-else
              ><a-descriptions-item label="实际 Agent">{{ collector.agentActive }}</a-descriptions-item
              ><a-descriptions-item label="平台目标 Agent">{{ collector.agentDesired }}</a-descriptions-item
              ><a-descriptions-item label="实际引擎">{{ collector.engineActive }}</a-descriptions-item
              ><a-descriptions-item label="操作系统 / 架构">Linux x86_64（示例）</a-descriptions-item
              ><a-descriptions-item label="系统升级范围">Agent、检测引擎、受支持系统镜像分别发布</a-descriptions-item
              ><a-descriptions-item label="升级前检查"
                >签名、兼容性、剩余空间、WAL 与撤销职责</a-descriptions-item
              ></template
            ></a-descriptions
          >
          <div class="collector-action-row">
            <a-button v-if="localTab === 'rules'" @click="openAction('sync-settings')">配置规则同步</a-button
            ><a-button v-if="localTab === 'rules'" @click="openAction('rollback')">申请规则回滚</a-button
            ><a-tooltip v-else title="当前样机没有登记系统回滚制品，需主平台提供已验证且兼容的前版本。"
              ><a-button disabled>申请系统回滚</a-button></a-tooltip
            ><router-link to="/page/sensor-upgrade"><a-button>主控平台探针升级</a-button></router-link>
          </div>
          <p class="field-hint">
            签名制品下载、引擎测试、重载或重启、实际版本回读分别记录。规则重载需要额外内存；配置与系统升级不能按规则热重载处理。
          </p>
        </section>
        <ListFilters label="维护任务筛选" :columns="2">
          <label for="collector-preview-task-keyword"
            ><span>维护任务关键词</span
            ><a-input
              id="collector-preview-task-keyword"
              v-model:value="keyword"
              aria-label="检索维护任务"
              placeholder="任务、编号或目标版本"
              allow-clear /></label
          ><label for="collector-preview-task-status"
            ><span>任务状态</span
            ><a-select
              id="collector-preview-task-status"
              v-model:value="statusFilter"
              aria-label="维护任务状态"
              :options="
                ['全部状态', ...new Set(collector.tasks.map(task => task.status))].map(value => ({
                  value,
                  label: value,
                }))
              " /></label
          ><template #actions><a-button @click="clearFilters">清除筛选</a-button></template>
        </ListFilters>
        <section class="panel table-panel">
          <div class="table-toolbar">
            <h2>
              同步与维护任务 <span class="muted">{{ tasks.length }} 条</span>
            </h2>
          </div>
          <ListTable
            :columns="taskColumns"
            :data-source="tasks"
            row-key="id"
            :pagination="tablePagination()"
            :scroll="{ x: 1142 }"
            ><template #bodyCell="{ column, record }"
              ><button
                v-if="column.key === 'identity'"
                class="record-link"
                :title="record.name"
                @click="showDetail(record)"
              >
                {{ record.name }}</button
              ><StatusTag
                v-else-if="column.key === 'status'"
                :value="record.status"
                :tone="statusTone(taskTones, record.status)"
              /><a-button v-else-if="column.key === 'action'" type="link" size="small" @click="showDetail(record)"
                >查看</a-button
              ></template
            ><template #emptyText>
              <StatePanel
                empty
                description="暂无符合条件的任务"
                :action="hasFilters ? '清除筛选' : undefined"
                @action="clearFilters"
              /> </template
          ></ListTable>
        </section>
      </template>
      <template v-else>
        <template v-if="localTab === 'services'"
          ><section class="panel collector-section">
            <div class="panel-heading">
              <h2>时间与本地缓冲</h2>
              <a-button @click="openAction('diagnostic')">生成诊断包</a-button>
            </div>
            <a-descriptions bordered :column="{ xs: 1, sm: 1, md: 2 }" size="small"
              ><a-descriptions-item label="主机名">{{ collector.maintenance.hostname }}</a-descriptions-item
              ><a-descriptions-item label="时区 / NTP"
                >{{ collector.maintenance.timezone }} / {{ collector.maintenance.ntp }}</a-descriptions-item
              ><a-descriptions-item label="事件 WAL 配额"
                >{{ collector.maintenance.walGiB }} GiB · 不删除未确认事件</a-descriptions-item
              ><a-descriptions-item label="本地 PCAP 缓冲配额"
                >{{ collector.maintenance.pcapGiB }} GiB · 按空间与上传水位回收</a-descriptions-item
              ><a-descriptions-item label="磁盘高水位">{{ collector.maintenance.highWater }}%</a-descriptions-item
              ><a-descriptions-item label="操作日志留存">{{ collector.maintenance.logDays }} 天</a-descriptions-item
              ><a-descriptions-item label="PCAP 与告警业务留存">平台默认 180 天，可自定义</a-descriptions-item
              ><a-descriptions-item label="事件确认 / 压缩"
                >按平台持久接收 ACK 回收 WAL / Zstandard 独立块</a-descriptions-item
              ></a-descriptions
            >
            <p class="field-hint">
              本地缓冲配额不代表 PCAP
              仅保存短期数据；业务留存由平台策略与对象归档执行。断网期间继续检测与持久排队，容量不足时记录明确缺口，不静默覆盖未确认事件。
            </p>
          </section>
          <section class="panel table-panel">
            <div class="table-toolbar"><h2>本机服务</h2></div>
            <ListTable
              :columns="servicesColumns"
              :data-source="collector.services"
              row-key="id"
              :pagination="tablePagination()"
              :scroll="{ x: 915 }"
              ><template #bodyCell="{ column, record }"
                ><StatusTag
                  v-if="column.key === 'status'"
                  :value="record.status"
                  :tone="statusTone(serviceTones, record.status)"
                /><a-button
                  v-else-if="column.key === 'action'"
                  type="link"
                  size="small"
                  :disabled="record.id === 'runner'"
                  @click="openAction('service', record.id)"
                  >维护</a-button
                ></template
              ></ListTable
            >
          </section></template
        >
        <section v-else class="panel table-panel">
          <div class="table-toolbar">
            <h2>本地操作日志</h2>
            <span class="muted">不记录密钥与业务载荷</span>
          </div>
          <ListTable
            :columns="auditColumns"
            :data-source="collector.audits"
            row-key="id"
            :pagination="tablePagination()"
            :scroll="{ x: 1150 }"
          />
        </section>
      </template>
    </template>
    <ProtocolCapabilitiesDialog
      :open="protocolsOpen"
      name="总部核心探针（合成示例）"
      :report="protocolReport"
      @close="protocolsOpen = false"
    />
    <DetectionQualityPreview :open="qualityOpen" @close="qualityOpen = false" />
    <CollectorForm
      :open="actionOpen && !localTab.startsWith('replay-')"
      :action="action"
      :service-id="serviceId"
      @close="closeAction"
      @requested="onRequested"
    />
    <a-modal
      :open="detailOpen && !localTab.startsWith('replay-')"
      :title="
        selectedNic
          ? `网卡详情 · ${selectedNic.name}`
          : selectedTask
            ? `任务详情 · ${selectedTask.id}`
            : page.id === 'connection'
              ? '设备证书与连接'
              : `${page.title}详情`
      "
      :width="760"
      destroy-on-close
      class="record-detail-modal"
      @cancel="closeDetail"
    >
      <template v-if="selectedNic"
        ><a-descriptions bordered :column="{ xs: 1, sm: 1, md: 2 }" size="small"
          ><a-descriptions-item
            v-for="(value, label) in {
              接口名称: selectedNic.name,
              用途: selectedNic.role,
              链路状态: selectedNic.status,
              'MAC 地址': selectedNic.mac,
              IPv4: selectedNic.ipv4,
              IPv6: selectedNic.ipv6,
              驱动: selectedNic.driver,
              速率: selectedNic.speed,
              MTU: selectedNic.mtu,
              队列数: selectedNic.queues,
              GRO: selectedNic.gro,
              LRO: selectedNic.lro,
            }"
            :key="label"
            :label="label"
            >{{ value }}</a-descriptions-item
          ></a-descriptions
        >
        <p class="field-hint">链路断开时没有速率与流量数据。镜像口不承载管理 IP，实际卸载能力由驱动回读。</p></template
      >
      <template v-else-if="selectedTask"
        ><a-descriptions bordered :column="{ xs: 1, sm: 1, md: 2 }" size="small"
          ><a-descriptions-item label="任务类型">{{ selectedTask.type }}</a-descriptions-item
          ><a-descriptions-item label="状态"
            ><StatusTag
              :value="selectedTask.status"
              :tone="statusTone(taskTones, selectedTask.status)" /></a-descriptions-item
          ><a-descriptions-item label="来源">{{ selectedTask.source }}</a-descriptions-item
          ><a-descriptions-item label="目标 / 对象">{{ selectedTask.target }}</a-descriptions-item
          ><a-descriptions-item label="创建时间">{{ selectedTask.time }}</a-descriptions-item
          ><a-descriptions-item label="设备">{{ device.id }}</a-descriptions-item
          ><a-descriptions-item label="变更摘要" :span="2">{{
            selectedTask.summary
          }}</a-descriptions-item></a-descriptions
        >
        <h3 class="collector-detail-heading">执行与回读</h3>
        <a-timeline
          ><a-timeline-item
            v-for="step in selectedTask.steps"
            :key="step.name"
            :color="step.status.startsWith('待') || step.status.includes('尚未') ? 'gray' : 'blue'"
            ><b>{{ step.name }}</b
            ><small class="timeline-note">{{ step.status }}</small></a-timeline-item
          ></a-timeline
        ><a-alert
          v-if="selectedTask.status === '等待执行回执'"
          type="info"
          show-icon
          message="当前申请仅保存在原型内存中；实际设备配置和生效版本保持原快照。"
      /></template>
      <template v-else-if="page.id === 'connection'"
        ><a-descriptions bordered :column="{ xs: 1, sm: 1, md: 2 }" size="small"
          ><a-descriptions-item label="设备身份">{{ device.id }}</a-descriptions-item
          ><a-descriptions-item label="证书状态">{{ collector.certificate }}</a-descriptions-item
          ><a-descriptions-item label="序列号">{{ collector.certificateSerial }}</a-descriptions-item
          ><a-descriptions-item label="到期时间">{{ collector.certificateExpiry }}</a-descriptions-item
          ><a-descriptions-item label="本机密钥">本机生成，私钥不回显</a-descriptions-item
          ><a-descriptions-item label="轮换规则">签名授权、双证书过渡、撤销旧证书</a-descriptions-item
          ><a-descriptions-item label="TLS 校验">CA 链与服务名必须匹配</a-descriptions-item
          ><a-descriptions-item label="证书指纹">未提供真实证书指纹</a-descriptions-item></a-descriptions
        >
        <p class="field-hint">连接指标为合成快照。格式检查不等于真实 DNS、TCP、TLS、注册或 gRPC 验证。</p></template
      >
      <template v-else
        ><a-descriptions bordered :column="{ xs: 1, sm: 1, md: 2 }" size="small"
          ><a-descriptions-item label="采集器">{{ device.name }}</a-descriptions-item
          ><a-descriptions-item label="身份">{{ device.id }}</a-descriptions-item
          ><a-descriptions-item label="管理网络"
            >{{ collector.network.interface }} / {{ collector.network.ipv4 }}</a-descriptions-item
          ><a-descriptions-item label="捕获接口">{{ collector.capture.interfaces.join('、') }}</a-descriptions-item
          ><a-descriptions-item label="实际 Agent">{{ collector.agentActive }}</a-descriptions-item
          ><a-descriptions-item label="实际引擎">{{ collector.engineActive }}</a-descriptions-item
          ><a-descriptions-item label="实际规则">{{ collector.ruleActive }}</a-descriptions-item
          ><a-descriptions-item label="最近快照">{{ device.snapshot }}</a-descriptions-item></a-descriptions
        >
        <p class="field-hint">当前配置仅对应此样机，不能作为其它探针的实际配置或任务回执。</p></template
      >
      <template #footer><a-button @click="closeDetail">关闭</a-button></template>
    </a-modal>
  </div>
  <a-result v-else status="404" title="采集器页面不存在" sub-title="请从采集器导航选择可访问的功能。" />
</template>
