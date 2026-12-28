import type { LocationQuery, RouteLocationRaw } from 'vue-router';

export type CollectorView =
  | 'overview'
  | 'upgrade'
  | 'interfaces'
  | 'capture'
  | 'archives'
  | 'syslog'
  | 'identity'
  | 'samples'
  | 'tasks'
  | 'responses';
type CollectorWorkspace = 'overview' | 'network' | 'connection' | 'rules' | 'response';

interface CollectorScreen {
  view: CollectorView;
  workspace: CollectorWorkspace;
  path: string;
  title: string;
  description: string;
}

export const collectorScreens: readonly CollectorScreen[] = [
  {
    view: 'overview',
    workspace: 'overview',
    path: '/overview/status',
    title: '运行状态',
    description: '查看本机资源、待传队列、原包暂存及检测引擎的实际观测。',
  },
  {
    view: 'upgrade',
    workspace: 'overview',
    path: '/overview/upgrade',
    title: '程序升级',
    description: '上传采集器升级包并查看进度。升级时采集会暂停一到几分钟，失败时自动还原。',
  },
  {
    view: 'interfaces',
    workspace: 'network',
    path: '/network/interfaces',
    title: '网卡列表',
    description:
      '查看各网卡的实时速率、丢弃和地址，配置镜像网卡的启用、MTU、报文合并和接收缓冲。已配置地址的管理网卡只读。',
  },
  {
    view: 'capture',
    workspace: 'network',
    path: '/network/capture',
    title: '采集配置',
    description: '选择采集网卡及捕获参数，保存后核对实际应用状态。',
  },
  {
    view: 'archives',
    workspace: 'network',
    path: '/network/archives',
    title: '原包归档',
    description:
      '查看本机最近 200 条捕获与确认记录。平台持久确认后本机回收原件，已归档数据可在主平台查询。单个切片只覆盖实际捕获的时间段。',
  },
  {
    view: 'syslog',
    workspace: 'network',
    path: '/network/syslog',
    title: 'Syslog 接收',
    description:
      '查看已登记来源的监听及接收观测；来源由本机私有文件登记，由部署管理员维护。接收计数从本次启动开始，持久保存代表本地队列写入。',
  },
  {
    view: 'identity',
    workspace: 'connection',
    path: '/connection/identity',
    title: '平台通信身份',
    description: '核对本机注册和证书状态；平台地址、注册密钥及私钥不在此页面编辑或读取。',
  },
  {
    view: 'samples',
    workspace: 'rules',
    path: '/rules/samples',
    title: '样本与重放',
    description:
      '导入 PCAP、PCAPNG 或 HTTP Raw，或从本机归档取包，用当前规则或指定规则离线检测。支持 PCAP / PCAPNG（100 MiB）和 HTTP Raw（2 MiB），样本默认保留 180 天。',
  },
  {
    view: 'tasks',
    workspace: 'rules',
    path: '/rules/tasks',
    title: '任务记录',
    description: '查看最近 200 项本地及平台任务、固定回执及仍需核对的未知结果。',
  },
  {
    view: 'responses',
    workspace: 'response',
    path: '/response/devices',
    title: '联动设备',
    description: '核对本机联动设备和运行配置；管理地址和凭据引用由本机私有文件管理，设备动作由主平台授权下发。',
  },
];

export const collectorWorkspaces = [
  { id: 'overview', title: '运行状态', icon: 'DashboardOutlined' },
  { id: 'network', title: '网络与采集', icon: 'ClusterOutlined' },
  { id: 'rules', title: 'PCAP 重放', icon: 'FileProtectOutlined' },
  { id: 'connection', title: '平台接入', icon: 'ApiOutlined' },
  { id: 'response', title: '联动设备', icon: 'SafetyCertificateOutlined' },
] as const;

export function collectorScreen(view: string | undefined): CollectorScreen | undefined {
  return collectorScreens.find(screen => screen.view === view);
}

export function collectorMeta(view: CollectorView) {
  const screen = collectorScreen(view)!;
  const related = collectorScreens.filter(item => item.workspace === screen.workspace);
  return {
    title: screen.title,
    navWorkspace: screen.workspace,
    workspaceView: view,
    admin: true,
    allowedViews: related.map(item => item.view),
    viewPaths: Object.fromEntries(collectorScreens.map(item => [item.view, item.path])),
  };
}

export function collectorNavigation(admin: boolean) {
  return admin
    ? collectorWorkspaces.map(workspace => ({
        ...workspace,
        path: collectorScreens.find(screen => screen.workspace === workspace.id)!.path,
      }))
    : [];
}

// 工作区父级进入默认视图，业务条件与定位标记始终由原地址保留。
export function collectorDefaultDestination(
  to: { query: LocationQuery; hash: string },
  path: string,
): RouteLocationRaw {
  return { path, query: to.query, hash: to.hash };
}
