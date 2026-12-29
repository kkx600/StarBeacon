export interface Principal {
  id: string;
  tenant_id: string;
  username: string;
  role: 'admin' | 'viewer';
  decision_policy_access?: boolean;
  incident_access?: boolean;
  governance_role?: string;
  federated?: boolean;
  access?: { permissions: readonly string[]; asset_group_id?: string };
  csrf_token: string;
  // 经平台远程管理采集器时，标明当前采集器。
  sensor?: { id: string; name: string };
}

export function canManageDecisionPolicies(user: Principal | null | undefined): boolean {
  return user?.role === 'admin' || (user?.role === 'viewer' && user.decision_policy_access === true);
}

export function canInvestigateIncidents(user: Principal | null | undefined): boolean {
  return user?.role === 'admin' || (user?.role === 'viewer' && user.incident_access === true);
}

export function hasPlatformCapability(user: Principal | null | undefined, permission: string): boolean {
  return (
    user?.role === 'admin' ||
    user?.access?.permissions.includes(permission) === true ||
    (permission === 'observations.read' && (canManageDecisionPolicies(user) || canInvestigateIncidents(user)))
  );
}

export interface HostHealth {
  metrics?: import('./hostMetrics').HostSample;
  engine_health?: import('./engineHealth').EngineHealth;
  protocol_capabilities?: import('./protocols').ProtocolReport;
  application_rules?: import('./application').ApplicationState;
  version: string;
  hostname: string;
  observed_at: string;
  cpu_percent: number | null;
  memory_percent: number | null;
  disk_percent: number | null;
  rx_bytes: string;
  tx_bytes: string;
  wal_pending: number;
  wal_bytes: number;
  errors: string[];
  capture_status: string;
  capture?: CaptureConfig;
  packet_archive?: import('./packetArchives').PacketHealth;
  network_interfaces?: NetworkInterface[];
  task_capabilities?: string[];
  command_signer_sha256?: string;
  gateway_block?: { config_sha256: string; observation?: boolean };
  registered_rules_available?: boolean;
  registered_rules_sha256?: string;
  syslog_sources?: import('./syslog').SyslogSource[];
  response_connectors?: import('./response').ResponseConnector[];
  plugin_bindings?: import('./responsePlugins').PluginBinding[];
}
export interface Sensor {
  id: string;
  name: string;
  registration_id: string;
  active: boolean;
  created_at: string;
  last_seen: string | null;
  health: Partial<HostHealth>;
  health_summary?: import('./sensorHealth').SensorHealthSummary;
  status: 'online' | 'offline' | 'disabled';
  lifecycle_state?: 'draining' | 'retired';
  metadata_revision?: number;
  group_id?: string;
  group_name?: string;
  site?: string;
  description?: string;
  metadata_updated_at?: string;
  // 当前控制连接的加密状态，取自实际握手结果。
  connection?: {
    tls_version: string;
    cipher_suite: string;
    certificate_sha256: string;
    certificate_expires_at: string;
    remote_address: string;
    connected_at: string;
  };
  console?: boolean;
}
export interface Alert {
  workflow?: AlertWorkflow;
  application?: import('./application').ApplicationAttribution;
  event_id: string;
  tenant_id: string;
  sensor_id: string;
  '@timestamp': string;
  observed_at: string;
  received_at: string;
  source_offset: string;
  sequence: string;
  raw_sha256: string;
  source: { ip?: string; port?: number; mac?: string };
  destination: { ip?: string; port?: number; mac?: string };
  network: { transport?: string; protocol?: string };
  rule: { id?: string; name?: string; revision?: string };
  http: { method?: string; hostname?: string; path?: string };
  suricata: { flow_id?: string; action?: string };
  severity: 'critical' | 'high' | 'medium' | 'low' | 'unknown';
  event: { kind: string; original: string; dataset?: string };
  evidence_status: string;
}
export interface AlertWorkflow {
  status: 'open' | 'investigating' | 'closed' | 'expired';
  verdict: '' | 'unreviewed' | 'suspicious' | 'false_positive' | 'confirmed';
  owner_id?: string;
  owner_name?: string;
  incident_id?: string;
  revision: number;
}
export interface SearchRequest {
  start: string;
  end: string;
  page: number;
  page_size: number;
  keyword: string;
  source_ip: string;
  destination_ip: string;
  protocol: string;
  method: string;
  path: string;
  severity: string;
  filter?: string;
}
export interface AlertSearchRequest extends SearchRequest {
  assessment_status?: string;
  assessment_verdict?: string;
  include_workflow?: boolean;
}
export interface SearchResult {
  items: Alert[];
  total: number;
  page: number;
  page_size: number;
}
export interface NetworkInterface {
  name: string;
  index: number;
  mac: string;
  mtu: number;
  up: boolean;
  carrier?: boolean;
  loopback: boolean;
  addresses: string[];
}
export interface CaptureSettings {
  interfaces: string[];
  threads?: number;
  bpf_filter?: string;
  promiscuous?: boolean | null;
}
export interface CaptureConfig extends CaptureSettings {
  status: 'not_applied' | 'pending' | 'starting' | 'running' | 'stopped' | 'degraded' | 'failed';
  managed?: boolean;
  revision?: number;
  applied_revision?: number;
  applied_settings?: CaptureSettings;
  updated_at?: string;
  observed_at?: string;
  config_sha256?: string;
  settings_sha256?: string;
  error_code?: string;
  pid?: number;
  counters?: Record<string, string>;
  counters_observed_at?: string;
  spool_bytes?: string;
  spool_budget?: string;
  rotations?: string;
  rotation_pending?: boolean;
  quality?: import('./detectionQuality').QualityReport;
  rule_policy?: {
    threshold_sha256: string;
    next_expiry?: string;
    applied_at: string;
    active: number;
    declarations?: {
      pass_rules: number;
      noalert_rules: number;
      frequency_rules: number;
      native_suppressions: number;
      native_thresholds: number;
      native_rate_filters: number;
    };
  };
}
export const captureStates: Record<CaptureConfig['status'], string> = {
  not_applied: '待应用',
  pending: '等待应用',
  starting: '启动中',
  running: '采集中',
  stopped: '已停止',
  degraded: '运行异常',
  failed: '启动失败',
};
export const captureErrors: Record<string, string> = {
  rule_policy_configuration_invalid: '规则例外无法按当前辅助配置编译',
  rule_policy_expiry_pending: '到期例外等待检测引擎回读',
  capture_filter_compiler_unavailable: 'BPF 编译器异常，请核对系统依赖及隔离权限',
  capture_filter_resource_limit: 'BPF 编译达到资源上限，请简化过滤条件后重试',
  capture_filter_invalid: 'BPF 捕获过滤器未通过原生编译检查，目标配置未生效；请核对实际采集状态',
  capture_interface_unavailable: '采集网卡异常，请核对链路状态',
  capture_template_invalid: '检测配置模板无效',
  capture_start_failed: '检测进程未启动；原进程恢复结果请以生效配置为准',
  capture_spool_full: '采集缓冲额度已用尽，已停止采集；请处理待传数据及存储容量',
  capture_process_or_configuration_changed: '检测进程或配置与启动记录不一致，需要核对',
  rule_operation_in_progress: '规则事务正在执行，采集配置等待应用',
  rule_recovery_required: '规则恢复记录尚未核实',
  local_storage_unavailable: '本地持久存储异常',
  registered_rules_unavailable: '登记规则不可读取',
  engine_validation_failed: '检测配置或规则未通过原生装载检查',
  engine_isolation_unavailable: '原生引擎隔离环境异常',
  engine_resource_limit: '检测配置检查达到资源上限',
  engine_version_mismatch: '检测引擎版本低于要求，或无法识别',
  engine_not_configured: '检测引擎配置不完整',
};
captureErrors.capture_rotation_unavailable =
  'EVE 轮转或持久检查点无法核对，已停止采集；请保留缓冲文件并检查存储与检测进程';
// 原包存储由全部租户共享：容量字段描述部署存储，原包数量、容量与最早时间只统计当前租户。
export interface PacketStorage {
  backend: 'filesystem' | 's3' | string;
  measured: boolean;
  free_bytes: string;
  total_bytes: string;
  floor_bytes: string;
  limit_bytes: string;
  archives: string;
  stored_bytes: string;
  oldest_created_at: string | null;
  retention_days: number;
}
export interface PlatformHealth {
  services: Record<string, string>;
  observed_at: string;
  runtime: {
    version: string;
    commit: string;
    observed_at: string;
    cpu_percent: number | null;
    memory_percent: number | null;
    disk_percent: number | null;
    heap_bytes: string;
    goroutines: number;
    errors: string[];
  };
  packet_storage?: PacketStorage;
}

export interface MetricSpec {
  label: string;
  value: string | number | null;
  suffix?: string;
  note?: string;
  tone?: 'danger' | 'warning' | 'success';
  missingReason?: string;
}
export interface AuditRecord {
  id: string;
  user_id?: string;
  username: string;
  action: string;
  object_id?: string;
  request_id: string;
  source_ip: string;
  user_agent: string;
  reason?: string;
  success?: boolean;
  phase?: string;
  mfa_verified?: boolean;
  created_at: string;
}
export interface AuditResult {
  items: AuditRecord[];
  next_cursor: string;
}
export function formatTime(
  value?: string | Date | null,
  options: { fraction?: 'milliseconds' | 'source'; timeZone?: 'UTC' } = {},
): string {
  if (!value) return '无数据';
  const date = typeof value === 'string' ? new Date(value) : value;
  if (!Number.isFinite(date.getTime())) return '时间无效';

  const offset = options.timeZone === 'UTC' ? 0 : date.getTimezoneOffset() * 60_000;
  const display = new Date(date.getTime() - offset);
  if (!Number.isFinite(display.getTime())) return '时间无效';
  const [day, time = ''] = display.toISOString().split('T');
  if (options.fraction === 'source' && typeof value === 'string') {
    const fraction = value.match(/\.(\d{1,9})(?:Z|[+-]\d{2}:\d{2})$/)?.[1];
    if (fraction) return `${day} ${time.slice(0, 8)}.${fraction}`;
  }
  return `${day} ${time.slice(0, options.fraction === 'milliseconds' ? 12 : 8)}`;
}
export const formatPercent = (value?: number | null) => (value == null ? '无数据' : `${value.toFixed(1)}%`);
export interface TaskReceipt {
  command_id: string;
  command_sha256: string;
  state: string;
  code?: string;
  result: Record<string, unknown>;
  started_at: string;
  finished_at?: string;
}
export interface RuleResolution {
  task_id: string;
  confirmed_at: string;
  result: {
    verified: boolean;
    active_sha256: string;
    unknown_task_id: string;
    unknown_command_sha256: string;
    config_sha256: string;
    profile_sha256: string;
    ruleset_stats: unknown;
  };
}
export interface SensorTask {
  id: string;
  sensor_id: string;
  kind: string;
  state: string;
  created_by: string;
  created_at: string;
  expires_at: string;
  retain_until?: string;
  retention_protected?: boolean;
  delivery_count: number;
  updated_at: string;
  receipt: Partial<TaskReceipt>;
  acknowledged?: boolean;
  origin?: string;
  rule_resolution?: RuleResolution;
  response_action?: import('./response').ResponseAction;
  response_protection?: import('./responseProtection').ResponseProtection;
}
export interface TaskDetailState {
  open: boolean;
  item: SensorTask | null;
  pending: boolean;
  error: string;
}
export interface RulePackage {
  id: string;
  name: string;
  revision: number;
  engine_version: string;
  text?: string;
  bytes?: number;
  rules?: number;
  preview?: string;
  sha256: string;
  created_at: string;
  generation_id?: string;
  generation_sid?: number;
  source_id?: string;
  source_snapshot_id?: string;
  // 平台内置规则，不提供原文。
  builtin?: boolean;
}
export const taskNames: Record<string, string> = {
  diagnostics: '运行诊断',
  'applications.apply': '应用规则部署',
  'capture.configure': '采集配置',
  'probe.drain': '探针排空',
  'packet.retention.configure': '全流量留存策略',
  'rules.validate': '规则装载检查',
  'rules.apply': '规则发布',
  'rules.reconcile': '规则核实',
  'rules.replay': 'PCAP 重放',
};
Object.assign(taskNames, {
  'response.block': '限时封禁',
  'response.read': '联动状态回读',
  'response.revoke': '解除封禁',
  'response.isolate': '主机隔离',
  'response.isolation.read': '隔离回读',
  'response.release': '解除隔离',
});
export const taskStates: Record<string, string> = {
  queued: '排队中',
  delivered: '已投递',
  running: '运行中',
  succeeded: '已完成',
  failed: '失败',
  unknown: '结果未知',
  expired: '已过期',
  cancelled: '已取消',
};
export const modelJobStates = {
  queued: '排队中',
  running: '运行中',
  succeeded: '已完成',
  failed: '失败',
  refused: '提供方拒答',
  incomplete: '不完整',
  uncertain: '结果未知',
  cancelled: '已取消',
} as const;
export const taskCodes: Record<string, string> = {
  execution_interrupted: '执行被中断，需核实实际状态',
  command_expired: '任务已过期或设备时钟异常',
  engine_not_configured: '检测引擎未配置',
  engine_version_mismatch: '检测引擎版本低于要求，或无法识别',
  engine_validation_failed: '规则装载检查未通过',
  local_storage_unavailable: '本地存储异常',
  result_unknown: '执行结果未知',
  invalid_execution_result: '执行结果不符合约定',
  managed_rules_mismatch: '规则来源证据不足',
  rule_reload_failed_rolled_back: '规则重载失败，已恢复原规则',
  packet_retention_changed: '采集器留存配置已变化，请刷新后核对',
  packet_retention_write_failed: '留存配置未保存，需核对采集器存储',
};
Object.assign(taskCodes, {
  engine_isolation_unavailable: '检测引擎隔离环境异常',
  engine_resource_limit: '规则装载检查达到执行资源上限',
});
Object.assign(taskCodes, {
  response_scope_invalid: '联动目标、范围或期限不符合授权',
  response_device_unavailable: '联动设备身份、能力或认证校验未通过',
});
Object.assign(taskCodes, captureErrors, {
  capture_not_managed: '设备未启用托管采集',
  invalid_capture_configuration: '采集配置或本机网卡异常',
  capture_operation_in_progress: '设备正在应用采集配置',
  probe_draining: '探针正在排空',
  probe_drain_unavailable: '设备尚未配置托管排空',
  probe_drain_conflict: '设备排空身份与任务不一致',
  capture_configuration_changed: '采集配置已变化，请刷新探针状态后核对',
  capture_application_unconfirmed: '期望配置已保存，实际采集状态尚未确认',
  command_cancelled: '配置执行已取消，实际状态以设备回读为准',
});
Object.assign(taskCodes, {
  release_validation_required: '规则发布证据不足或不符合资格',
  release_configuration_changed: '检测配置与验证依据发生变化',
  active_rules_changed: '当前规则摘要发生变化，请刷新核对',
  reconciliation_unavailable: '原设备规则事务无法核实',
  rule_operation_in_progress: '设备正在安装、恢复或核实规则',
  rule_apply_not_authorized: '设备未授权规则部署',
  managed_rules_unavailable: '现有规则超出回滚边界',
});
Object.assign(taskCodes, {
  replay_isolation_unavailable: '重放隔离环境异常',
  replay_sample_unavailable: '样本下载或完整性核验失败',
  replay_sample_invalid: 'PCAP 结构或数据包不符合重放边界',
  registered_rules_unavailable: '登记规则快照不可读取',
  replay_engine_failed: '原生引擎重放失败，请查看执行日志',
  replay_timeout: '重放超过执行期限',
  replay_resource_limit: '重放达到资源上限',
  replay_result_incomplete: '引擎结果不完整，缺少全部报文已处理的证据',
});
export interface SampleOrigin {
  kind: 'http_raw';
  synthetic: true;
  raw_sha256: string;
  raw_bytes: number;
  encoder: 'http-raw-tcp/1';
  segment_bytes: 1460;
}
export interface ReplaySample {
  id: string;
  name: string;
  size: number;
  sha256: string;
  format: 'pcap' | 'pcapng';
  created_at: string;
  expires_at: string;
  origin?: SampleOrigin;
}
const healthErrors: Record<string, string> = {
  ...captureErrors,
  application_state_unavailable: '应用规则状态无法核对，基础采集继续上报；请保留配置并检查本地持久状态',
  cpu_unavailable: 'CPU 指标无数据',
  memory_unavailable: '内存指标无数据',
  disk_unavailable: '磁盘指标无数据',
  network_unavailable: '网络指标无数据',
  network_inventory_unavailable: '网卡清单无法完整观测，请核对设备网络环境',
  task_rejected: '平台任务校验未通过',
  task_history_cleanup_unavailable: '任务历史清理未完成，请核对本地存储；原记录继续保留',
  wal_unavailable: '本地队列异常',
  control_unavailable: '主平台控制连接异常',
  eve_source_unavailable: 'EVE 数据读取受阻',
  protocol_records_skipped: '流量过大或上报受阻，暂时只保存告警，协议和会话记录不完整',
  upload_alerts_unavailable: '告警上报受阻',
  upload_context_unavailable: '协议数据上报受阻',
  packet_capture_unavailable: '独立原包捕获受阻，请核对网卡、过滤器和暂存额度',
  packet_upload_unavailable: '原包归档上报受阻，本机未确认原件继续保留',
  application_meter_capture_unavailable: '应用流量计量接口暂不可用',
  application_meter_queue_unavailable: '应用流量计量待传队列暂不可用',
  application_meter_upload_unavailable: '应用流量计量上报受阻',
};
export const formatHealthErrors = (errors?: string[]) =>
  errors?.length ? errors.map(code => healthErrors[code] ?? `未识别的观测异常（${code}）`).join('；') : '无已报告异常';

Object.assign(taskCodes, {
  invalid_application_package: '应用规则包无效或与注册身份不一致',
  application_state_conflict: '采集器应用规则状态已变化，请刷新后核对',
  application_storage_unavailable: '本地应用规则持久存储异常',
  application_service_unavailable: '采集器应用识别服务未就绪',
  application_apply_cancelled: '应用规则安装已取消',
});
