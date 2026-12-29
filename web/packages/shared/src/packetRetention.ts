import type { PacketStorage } from './types';
import { isDateText, isInteger } from './utils/validate.ts';

export const retentionModes = { smart: '智能留存', full: '完整保存', alert_only: '只存告警相关' } as const;
export const retentionOrigins = { file: '采集器配置文件', local: '采集器本地设置', platform: '平台签名任务' } as const;
export const segmentRetentionLabels = {
  retained: '窗口内全量留存',
  policy_truncated: '按策略截断',
  metadata_only: '仅元数据',
} as const;
export type SegmentRetention = keyof typeof segmentRetentionLabels;
export type RetentionMode = keyof typeof retentionModes;

// 自定义规则规定匹配的会话保留多少，优先于留存策略。
export const keepLabels = {
  all: '完整保留',
  prefix: '只保留开头部分',
  metadata: '只留会话记录',
  none: '不写入磁盘',
} as const;
export type RetentionKeep = keyof typeof keepLabels;
export const ruleProtocolLabels = {
  tcp: 'TCP',
  udp: 'UDP',
  http: 'HTTP',
  tls: 'TLS',
  quic: 'QUIC',
  ssh: 'SSH',
  smb: 'SMB',
  'ftp-data': 'FTP 数据',
  nfs: 'NFS',
} as const;
export const maxRetentionRules = 32;
const maxRuleItems = 128;

export interface RetentionRule {
  networks?: string[];
  ports?: string[];
  protocols?: string[];
  keep: RetentionKeep;
  bytes?: number;
}
export interface RetentionRuleDraft {
  key: string;
  networks: string[];
  ports: string[];
  protocols: string[];
  keep: RetentionKeep;
  bytes: number | undefined;
}

export interface PacketRetentionPolicy {
  network_domain: string;
  revision: number;
  mode: RetentionMode;
  encrypted_bytes: number;
  plain_bytes: number;
  dedup_millis: number;
  protect?: string[];
  observe?: string[];
  rules?: RetentionRule[];
}

export interface PacketRetentionObservation {
  policy: PacketRetentionPolicy;
  sha256: string;
  origin: keyof typeof retentionOrigins;
  task_id?: string;
  applied_at?: string;
}

export interface PacketRetentionChange {
  expected_revision: number;
  expected_sha256: string;
  policy: PacketRetentionPolicy;
}

export interface PacketRetentionStatus {
  state: 'ready' | 'unavailable' | 'not_configured';
  observed_at: string;
  configuration?: PacketRetentionObservation;
  reserved_bytes: string | null;
  quota_bytes: string;
  segment_bytes: string;
  rotate_seconds: number;
  rules_supported?: boolean;
}

export interface PacketStorageSensor {
  id: string;
  name: string;
  status: PacketRetentionStatus | null;
  fresh: boolean;
  can_apply: boolean;
}

export interface PacketStorageSettings {
  sensors: PacketStorageSensor[];
  sensors_limited: boolean;
  warm: PacketStorage | null;
  warm_state: 'ready' | 'unavailable' | 'not_configured';
  cold?: { archives: string; stored_bytes: string } | null;
  cold_state: 'ready' | 'unavailable' | 'not_configured' | 'unmanaged';
}

const ruleText = (rule: RetentionRule) =>
  JSON.stringify([rule.networks ?? [], rule.ports ?? [], rule.protocols ?? [], rule.keep, rule.bytes ?? 0]);
export const sameRetentionRules = (a: RetentionRule[] = [], b: RetentionRule[] = []) =>
  a.map(ruleText).join() === b.map(ruleText).join();

export function sameRetentionPolicy(a: PacketRetentionPolicy, b: PacketRetentionPolicy): boolean {
  return (
    a.network_domain === b.network_domain &&
    a.revision === b.revision &&
    a.mode === b.mode &&
    a.encrypted_bytes === b.encrypted_bytes &&
    a.plain_bytes === b.plain_bytes &&
    a.dedup_millis === b.dedup_millis &&
    (a.protect ?? []).join(' ') === (b.protect ?? []).join(' ') &&
    (a.observe ?? []).join(' ') === (b.observe ?? []).join(' ') &&
    sameRetentionRules(a.rules, b.rules)
  );
}

export function packetObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export const packetID = (value: unknown): value is string =>
  typeof value === 'string' && /^[a-z0-9][a-z0-9_-]{0,63}$/.test(value);
export const packetDigest = (value: unknown): value is string =>
  typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
export const packetCount = (value: unknown): value is string =>
  typeof value === 'string' && /^(0|[1-9][0-9]{0,19})$/.test(value) && BigInt(value) <= (1n << 64n) - 1n;
const prefixes = (value: unknown) =>
  value === undefined ||
  (Array.isArray(value) &&
    value.length <= 128 &&
    new Set(value).size === value.length &&
    value.every(prefix => typeof prefix === 'string' && /^[0-9a-f:.]+\/[0-9]{1,3}$/i.test(prefix)));

// 单个地址补全掩码，网段对齐到起始地址。IPv6 借助浏览器的地址解析得到规范写法。
export function normalizePrefix(input: string): string | undefined {
  const [address = '', bits, extra] = input.trim().split('/');
  if (extra !== undefined || (bits !== undefined && !/^(0|[1-9][0-9]{0,2})$/.test(bits))) return;
  const canonical = (text: string) => {
    try {
      return new URL(`http://[${text}]`).hostname.slice(1, -1);
    } catch {
      return;
    }
  };
  const v4 = /^[0-9.]+$/.test(address);
  const size = v4 ? 8 : 16;
  let groups: number[];
  if (v4) {
    if (!/^((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(?!$)|$)){4}$/.test(address)) return;
    groups = address.split('.').map(Number);
  } else {
    const [head = '', tail] = (canonical(address) ?? 'x').split('::');
    const parse = (text: string) => (text ? text.split(':').map(group => Number.parseInt(group, 16)) : []);
    const [start, end] = [parse(head), parse(tail ?? '')];
    groups = tail === undefined ? start : [...start, ...Array<number>(8 - start.length - end.length).fill(0), ...end];
    if (groups.length !== 8 || groups.some(Number.isNaN)) return;
  }
  const length = bits === undefined ? size * groups.length : Number(bits);
  if (length > size * groups.length) return;
  const masked = groups.map((group, index) => {
    const spare = size - Math.min(size, Math.max(0, length - index * size));
    return (group >> spare) << spare;
  });
  return `${v4 ? masked.join('.') : canonical(masked.map(group => group.toString(16)).join(':'))}/${length}`;
}

export function normalizePort(input: string): string | undefined {
  const match = /^([1-9][0-9]{0,4})(?:\s*-\s*([1-9][0-9]{0,4}))?$/.exec(input.trim());
  const [low, high] = [Number(match?.[1]), Number(match?.[2] ?? match?.[1])];
  if (!match || low > high || high > 65535) return;
  return low === high ? String(low) : `${low}-${high}`;
}

const textList = (value: unknown): value is string[] =>
  Array.isArray(value) && value.every(item => typeof item === 'string') && new Set(value).size === value.length;

// 返回规则的问题说明，没有问题时返回空文本。
export function retentionRuleProblem(rule: unknown): string {
  if (!packetObject(rule)) return '规则格式无效';
  const { networks = [], ports = [], protocols = [], keep, bytes } = rule;
  if (!textList(networks) || !textList(ports) || !textList(protocols)) return '条件不能重复';
  const network = networks.find(item => normalizePrefix(item) !== item);
  if (network !== undefined) return `网段“${network}”无效`;
  const port = ports.find(item => normalizePort(item) !== item);
  if (port !== undefined) return `端口“${port}”无效`;
  if (protocols.some(item => !Object.hasOwn(ruleProtocolLabels, item))) return '包含不支持的协议';
  if (!networks.length && !ports.length && !protocols.length) return '至少填写网段、端口或协议中的一项';
  if (typeof keep !== 'string' || !Object.hasOwn(keepLabels, keep)) return '请选择处理方式';
  if (keep === 'none' && protocols.length) return '不写入磁盘时只能按网段和端口匹配';
  if (keep === 'prefix' ? !isInteger(bytes, 1024, 64 * 1024 ** 2) : bytes !== undefined)
    return '保留大小须在 1 KiB 至 64 MiB 之间';
  return '';
}

export function retentionRulesProblem(rules: unknown): string {
  if (!Array.isArray(rules) || rules.length > maxRetentionRules) return `最多 ${maxRetentionRules} 条规则`;
  for (const [index, rule] of rules.entries()) {
    const problem = retentionRuleProblem(rule);
    if (problem) return `规则 ${index + 1}：${problem}。`;
  }
  const total = (key: 'networks' | 'ports') =>
    rules.reduce((sum: number, rule: RetentionRule) => sum + (rule[key]?.length ?? 0), 0);
  return total('networks') > maxRuleItems || total('ports') > maxRuleItems
    ? `所有规则合计最多 ${maxRuleItems} 个网段和 ${maxRuleItems} 个端口。`
    : '';
}

export function validRetentionPolicy(value: unknown): value is PacketRetentionPolicy {
  return (
    packetObject(value) &&
    packetID(value.network_domain) &&
    isInteger(value.revision, 1, Number.MAX_SAFE_INTEGER) &&
    Object.hasOwn(retentionModes, String(value.mode)) &&
    isInteger(value.encrypted_bytes, 0, 1024 ** 2) &&
    isInteger(value.plain_bytes, 64 * 1024, 64 * 1024 ** 2) &&
    (value.dedup_millis === 0 || isInteger(value.dedup_millis, 10, 500)) &&
    prefixes(value.protect) &&
    prefixes(value.observe) &&
    (value.rules === undefined || retentionRulesProblem(value.rules) === '')
  );
}

export function validRetentionObservation(value: unknown): value is PacketRetentionObservation {
  if (!packetObject(value) || !validRetentionPolicy(value.policy) || !packetDigest(value.sha256)) return false;
  switch (value.origin) {
    case 'file':
      return value.task_id === undefined && value.applied_at === undefined;
    case 'local':
      return value.task_id === undefined && isDateText(value.applied_at);
    case 'platform':
      return packetID(value.task_id) && isDateText(value.applied_at);
    default:
      return false;
  }
}

export function validRetentionStatus(value: unknown): value is PacketRetentionStatus {
  if (!packetObject(value) || !isDateText(value.observed_at)) return false;
  if (value.state === 'not_configured')
    return (
      value.configuration === undefined &&
      value.reserved_bytes === null &&
      value.quota_bytes === '0' &&
      value.segment_bytes === '0' &&
      value.rotate_seconds === 0
    );
  return (
    ((value.state === 'ready' && validRetentionObservation(value.configuration)) ||
      (value.state === 'unavailable' && value.configuration === undefined)) &&
    (value.reserved_bytes === null || packetCount(value.reserved_bytes)) &&
    packetCount(value.quota_bytes) &&
    packetCount(value.segment_bytes) &&
    isInteger(value.rotate_seconds, 1, 3600)
  );
}

export function validPacketStorage(value: unknown): value is PacketStorageSettings {
  if (
    !packetObject(value) ||
    !Array.isArray(value.sensors) ||
    value.sensors.length > 500 ||
    typeof value.sensors_limited !== 'boolean'
  )
    return false;
  const cold = value.cold;
  if (
    value.cold_state === 'ready'
      ? !packetObject(cold) || !packetCount(cold.archives) || !packetCount(cold.stored_bytes)
      : value.cold_state === 'unmanaged'
        ? cold !== undefined && cold !== null
        : !['not_configured', 'unavailable'].includes(String(value.cold_state)) || cold !== null
  )
    return false;
  const ids = new Set<string>();
  for (const sensor of value.sensors) {
    if (
      !packetObject(sensor) ||
      !packetID(sensor.id) ||
      ids.has(sensor.id) ||
      typeof sensor.name !== 'string' ||
      typeof sensor.fresh !== 'boolean' ||
      typeof sensor.can_apply !== 'boolean' ||
      (sensor.status !== null && !validRetentionStatus(sensor.status)) ||
      (sensor.fresh && sensor.status === null) ||
      (sensor.can_apply && (!sensor.fresh || sensor.status?.state !== 'ready'))
    )
      return false;
    ids.add(sensor.id);
  }
  if (value.warm_state === 'not_configured' || value.warm_state === 'unavailable') return value.warm === null;
  const warm = value.warm;
  return (
    value.warm_state === 'ready' &&
    packetObject(warm) &&
    typeof warm.backend === 'string' &&
    typeof warm.measured === 'boolean' &&
    ['free_bytes', 'total_bytes', 'floor_bytes', 'limit_bytes', 'archives', 'stored_bytes'].every(key =>
      packetCount(warm[key]),
    ) &&
    (warm.oldest_created_at === null || isDateText(warm.oldest_created_at)) &&
    isInteger(warm.retention_days, 1, 3650)
  );
}
