import { validApplicationAttribution } from '@starbeacon/shared/application.ts';
import type { Alert, SearchRequest } from '@starbeacon/shared/types.ts';
import { validApplicationState, type ApplicationState } from '@starbeacon/shared/protocolNames.ts';
import { isRecord } from '@starbeacon/shared/utils/validate.ts';
export const trafficKinds: Record<string, string> = {
  flow: '会话摘要',
  http: 'HTTP',
  http2: 'HTTP/2',
  dns: 'DNS',
  tls: 'TLS',
  quic: 'QUIC',
  ssh: 'SSH',
  smtp: 'SMTP',
  ftp: 'FTP',
  ftp_data: 'FTP 数据通道',
  smb: 'SMB',
  nfs: 'NFS',
  dhcp: 'DHCP',
  rdp: 'RDP',
  krb5: 'Kerberos',
  ldap: 'LDAP',
  snmp: 'SNMP',
  sip: 'SIP',
  ike: 'IKE',
  mqtt: 'MQTT',
  rfb: 'VNC (RFB)',
  tftp: 'TFTP',
  dcerpc: 'DCE/RPC',
  pgsql: 'PostgreSQL',
  modbus: 'Modbus',
  dnp3: 'DNP3',
  enip: 'EtherNet/IP',
  anomaly: '协议异常',
  fileinfo: '文件元数据',
};
export interface TrafficQuery extends SearchRequest {
  event_kind: string;
  sensor_id: string;
  sensor_registration_id: string;
  source_generation_id: string;
  flow_id: string;
}
export type TrafficFilters = Omit<TrafficQuery, 'start' | 'end' | 'page' | 'page_size'> & { filter: string };
interface TrafficFlow {
  start: string | null;
  end: string | null;
  state: string;
  reason: string;
  packets_to_server: string;
  packets_to_client: string;
  bytes_to_server: string;
  bytes_to_client: string;
}
interface HandshakeDetails {
  sni: string;
  version: string;
  ja4?: string;
  ech_observed?: boolean;
}
export interface TrafficFile {
  name: string;
  state: string;
  size: string;
  complete: boolean;
  md5?: string;
  sha1?: string;
  sha256?: string;
}
export interface TrafficDetails {
  state: 'available' | 'unavailable';
  truncated: boolean;
  flow: TrafficFlow | null;
  tls:
    | (HandshakeDetails & {
        subject: string;
        issuer: string;
        fingerprint: string;
        client_alpns?: string[];
        server_alpns?: string[];
      })
    | null;
  quic?: HandshakeDetails & { visible_alpns?: string[] };
  dns: { version: string; type: string; rcode: string; queries: { name: string; type: string }[] } | null;
  file?: TrafficFile;
  source_macs: string[];
  destination_macs: string[];
  community_id: string;
  packet_source: string;
  direction: string;
  segment?: unknown;
  application?: ApplicationState;
}
export interface TrafficRecord extends Alert {
  details: TrafficDetails;
  sensor_registration_id?: string;
  source_generation_id?: string;
}
export interface TrafficResult {
  items: TrafficRecord[];
  total: number;
  page: number;
  page_size: number;
  protocols?: ProtocolCount[];
}
// protocol 为空表示没有识别出应用协议。
export interface ProtocolCount {
  protocol: string;
  count: number;
}
export const defaultTrafficFilters = (): TrafficFilters => ({
  event_kind: 'flow',
  sensor_id: '',
  sensor_registration_id: '',
  source_generation_id: '',
  flow_id: '',
  protocol: '',
  source_ip: '',
  destination_ip: '',
  method: '',
  path: '',
  filter: '',
  keyword: '',
  severity: '',
});
export function packetCountLabel(value: string | null | undefined): string {
  return value ? `${value} 包` : '包数无数据';
}
export function endpoint(ip: string | undefined, port: number | undefined): string {
  if (!ip) return '无数据';
  return port ? `${ip.includes(':') ? '[' + ip + ']' : ip}:${port}` : ip;
}
const count = (value: unknown): value is string =>
  typeof value === 'string' &&
  (value === '' || (/^(0|[1-9]\d{0,19})$/.test(value) && BigInt(value) <= 18446744073709551615n));
const date = (value: unknown) => value === null || (typeof value === 'string' && Number.isFinite(Date.parse(value)));
const strings = (value: unknown, limit: number) =>
  Array.isArray(value) && value.length <= limit && value.every(v => typeof v === 'string');
const alpns = (value: unknown) =>
  value === undefined ||
  (Array.isArray(value) && value.length <= 16 && value.every(v => typeof v === 'string' && [...v].length <= 64));
function validHandshake(value: Record<string, unknown>) {
  return (
    typeof value.sni === 'string' &&
    typeof value.version === 'string' &&
    (value.ja4 === undefined || typeof value.ja4 === 'string') &&
    (value.ech_observed === undefined || typeof value.ech_observed === 'boolean')
  );
}
function validDetails(value: unknown): value is TrafficDetails {
  if (
    !isRecord(value) ||
    !['available', 'unavailable'].includes(String(value.state)) ||
    typeof value.truncated !== 'boolean' ||
    !strings(value.source_macs, 16) ||
    !strings(value.destination_macs, 16)
  )
    return false;
  // 不可用视图仍保留原事件身份，不要求伪造协议字段。
  if (value.state === 'unavailable')
    return (
      value.flow === null &&
      value.tls === null &&
      value.quic === undefined &&
      value.dns === null &&
      value.file === undefined
    );
  if (!['community_id', 'packet_source', 'direction'].every(k => typeof value[k] === 'string')) return false;
  if (!validApplicationState(value.application)) return false;
  const flow = value.flow,
    tls = value.tls,
    dns = value.dns;
  if (flow !== null) {
    if (
      !isRecord(flow) ||
      !['state', 'reason'].every(k => typeof flow[k] === 'string') ||
      !['packets_to_server', 'packets_to_client', 'bytes_to_server', 'bytes_to_client'].every(k => count(flow[k])) ||
      !date(flow.start) ||
      !date(flow.end)
    )
      return false;
    if (flow.start !== null && flow.end !== null && Date.parse(String(flow.end)) < Date.parse(String(flow.start)))
      return false;
  }
  if (
    tls !== null &&
    (!isRecord(tls) ||
      !validHandshake(tls) ||
      !['subject', 'issuer', 'fingerprint'].every(k => typeof tls[k] === 'string') ||
      !alpns(tls.client_alpns) ||
      !alpns(tls.server_alpns))
  )
    return false;
  if (
    value.quic !== undefined &&
    (!isRecord(value.quic) || !validHandshake(value.quic) || !alpns(value.quic.visible_alpns))
  )
    return false;
  if (
    dns !== null &&
    (!isRecord(dns) ||
      !['version', 'type', 'rcode'].every(k => typeof dns[k] === 'string') ||
      !Array.isArray(dns.queries) ||
      dns.queries.length > 32 ||
      !dns.queries.every(q => isRecord(q) && typeof q.name === 'string' && typeof q.type === 'string'))
  )
    return false;
  const file = value.file;
  return (
    file === undefined ||
    (isRecord(file) &&
      ['name', 'state'].every(k => typeof file[k] === 'string') &&
      count(file.size) &&
      typeof file.complete === 'boolean' &&
      ['md5', 'sha1', 'sha256'].every(k => file[k] === undefined || typeof file[k] === 'string'))
  );
}
export function validTrafficResult(value: unknown, query: TrafficQuery, tenant: string): value is TrafficResult {
  if (
    !isRecord(value) ||
    !Number.isSafeInteger(value.total) ||
    Number(value.total) < 0 ||
    value.page !== query.page ||
    value.page_size !== query.page_size ||
    !Array.isArray(value.items) ||
    value.items.length !==
      Math.min(query.page_size, Math.max(Number(value.total) - (query.page - 1) * query.page_size, 0))
  )
    return false;
  if (
    value.protocols !== undefined &&
    (!Array.isArray(value.protocols) ||
      !value.protocols.every(
        row =>
          isRecord(row) &&
          typeof row.protocol === 'string' &&
          Number.isSafeInteger(row.count) &&
          Number(row.count) >= 0,
      ))
  )
    return false;
  const ids = new Set<string>();
  return value.items.every(row => {
    if (
      !isRecord(row) ||
      typeof row.event_id !== 'string' ||
      ids.has(row.event_id) ||
      row.tenant_id !== tenant ||
      typeof row.sensor_id !== 'string' ||
      !isRecord(row.event) ||
      !(
        Object.hasOwn(trafficKinds, String(row.event.kind)) ||
        (query.event_kind === 'flow_segment' && row.event.kind === 'flow_segment')
      ) ||
      typeof row.event.original !== 'string' ||
      !['source', 'destination', 'network', 'http', 'suricata', 'rule'].every(k => isRecord(row[k])) ||
      typeof row['@timestamp'] !== 'string' ||
      !Number.isFinite(Date.parse(row['@timestamp'])) ||
      Date.parse(row['@timestamp']) < Date.parse(query.start) ||
      Date.parse(row['@timestamp']) >= Date.parse(query.end) ||
      !validDetails(row.details)
    )
      return false;
    if (
      row.application !== undefined &&
      !validApplicationAttribution(row.application, String(row.raw_sha256), String(row.observed_at))
    )
      return false;
    if (query.event_kind && row.event.kind !== query.event_kind) return false;
    ids.add(row.event_id);
    return true;
  });
}
