// 引擎协议标识对应的常用名称；未列出的按大写显示。
const names: Record<string, string> = {
  'bittorrent-dht': 'BT DHT',
  dcerpc: 'DCE/RPC',
  dnp3: 'DNP3',
  doh2: 'DoH',
  enip: 'EtherNet/IP',
  'ftp-data': 'FTP 数据',
  http2: 'HTTP/2',
  krb5: 'Kerberos',
  mdns: 'mDNS',
  modbus: 'Modbus',
  mysql: 'MySQL',
  pgsql: 'PostgreSQL',
  rfb: 'VNC',
  telnet: 'Telnet',
  websocket: 'WebSocket',
};
const webPorts = [443, 8443];

export function protocolName(protocol: string | undefined, port?: number): string {
  const value = protocol?.toLowerCase() ?? '';
  if (!value || value === 'failed' || value === 'unknown') return '';
  if (value === 'tls' && port !== undefined && webPorts.includes(port)) return 'HTTPS';
  return names[value] ?? value.toUpperCase();
}
// 按协议汇总时没有端口，TLS 中大部分是 HTTPS。
export const protocolGroupName = (protocol: string | undefined): string =>
  protocol?.toLowerCase() === 'tls' ? 'TLS / HTTPS' : protocolName(protocol);
export const transportName = (transport: string | undefined): string =>
  transport?.toLowerCase() === 'ipv6-icmp' ? 'ICMPv6' : transport?.toUpperCase() || '—';

export interface ApplicationState {
  state: 'identified' | 'no_data' | 'not_established' | 'midstream' | 'unrecognized' | 'not_applicable';
  service?: string;
}
// 会话没有应用协议时说明原因，避免把正常的端口探活误认为识别失败。
export const applicationReasons: Record<ApplicationState['state'], { label: string; note: string }> = {
  identified: { label: '已识别', note: '' },
  no_data: { label: '无应用数据', note: '连接建立后没有传输应用数据，常见于端口探活和健康检查。' },
  not_established: { label: '未建立连接', note: '没有收到应答或连接被拒绝。' },
  midstream: { label: '中途接入', note: '采集开始前连接已建立，缺少会话开头，无法判断应用协议。' },
  unrecognized: { label: '未识别', note: '有应用数据，但不属于检测引擎支持的协议，常见于厂商私有协议。' },
  not_applicable: { label: '—', note: 'ICMP 等协议没有应用层。' },
};
export const validApplicationState = (value: unknown): value is ApplicationState | undefined =>
  value === undefined ||
  (!!value &&
    typeof value === 'object' &&
    Object.hasOwn(applicationReasons, String((value as ApplicationState).state)) &&
    ['undefined', 'string'].includes(typeof (value as ApplicationState).service));
