import { formatTime } from '@starbeacon/shared/types.ts';
import { formatBytes } from '@starbeacon/shared/utils/format.ts';

export interface ProtocolField {
  label: string;
  value: string;
  wide?: boolean;
}
export interface ProtocolSection {
  title: string;
  fields: ProtocolField[];
}
type Fields = Record<string, unknown>;
const record = (value: unknown): Fields | undefined =>
  value && typeof value === 'object' && !Array.isArray(value) ? (value as Fields) : undefined;
// 引擎把无法显示的字节写成 \\x 加两位十六进制。这类内容多半是误识别的二进制数据，只保留开头。
const escaped = /\\x[0-9a-f]{2}/gi;
function plain(value: unknown): string {
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  if (typeof value !== 'string') return '';
  // 证书有效期是不带时区的 UTC 时间，换算后与页面其他时间一致。
  if (/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$/.test(value)) return formatTime(value + 'Z');
  if ((value.match(escaped)?.length ?? 0) < 8) return value;
  const bytes = value.replace(escaped, '.').length;
  return `${value.replace(escaped, '·').slice(0, 24).trim()}…（二进制内容，${bytes} 字节）`;
}

function pick(source: Fields | undefined, names: [key: string, label: string, wide?: boolean][]): ProtocolField[] {
  if (!source) return [];
  return names.flatMap(([key, label, wide]) => {
    const raw = source[key];
    const value = Array.isArray(raw) ? raw.map(plain).filter(Boolean).join('、') : plain(raw);
    return value ? [{ label, value, ...(wide ? { wide } : {}) }] : [];
  });
}
const bytes = (value: unknown) => (typeof value === 'number' ? formatBytes(value) : '');

// 其余协议按引擎给出的字段逐项列出，常见字段使用中文名称。
const otherProtocols: Record<string, string> = {
  smb: 'SMB 文件共享',
  smtp: 'SMTP 邮件',
  email: '邮件内容',
  ftp: 'FTP',
  ftp_data: 'FTP 数据传输',
  rdp: 'RDP 远程桌面',
  rfb: 'VNC 远程桌面',
  krb5: 'Kerberos 认证',
  ldap: 'LDAP 目录查询',
  nfs: 'NFS 文件访问',
  rpc: 'RPC 调用',
  dcerpc: 'DCE/RPC 调用',
  pgsql: 'PostgreSQL',
  mysql: 'MySQL',
  quic: 'QUIC',
  http2: 'HTTP/2',
  sip: 'SIP 语音信令',
  mqtt: 'MQTT',
  snmp: 'SNMP',
  dhcp: 'DHCP',
  tftp: 'TFTP',
  ike: 'IKE 密钥协商',
  modbus: 'Modbus',
  dnp3: 'DNP3',
  enip: 'EtherNet/IP',
  websocket: 'WebSocket',
  pop3: 'POP3 邮件',
  imap: 'IMAP 邮件',
  bittorrent_dht: 'BT DHT',
  arp: 'ARP',
  anomaly: '协议异常',
};
const fieldNames: Record<string, string> = {
  command: '命令',
  command_data: '命令参数',
  status: '状态',
  status_code: '状态码',
  reply: '应答',
  reply_received: '收到应答',
  completion_code: '完成码',
  filename: '文件名',
  file: '文件',
  directory: '目录',
  share: '共享名',
  share_type: '共享类型',
  dialect: '协议版本',
  session_id: '会话编号',
  tree_id: '树编号',
  access: '访问方式',
  disposition: '打开方式',
  user: '用户',
  username: '用户名',
  domain: '域',
  host: '主机',
  hostname: '主机名',
  client: '客户端',
  server: '服务端',
  version: '版本',
  software_version: '软件版本',
  helo: 'HELO',
  mail_from: '发件地址',
  rcpt_to: '收件地址',
  from: '发件人',
  to: '收件人',
  cc: '抄送',
  subject: '主题',
  attachment: '附件',
  url: '链接',
  cname: '客户主体',
  sname: '服务主体',
  realm: '域',
  encryption: '加密方式',
  weak_encryption: '弱加密',
  error_code: '错误码',
  failed_request: '失败请求',
  ticket_encryption: '票据加密方式',
  msg_type: '消息类型',
  type: '类型',
  procedure: '调用过程',
  xid: '事务编号',
  auth_type: '认证方式',
  community: '团体名',
  pdu_type: '报文类型',
  vars: '变量',
  method: '方法',
  uri: '资源',
  request_line: '请求行',
  response_line: '响应行',
  code: '状态码',
  reason: '原因',
  topic: '主题',
  message: '消息',
  client_mac: '客户端 MAC',
  assigned_ip: '分配地址',
  client_ip: '客户端地址',
  requested_ip: '请求地址',
  routers: '网关',
  dns_servers: 'DNS 服务器',
  lease_time: '租期（秒）',
  function: '功能',
  function_code: '功能码',
  category: '类别',
  data: '数据',
  address: '地址',
  quantity: '数量',
  value: '值',
  sni: '服务器名称',
  event: '异常',
  layer: '层次',
  query: '查询',
  simple_query: 'SQL 语句',
  request: '请求',
  response: '响应',
  rows: '行数',
  packet: '数据包',
  mode: '模式',
  cookie: '标识',
  keyboard_layout: '键盘布局',
  client_name: '客户端名称',
  desktop_width: '桌面宽度',
  desktop_height: '桌面高度',
};
const fieldLimit = 40;
function flatten(value: Fields, prefix = ''): ProtocolField[] {
  const out: ProtocolField[] = [];
  for (const [key, item] of Object.entries(value)) {
    if (out.length >= fieldLimit) break;
    const label = (prefix ? prefix + ' · ' : '') + (fieldNames[key] ?? key.replaceAll('_', ' '));
    const nested = record(item);
    if (nested) out.push(...flatten(nested, label));
    else if (Array.isArray(item)) {
      const scalars = item.map(plain).filter(Boolean);
      if (scalars.length) out.push({ label, value: scalars.slice(0, 50).join('、'), wide: true });
      else
        item
          .slice(0, 5)
          .map(record)
          .forEach((entry, index) => entry && out.push(...flatten(entry, `${label} ${index + 1}`)));
    } else {
      const text = plain(item);
      if (text) out.push({ label, value: text, ...(text.length > 60 ? { wide: true } : {}) });
    }
  }
  return out.slice(0, fieldLimit);
}

// 把检测引擎随告警导出的协议字段整理为可读项，没有出现的字段不占位置。
export function protocolSections(event: Fields): ProtocolSection[] {
  const out: ProtocolSection[] = [];
  const add = (title: string, fields: ProtocolField[]) => fields.length && out.push({ title, fields });
  const http = record(event.http);
  if (http) {
    const length = bytes(http.length);
    add('HTTP 请求与响应', [
      ...pick(http, [
        ['http_method', '方法'],
        ['hostname', '主机'],
        ['status', '响应状态码'],
        ['url', '路径', true],
        ['http_user_agent', 'User-Agent', true],
        ['http_refer', '来源页面', true],
        ['http_content_type', '响应类型'],
        ['protocol', '协议版本'],
        ['redirect', '跳转地址', true],
        ['xff', 'X-Forwarded-For'],
      ]),
      ...(length ? [{ label: '响应长度', value: length }] : []),
    ]);
  }
  add(
    'TLS 握手',
    pick(record(event.tls), [
      ['sni', '服务器名称'],
      ['version', '版本'],
      ['subject', '证书主体', true],
      ['issuerdn', '证书签发者', true],
      ['notbefore', '生效时间'],
      ['notafter', '到期时间'],
      ['fingerprint', '证书指纹', true],
      ['client_alpns', '客户端 ALPN'],
      ['server_alpns', '服务端 ALPN'],
    ]).concat(
      pick(record(record(event.tls)?.ja3), [['hash', 'JA3 指纹']]),
      pick(record(record(event.tls)?.ja3s), [['hash', 'JA3S 指纹']]),
      pick(record(event.tls), [['ja4', 'JA4 指纹']]),
    ),
  );
  const dns = record(event.dns);
  if (dns) {
    const list = (value: unknown) => (Array.isArray(value) ? value.map(record).filter(item => item !== undefined) : []);
    // 查询在不同引擎版本里是对象或数组。
    const queries = [...list(dns.queries), ...list(dns.query), ...(dns.rrname ? [dns] : [])];
    const answers = list(dns.answers);
    add('DNS', [
      ...(queries.length
        ? [
            {
              label: '查询',
              value: [...new Set(queries.map(item => `${plain(item.rrname)} ${plain(item.rrtype)}`.trim()))].join('、'),
              wide: true,
            },
          ]
        : []),
      ...(answers.length
        ? [
            {
              label: '应答',
              value: answers.map(item => `${plain(item.rrtype)} ${plain(item.rdata)}`.trim()).join('、'),
              wide: true,
            },
          ]
        : []),
      ...pick(dns, [['rcode', '应答结果']]),
    ]);
  }
  const ssh = record(event.ssh);
  add('SSH', [
    ...pick(record(ssh?.client), [['software_version', '客户端软件']]),
    ...pick(record(ssh?.server), [['software_version', '服务端软件']]),
  ]);
  for (const [key, title] of Object.entries(otherProtocols)) {
    const value = record(event[key]);
    if (value) add(title, flatten(value));
  }
  const files = Array.isArray(event.files) ? event.files.map(record).filter(item => item !== undefined) : [];
  add(
    '传输文件',
    files.slice(0, 10).map(file => ({
      label: plain(file.filename) || '未命名文件',
      value: [bytes(file.size), plain(file.magic), plain(file.sha256)].filter(Boolean).join(' · ') || '无数据',
      wide: true,
    })),
  );
  return out;
}
