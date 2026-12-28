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
const plain = (value: unknown): string =>
  typeof value === 'string' ? value : typeof value === 'number' || typeof value === 'boolean' ? String(value) : '';

function pick(source: Fields | undefined, names: [key: string, label: string, wide?: boolean][]): ProtocolField[] {
  if (!source) return [];
  return names.flatMap(([key, label, wide]) => {
    const raw = source[key];
    const value = Array.isArray(raw) ? raw.map(plain).filter(Boolean).join('、') : plain(raw);
    return value ? [{ label, value, ...(wide ? { wide } : {}) }] : [];
  });
}
const bytes = (value: unknown) => (typeof value === 'number' ? formatBytes(value) : '');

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
