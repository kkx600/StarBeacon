import type { ByteRange } from '@starbeacon/shared/evidence.ts';

// 规则的一个条件及其在告警内容中的位置，由平台计算。内置规则只有位置，其余为空。
export interface AlertCondition {
  kind: '' | 'content' | 'pcre' | 'address' | 'port' | 'flags';
  // 条件原文，不可打印字节写成 |xx|。
  text: string;
  buffer?: string;
  negated?: boolean;
  // 地址条件命中的具体网段。
  matched?: string;
  // 该条件在哪份内容里定位：还原的会话、告警携带的载荷或触发数据包。
  place: 'session' | 'payload' | 'packet';
  ranges: ByteRange[];
}
export interface AlertRule {
  package_name: string;
  package_revision: number;
  builtin?: boolean;
  text?: string;
  confidence?: string;
  updated_at?: string;
  limits: { name: string; value: string }[];
  conditions: AlertCondition[];
}

const bufferNames: Record<string, string> = {
  'http.method': 'HTTP 方法',
  'http.uri': 'HTTP 路径',
  'http.uri.raw': 'HTTP 原始路径',
  'http.header': 'HTTP 头部',
  'http.header.raw': 'HTTP 原始头部',
  'http.header_names': 'HTTP 头部名称',
  'http.host': 'HTTP 主机',
  'http.user_agent': 'User-Agent',
  'http.cookie': 'Cookie',
  'http.referer': 'Referer',
  'http.content_type': 'Content-Type',
  'http.request_body': '请求正文',
  'http.response_body': '响应正文',
  'http.request_line': '请求行',
  'http.stat_code': '响应状态码',
  'http.stat_msg': '响应说明',
  'file.data': '文件内容',
  'dns.query': 'DNS 查询域名',
  'tls.sni': 'TLS 服务器名称',
  'tls.cert_subject': '证书主体',
  'tls.cert_issuer': '证书签发者',
  'ja3.hash': 'JA3 指纹',
  'ssh.software': 'SSH 软件版本',
};
export function conditionName(condition: AlertCondition): string {
  if (condition.kind === 'address') return condition.buffer === 'source' ? '来源地址在名单中' : '目的地址在名单中';
  if (condition.kind === 'port') return condition.buffer === 'source' ? '来源端口为' : '目的端口为';
  if (condition.kind === 'flags') return 'TCP 标志';
  const name = condition.buffer ? (bufferNames[condition.buffer] ?? condition.buffer) : '载荷内容';
  return name + (condition.negated ? '不包含' : condition.kind === 'pcre' ? '匹配表达式' : '包含');
}
const limitLabels: Record<string, string> = {
  flow: '连接状态',
  threshold: '告警频率',
  detection_filter: '触发次数',
  dsize: '载荷长度',
  flowbits: '会话标记',
  xbits: '主机标记',
  itype: 'ICMP 类型',
};
const flowWords: Record<string, string> = {
  established: '已建立连接',
  not_established: '未建立连接',
  to_server: '客户端到服务端',
  to_client: '服务端到客户端',
  from_server: '服务端到客户端',
  from_client: '客户端到服务端',
  stateless: '不限连接状态',
};
export function limitText({ name, value }: { name: string; value: string }): { label: string; text: string } {
  const text =
    name === 'flow'
      ? value
          .split(',')
          .map(word => flowWords[word.trim()] ?? word.trim())
          .join('，')
      : value;
  return { label: limitLabels[name] ?? name, text };
}
