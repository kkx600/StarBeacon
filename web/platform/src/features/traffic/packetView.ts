import type { ApiClient } from '@starbeacon/shared/api.ts';

// alert 与 record 只包含该条记录所在的会话，其余为整份原包。
export type PacketFileKind = 'archive' | 'sample' | 'alert' | 'record';
export type PacketTarget = { kind: PacketFileKind; id: string; digest?: string };
export type PacketOrigin = { kind: 'archive' | 'event'; archives?: string[]; limited?: boolean };
export type PacketRow = {
  number: number;
  time: string;
  source: string;
  destination: string;
  protocol: string;
  length: number;
  info: string;
  problem?: boolean;
};
export type PacketPage = {
  items: PacketRow[];
  total: number;
  matched: number;
  bytes: number;
  started_at?: string;
  // 载入时用于解密的会话密钥条数。
  tls_keys?: number;
  origin?: PacketOrigin;
};
export type PacketField = {
  label: string;
  name?: string;
  filter?: string;
  offset?: number;
  length?: number;
  source?: number;
  frame?: number;
  severity?: string;
  generated?: boolean;
  children?: PacketField[];
};
export type PacketSource = { name: string; bytes: string; truncated?: boolean };
export type PacketStream = { protocol: string; filter: string; sub_stream?: number };
export type PacketFrame = {
  number: number;
  fields: PacketField[];
  fields_limited?: boolean;
  sources: PacketSource[];
  streams: PacketStream[];
};
type Endpoint = { address: string; port: string; bytes: number };
// 一条 HTTP 报文的组成。内容的前 head 字节是起始行和头部，其余是去除分块并解压后的正文。
export type HttpMessage = {
  head: number;
  body: 'none' | 'complete' | 'partial' | 'missing';
  declared?: number;
  captured?: number;
  type?: string;
  charset?: string;
  encoding?: string;
  packed?: boolean;
  limited?: boolean;
  request?: string;
};
export type PacketConversation = {
  client: Endpoint;
  server: Endpoint;
  segments: { number: number; server: boolean; bytes: string; time?: string; http?: HttpMessage }[];
  truncated?: boolean;
};
// 一条告警或流量记录所在会话的双向内容。
export type SessionConversation = PacketConversation & {
  protocol: string;
  protocols: string[];
  packets: number;
  started_at?: string;
  origin?: PacketOrigin;
  hit?: SessionHit;
};
// 会话中与告警规则最吻合的一段。ranges 与规则的条件逐一对应，没有找到的条件为空。
export type SessionHit = { segment: number; ranges: { offset: number; length: number }[][] };

// 原包首次打开需要下载和载入，服务端先返回处理中，稍后再取结果。
export async function readPacketFile<T>(
  api: ApiClient,
  target: PacketTarget,
  path: string,
  signal: AbortSignal,
): Promise<T> {
  const digest = target.digest ? `${path.includes('?') ? '&' : '?'}sha256=${target.digest}` : '';
  for (;;) {
    const value = await api.request<T | { loading: true }>(
      `/packet-files/${target.kind}/${encodeURIComponent(target.id)}/${path}${digest}`,
      { signal },
    );
    if (!(value && typeof value === 'object' && 'loading' in value)) return value as T;
    await new Promise(resolve => setTimeout(resolve, 800));
    signal.throwIfAborted();
  }
}

export function packetViewerLink(kind: PacketFileKind, id: string, filter = '', digest = '') {
  return {
    path: '/traffic/packets',
    query: { [kind]: id, ...(digest ? { sha256: digest } : {}), ...(filter ? { filter } : {}) },
  };
}

// 会话的双向过滤条件，用于从会话分段和告警直接定位到相关数据包。
export function flowFilter(flow: {
  a: { ip?: string; port?: number };
  b: { ip?: string; port?: number };
  transport?: string;
}) {
  if (!flow.a.ip || !flow.b.ip) return '';
  const field = flow.a.ip.includes(':') ? 'ipv6.addr' : 'ip.addr';
  const parts = [`${field} == ${flow.a.ip}`, `${field} == ${flow.b.ip}`];
  const transport = flow.transport?.toLowerCase();
  if (transport === 'tcp' || transport === 'udp')
    for (const port of [flow.a.port, flow.b.port]) if (port) parts.push(`${transport}.port == ${port}`);
  return parts.join(' && ');
}

export function decodeBytes(value: string): Uint8Array {
  const text = atob(value);
  return Uint8Array.from(text, char => char.charCodeAt(0));
}

const sourceNames: [RegExp, string][] = [
  [/^Frame\b/, '原始帧'],
  [/^Reassembled TCP\b/, '重组 TCP'],
  [/^Reassembled (IPv4|IPv6|IP)\b/, '重组 IP 分片'],
  [/^Decrypted (TLS|QUIC|SSL)\b/, '解密内容'],
  [/^(Uncompressed|Decompressed)\b/, '解压内容'],
  [/^De-chunked\b/, '合并分块正文'],
];
export function sourceName(name: string) {
  return sourceNames.find(([pattern]) => pattern.test(name))?.[1] ?? name.replace(/\s*\([\d,]+ bytes?\)$/, '');
}

export type VisibleField = { field: PacketField; path: string; key: string; depth: number };

// 展开状态按字段名称记住，切换数据包后仍展开同样的层级。
export function visibleFields(fields: readonly PacketField[], expanded: ReadonlySet<string>): VisibleField[] {
  const out: VisibleField[] = [];
  const visit = (items: readonly PacketField[], prefix: string, keys: string, depth: number) =>
    items.forEach((field, index) => {
      const path = prefix ? `${prefix}.${index}` : String(index),
        key = `${keys}/${field.name || field.label}`;
      out.push({ field, path, key, depth });
      if (field.children && expanded.has(key)) visit(field.children, path, key, depth + 1);
    });
  visit(fields, '', '', 0);
  return out;
}

// 返回覆盖指定字节的最具体字段，以及需要展开的上级。
export function fieldAt(fields: readonly PacketField[], source: number, offset: number) {
  let best: { path: string; parents: string[]; size: number } | undefined;
  const visit = (items: readonly PacketField[], prefix: string, keys: string, parents: string[]) =>
    items.forEach((field, index) => {
      const path = prefix ? `${prefix}.${index}` : String(index),
        key = `${keys}/${field.name || field.label}`,
        start = field.offset ?? 0,
        size = field.length ?? 0;
      // 帧摘要不对应具体协议字段；同样大小时取更深的一层。
      if (
        field.name !== 'frame' &&
        (field.source ?? 0) === source &&
        size > 0 &&
        offset >= start &&
        offset < start + size &&
        (!best || size <= best.size)
      )
        best = { path, parents, size };
      if (field.children) visit(field.children, path, key, [...parents, key]);
    });
  visit(fields, '', '', []);
  return best;
}

export function fieldByPath(fields: readonly PacketField[], path: string): PacketField | undefined {
  let items: readonly PacketField[] | undefined = fields,
    found: PacketField | undefined;
  for (const index of path.split('.')) {
    found = items?.[Number(index)];
    items = found?.children;
  }
  return found;
}

export function joinFilter(current: string, next: string, operator: '&&' | '||') {
  const left = current.trim();
  if (!left) return next;
  const wrap = (value: string) =>
    /&&|\|\||\band\b|\bor\b/.test(value) && !/^\([^()]*\)$/.test(value) ? `(${value})` : value;
  return `${wrap(left)} ${operator} ${wrap(next)}`;
}

export const decryptedFilter = 'tls && (http || http2 || http3 || websocket)';
export const commonFilters = [
  { value: 'http.request || http.response', label: 'HTTP 请求和响应' },
  { value: 'tls.handshake.type == 1', label: 'TLS 客户端握手（域名）' },
  { value: 'dns', label: 'DNS' },
  { value: 'ssh || rdp || vnc || telnet', label: '远程登录' },
  { value: 'smb || smb2 || ftp || nfs', label: '文件传输' },
  { value: 'mysql || pgsql || tds || redis || mongo', label: '数据库' },
  { value: 'tcp.flags.syn == 1 && tcp.flags.ack == 0', label: '新建 TCP 连接' },
  { value: 'tcp.analysis.flags', label: '重传、乱序等异常' },
  { value: 'icmp || icmpv6', label: 'ICMP' },
];
