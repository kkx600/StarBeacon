import type { ByteRange } from '@starbeacon/shared/evidence.ts';

// 解析一条 Suricata 规则，并在告警携带的字节中找出每个条件对应的位置，用于说明规则为什么命中。
// 只用于展示：引擎对缓冲区做过规范化，找不到位置不代表条件没有成立。
export type ConditionKind = 'content' | 'pcre' | 'address' | 'port' | 'flags';
export interface RuleCondition {
  kind: ConditionKind;
  // 条件原文，不可打印字节写成 |xx|。
  text: string;
  buffer: string;
  negated: boolean;
  nocase: boolean;
  modifiers: string[];
}
export interface RuleReading {
  action: string;
  protocol: string;
  source: string;
  sourcePort: string;
  direction: string;
  destination: string;
  destinationPort: string;
  conditions: RuleCondition[];
  // 不对应具体字节的限定，例如连接方向和计数阈值。
  limits: { name: string; value: string }[];
  classtype: string;
  references: string[];
  metadata: Record<string, string>;
}
export interface LocatedCondition extends RuleCondition {
  // 该条件在哪份内容里定位：还原的会话、告警携带的载荷或触发数据包。
  place: 'session' | 'payload' | 'packet';
  ranges: ByteRange[];
  // 地址条件命中的具体网段。
  matched?: string;
}

const legacyBuffers: Record<string, string> = {
  http_uri: 'http.uri',
  http_raw_uri: 'http.uri.raw',
  http_method: 'http.method',
  http_header: 'http.header',
  http_raw_header: 'http.header.raw',
  http_cookie: 'http.cookie',
  http_user_agent: 'http.user_agent',
  http_host: 'http.host',
  http_client_body: 'http.request_body',
  http_server_body: 'http.response_body',
  http_stat_code: 'http.stat_code',
  http_stat_msg: 'http.stat_msg',
  file_data: 'file.data',
};
const limitNames = ['flow', 'threshold', 'detection_filter', 'dsize', 'flowbits', 'xbits', 'app-layer-event', 'itype'];

export function ruleOptions(text: string): { name: string; value: string }[] {
  const open = text.indexOf('('),
    close = text.lastIndexOf(')');
  if (open < 0 || close < open) return [];
  const out: { name: string; value: string }[] = [];
  let start = open + 1,
    quoted = false;
  for (let index = start; index < close; index++) {
    const char = text[index];
    if (char === '\\') index++;
    else if (char === '"') quoted = !quoted;
    else if (char === ';' && !quoted) {
      const option = text.slice(start, index).trim();
      start = index + 1;
      const colon = option.indexOf(':');
      if (option)
        out.push(
          colon < 0
            ? { name: option, value: '' }
            : { name: option.slice(0, colon).trim(), value: option.slice(colon + 1).trim() },
        );
    }
  }
  return out;
}

export function readRule(text: string): RuleReading | undefined {
  const header = text.slice(0, Math.max(0, text.indexOf('('))).trim();
  const match =
    /^(\S+)\s+(\S+)\s+(\[[^\]]*\]|\S+)\s+(\[[^\]]*\]|\S+)\s+(->|<>|=>)\s+(\[[^\]]*\]|\S+)\s+(\[[^\]]*\]|\S+)$/.exec(
      header,
    );
  if (!match) return;
  const [, action, protocol, source, sourcePort, direction, destination, destinationPort] =
    match as unknown as string[];
  const reading: RuleReading = {
    action: action!,
    protocol: protocol!,
    source: source!,
    sourcePort: sourcePort!,
    direction: direction!,
    destination: destination!,
    destinationPort: destinationPort!,
    conditions: [],
    limits: [],
    classtype: '',
    references: [],
    metadata: {},
  };
  let buffer = '',
    last: RuleCondition | undefined;
  for (const { name, value } of ruleOptions(text)) {
    if (name === 'content' || name === 'uricontent' || name === 'pcre') {
      const quoted = /^(!?)\s*"([\s\S]*)"$/.exec(value);
      if (!quoted) continue;
      last = {
        kind: name === 'pcre' ? 'pcre' : 'content',
        text: quoted[2]!,
        buffer: name === 'uricontent' ? 'http.uri' : buffer,
        negated: quoted[1] === '!',
        nocase: false,
        modifiers: [],
      };
      reading.conditions.push(last);
    } else if (legacyBuffers[name]) {
      if (last && !buffer) last.buffer = legacyBuffers[name];
    } else if (name === 'pkt_data') buffer = '';
    else if (!value && /^[a-z0-9_-]+\.[a-z0-9_.-]+$/.test(name)) buffer = name;
    else if (name === 'nocase') {
      if (last) last.nocase = true;
    } else if (['depth', 'offset', 'distance', 'within', 'startswith', 'endswith'].includes(name)) {
      last?.modifiers.push(value ? `${name}:${value}` : name);
    } else if (name === 'flags')
      reading.conditions.push({ kind: 'flags', text: value, buffer: '', negated: false, nocase: false, modifiers: [] });
    else if (limitNames.includes(name)) reading.limits.push({ name, value });
    else if (name === 'classtype') reading.classtype = value;
    else if (name === 'reference') reading.references.push(value);
    else if (name === 'metadata')
      for (const item of value.split(',')) {
        const [key, ...rest] = item.trim().split(/\s+/);
        if (key) reading.metadata[key] = rest.join(' ');
      }
  }
  return reading;
}

type Pattern = (number | null)[];
// 把 content 写法转为字节；null 表示任意字节。
export function contentBytes(text: string): Pattern {
  const out: Pattern = [];
  const encoder = new TextEncoder();
  let hex = false,
    digits = '';
  for (let index = 0; index < text.length; index++) {
    const char = text[index]!;
    if (char === '|') {
      hex = !hex;
      digits = '';
    } else if (hex) {
      if (/[0-9a-fA-F]/.test(char)) digits += char;
      if (digits.length === 2) {
        out.push(parseInt(digits, 16));
        digits = '';
      }
    } else if (char === '\\' && index + 1 < text.length) out.push(...encoder.encode(text[++index]!));
    else {
      const point = String.fromCodePoint(text.codePointAt(index)!);
      out.push(...encoder.encode(point));
      index += point.length - 1;
    }
  }
  return out;
}

const lower = (byte: number) => (byte >= 65 && byte <= 90 ? byte + 32 : byte);
function occurrences(bytes: Uint8Array, pattern: Pattern, nocase: boolean, from: number, to: number): number[] {
  const out: number[] = [];
  const wanted = nocase ? pattern.map(byte => (byte === null ? null : lower(byte))) : pattern;
  for (let start = Math.max(0, from); start + wanted.length <= to && out.length < 50; start++) {
    let index = 0;
    while (index < wanted.length) {
      const byte = bytes[start + index]!;
      if (wanted[index] !== null && wanted[index] !== (nocase ? lower(byte) : byte)) break;
      index++;
    }
    if (index === wanted.length) out.push(start);
  }
  return out;
}

const latin1 = (bytes: Uint8Array) => {
  let out = '';
  for (let index = 0; index < bytes.length; index += 8192)
    out += String.fromCharCode(...bytes.subarray(index, index + 8192));
  return out;
};

// HTTP/1 报文各部分的字节范围。载荷不是从报文开头导出时返回空。
function httpParts(bytes: Uint8Array): Record<string, [number, number]> {
  const text = latin1(bytes.subarray(0, 64 * 1024));
  const line = /^([A-Z]{3,12}) (\S+) HTTP\/1\.[01]\r\n|^HTTP\/1\.[01] (\d{3}) ?([^\r\n]*)\r\n/.exec(text);
  if (!line) return {};
  const parts: Record<string, [number, number]> = { 'http.request_line': [0, line[0].length - 2] };
  if (line[1]) {
    parts['http.method'] = [0, line[1].length];
    const uri: [number, number] = [line[1].length + 1, line[1].length + 1 + line[2]!.length];
    parts['http.uri'] = parts['http.uri.raw'] = uri;
  } else {
    parts['http.stat_code'] = [9, 12];
    parts['http.stat_msg'] = [13, 13 + line[4]!.length];
  }
  const gap = text.indexOf('\r\n\r\n'),
    end = gap < 0 ? text.length : gap + 2;
  parts['http.header'] = parts['http.header.raw'] = parts['http.header_names'] = [line[0].length - 2, end];
  if (gap >= 0) {
    const body: [number, number] = [gap + 4, bytes.length];
    parts['http.request_body'] = parts['http.response_body'] = parts['file.data'] = body;
  }
  const named: Record<string, string> = {
    host: 'http.host',
    'user-agent': 'http.user_agent',
    cookie: 'http.cookie',
    'set-cookie': 'http.cookie',
    referer: 'http.referer',
    accept: 'http.accept',
    'content-type': 'http.content_type',
    'content-length': 'http.content_len',
    connection: 'http.connection',
    server: 'http.server',
    location: 'http.location',
  };
  let offset = line[0].length;
  for (const header of text.slice(offset, end).split('\r\n')) {
    const colon = header.indexOf(':'),
      key = named[header.slice(0, Math.max(0, colon)).toLowerCase()];
    if (key && !parts[key]) parts[key] = [offset + colon + 1, offset + header.length];
    offset += header.length + 2;
  }
  return parts;
}

const modifier = (condition: RuleCondition, name: string) => {
  const found = condition.modifiers.find(item => item.startsWith(name + ':'));
  const value = found === undefined ? NaN : Number(found.slice(name.length + 1));
  return Number.isInteger(value) ? value : undefined;
};

function locateContent(
  condition: RuleCondition,
  bytes: Uint8Array,
  parts: Record<string, [number, number]>,
  previous: number,
): ByteRange[] {
  let pattern = contentBytes(condition.text);
  if (!pattern.length) return [];
  const { buffer } = condition;
  if (!buffer) {
    // 没有指定缓冲区的内容按规则给出的位置限定查找，限定对不上时再在全部载荷里找。
    const distance = modifier(condition, 'distance'),
      within = modifier(condition, 'within'),
      relative = distance !== undefined || within !== undefined;
    const from = relative ? previous + (distance ?? 0) : (modifier(condition, 'offset') ?? 0);
    const span = relative ? within : modifier(condition, 'depth');
    const exact = occurrences(
      bytes,
      pattern,
      condition.nocase,
      from,
      span === undefined ? bytes.length : Math.min(bytes.length, from + span),
    );
    const found = exact.length ? exact.slice(0, 1) : occurrences(bytes, pattern, condition.nocase, 0, bytes.length);
    return found.slice(0, 20).map(offset => ({ offset, length: pattern.length }));
  }
  const [from, to] = parts[buffer] ?? [0, bytes.length];
  if (buffer === 'http.header_names') {
    // 该缓冲区只有头部名称，原文里名称后面跟的是冒号。
    if (pattern.at(-2) === 13 && pattern.at(-1) === 10) pattern = [...pattern.slice(0, -2), 58];
  } else if (buffer.startsWith('dns.')) pattern = pattern.map(byte => (byte === 46 ? null : byte));
  const nocase = condition.nocase || buffer === 'http.host' || buffer === 'http.header_names';
  let found = occurrences(bytes, pattern, nocase, from, to);
  // dotprefix 会在缓冲区前补一个点，域名正好相等时原文没有这个点。
  if (!found.length && condition.text.startsWith('.')) {
    pattern = pattern.slice(1);
    found = occurrences(bytes, pattern, nocase, from, to);
  }
  return found.slice(0, 20).map(offset => ({ offset, length: pattern.length }));
}

const patternLimit = 64 * 1024;
function locatePattern(
  condition: RuleCondition,
  bytes: Uint8Array,
  parts: Record<string, [number, number]>,
): ByteRange[] {
  const match = /^\/([\s\S]*)\/([A-Za-z]*)$/.exec(condition.text);
  if (!match) return [];
  const [from, to] = parts[condition.buffer] ?? [0, bytes.length];
  try {
    const flags = 'g' + [...'ims'].filter(flag => match[2]!.includes(flag)).join('');
    const expression = new RegExp(match[1]!, flags);
    const text = latin1(bytes.subarray(from, Math.min(to, from + patternLimit)));
    const out: ByteRange[] = [];
    for (const hit of text.matchAll(expression)) {
      if (hit[0].length) out.push({ offset: from + hit.index, length: hit[0].length });
      if (out.length === 20) break;
    }
    return out;
  } catch {
    // PCRE 的部分写法浏览器不支持，只展示条件原文。
    return [];
  }
}

// 以太网帧内各字段的位置。
export function frameLayout(bytes: Uint8Array) {
  let offset = 12,
    type = ((bytes[offset] ?? 0) << 8) | (bytes[offset + 1] ?? 0);
  while (type === 0x8100 || type === 0x88a8) {
    offset += 4;
    type = ((bytes[offset] ?? 0) << 8) | (bytes[offset + 1] ?? 0);
  }
  const network = offset + 2;
  if (type === 0x0800 && bytes[network]! >> 4 === 4) {
    const transport = network + (bytes[network]! & 15) * 4;
    return {
      source: { offset: network + 12, length: 4 },
      destination: { offset: network + 16, length: 4 },
      transport,
      protocol: bytes[network + 9]!,
    };
  }
  if (type === 0x86dd && bytes[network]! >> 4 === 6)
    return {
      source: { offset: network + 8, length: 16 },
      destination: { offset: network + 24, length: 16 },
      transport: network + 40,
      protocol: bytes[network + 6]!,
    };
}

function addressBits(value: string): bigint | undefined {
  if (/^\d+\.\d+\.\d+\.\d+$/.test(value)) {
    const parts = value.split('.').map(Number);
    return parts.every(part => part < 256) ? parts.reduce((sum, part) => (sum << 8n) | BigInt(part), 0n) : undefined;
  }
  if (!value.includes(':')) return;
  const [head = '', tail] = value.split('::');
  const left = head ? head.split(':') : [],
    right = tail ? tail.split(':') : [];
  if (tail === undefined ? left.length !== 8 : left.length + right.length > 7) return;
  const groups = [...left, ...Array<string>(8 - left.length - right.length).fill('0'), ...right];
  return groups.every(group => /^[0-9a-fA-F]{1,4}$/.test(group))
    ? groups.reduce((sum, group) => (sum << 16n) | BigInt('0x' + group), 0n)
    : undefined;
}

// 返回地址列表中包含该地址的条目；变量和排除项不参与。
export function matchedNetwork(list: string, address: string): string | undefined {
  const target = addressBits(address);
  if (target === undefined) return;
  const width = address.includes(':') ? 128 : 32;
  for (const item of list.replaceAll(/[[\]\s]/g, '').split(',')) {
    const [base = '', bits] = item.split('/');
    if (!base || base.includes(':') !== address.includes(':')) continue;
    const network = addressBits(base),
      prefix = bits === undefined ? width : Number(bits);
    if (network === undefined || !Number.isInteger(prefix) || prefix < 0 || prefix > width) continue;
    const shift = BigInt(width - prefix);
    if (network >> shift === target >> shift) return item;
  }
}

const specific = (value: string) => value !== 'any' && !value.includes('$');

export function locateRule(
  rule: RuleReading,
  evidence: { payload?: Uint8Array; packet?: Uint8Array },
  flow: { source: string; destination: string },
): LocatedCondition[] {
  const out: LocatedCondition[] = [];
  const frame = evidence.packet && frameLayout(evidence.packet);
  const plain = { buffer: '', negated: false, nocase: false, modifiers: [] };
  for (const [list, side] of [
    [rule.source, 'source'],
    [rule.destination, 'destination'],
  ] as const) {
    if (!specific(list)) continue;
    // 双向规则的两侧都可能与告警的来源对应。
    const swapped = rule.direction === '<>' && !matchedNetwork(list, flow[side]);
    const actual = swapped ? (side === 'source' ? 'destination' : 'source') : side;
    const matched = matchedNetwork(list, flow[actual]);
    out.push({
      ...plain,
      kind: 'address',
      text: matched ?? list,
      matched,
      buffer: actual,
      place: 'packet',
      ranges: matched && frame ? [frame[actual]] : [],
    });
  }
  for (const [port, side] of [
    [rule.sourcePort, 'source'],
    [rule.destinationPort, 'destination'],
  ] as const)
    if (specific(port))
      out.push({
        ...plain,
        kind: 'port',
        text: port,
        buffer: side,
        place: 'packet',
        ranges: frame ? [{ offset: frame.transport + (side === 'source' ? 0 : 2), length: 2 }] : [],
      });
  const bytes = evidence.payload ?? evidence.packet;
  const place = evidence.payload ? 'payload' : 'packet';
  const parts = evidence.payload ? httpParts(evidence.payload) : {};
  let previous = 0;
  for (const condition of rule.conditions) {
    if (condition.kind === 'flags') {
      out.push({
        ...condition,
        place: 'packet',
        ranges: frame?.protocol === 6 ? [{ offset: frame.transport + 13, length: 1 }] : [],
      });
      continue;
    }
    const ranges =
      condition.negated || !bytes
        ? []
        : condition.kind === 'pcre'
          ? locatePattern(condition, bytes, parts)
          : locateContent(condition, bytes, parts, previous);
    if (ranges[0]) previous = ranges[0].offset + ranges[0].length;
    out.push({ ...condition, place, ranges });
  }
  return out;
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
export function conditionName(condition: RuleCondition): string {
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
