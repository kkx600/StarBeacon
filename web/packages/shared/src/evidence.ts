export type ByteEvidence =
  | { state: 'available'; kind: 'packet' | 'payload'; bytes: Uint8Array }
  | { state: 'missing' | 'invalid'; message: string };

// 告警同时带有应用载荷和触发告警的数据包。流式检测命中的内容在载荷里，数据包可能只是一个确认包，因此默认取载荷。
export function eveBytes(original: string, prefer: 'payload' | 'packet' = 'payload'): ByteEvidence {
  if (!original) return { state: 'missing', message: '当前记录未提供原始载荷读取权限或字节证据' };
  let value: Record<string, unknown>;
  try {
    const parsed: unknown = JSON.parse(original);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error();
    value = parsed as Record<string, unknown>;
  } catch {
    return { state: 'invalid', message: '原始 EVE 无法解析，不能提取字节证据' };
  }
  const other = prefer === 'payload' ? 'packet' : 'payload',
    kind = value[prefer] ? prefer : value[other] ? other : prefer,
    raw = value[kind];
  if (raw == null || raw === '')
    return { state: 'missing', message: '检测引擎未随事件导出数据包或应用载荷，需查看关联 PCAP' };
  if (
    typeof raw !== 'string' ||
    raw.length > 1398104 ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(raw)
  )
    return { state: 'invalid', message: '字节证据编码无效或超过 1 MiB 展示上限' };
  try {
    const decoded = atob(raw);
    if (decoded.length > 1024 * 1024) return { state: 'invalid', message: '字节证据编码无效或超过 1 MiB 展示上限' };
    return { state: 'available', kind, bytes: Uint8Array.from(decoded, char => char.charCodeAt(0)) };
  } catch {
    return { state: 'invalid', message: '字节证据无法解码' };
  }
}
export function hexRows(bytes: Uint8Array, start = 0, limit = 256): string {
  const offset = Math.max(0, Math.floor(start)),
    end = Math.min(bytes.length, offset + Math.max(0, Math.min(4096, Math.floor(limit))));
  const rows: string[] = [];
  for (let index = offset; index < end; index += 16) {
    const row = bytes.subarray(index, Math.min(index + 16, end));
    const hex = Array.from(row, byte => byte.toString(16).padStart(2, '0'))
      .join(' ')
      .padEnd(47, ' ');
    const text = Array.from(row, byte => (byte >= 32 && byte <= 126 ? String.fromCharCode(byte) : '.')).join('');
    rows.push(`${index.toString(16).padStart(8, '0')}  ${hex}  |${text}|`);
  }
  return rows.join('\n');
}
export function decodeUTF8(bytes: Uint8Array): { valid: boolean; text: string } {
  try {
    return { valid: true, text: new TextDecoder('utf-8', { fatal: true }).decode(bytes) };
  } catch {
    return { valid: false, text: '' };
  }
}

export type ByteRange = { offset: number; length: number };
export type ByteSearch = { offsets: number[]; limited: boolean };
export type ByteMark = ByteRange & { kind: 'rule' | 'search' };
export type ByteFragment = { text: string; kind?: ByteMark['kind'] };

export function byteNeedle(value: string, kind: 'hex' | 'utf8'): Uint8Array {
  if (!value || value.length > 4096) throw new Error('请输入不超过 512 B 的查找内容');
  let result: Uint8Array;
  if (kind === 'hex') {
    const raw = value.trim();
    const tokens = /^(?:[0-9a-fA-F]{2})+$/.test(raw) ? raw.match(/../g)! : raw.split(/(?:\s*:\s*|\s+)/);
    if (!tokens.length || tokens.some(token => !/^[0-9a-fA-F]{2}$/.test(token)))
      throw new Error('HEX 需为完整字节，可连续输入或用空格、冒号分隔');
    result = Uint8Array.from(tokens, token => parseInt(token, 16));
  } else {
    // 不以替换字符搜索非法代理项，也不对证据做大小写或 Unicode 归一化。
    for (const character of value) {
      const point = character.codePointAt(0)!;
      if (point >= 0xd800 && point <= 0xdfff) throw new Error('查找文本包含无效 Unicode 字符');
    }
    result = new TextEncoder().encode(value);
  }
  if (!result.length || result.length > 512) throw new Error('查找内容需为 1–512 B');
  return result;
}

export function findBytes(bytes: Uint8Array, needle: Uint8Array): ByteSearch {
  if (bytes.length > 1024 * 1024 || !needle.length || needle.length > 512) throw new Error('字节查找范围超出限制');
  const offsets: number[] = [],
    prefix = new Uint16Array(needle.length);
  // 前缀表保证重复载荷仍按线性时间查找，保留重叠匹配并限制结果内存。
  for (let index = 1, length = 0; index < needle.length; index++) {
    while (length > 0 && needle[index] !== needle[length]) length = prefix[length - 1]!;
    if (needle[index] === needle[length]) length++;
    prefix[index] = length;
  }
  for (let index = 0, length = 0; index < bytes.length; index++) {
    while (length > 0 && bytes[index] !== needle[length]) length = prefix[length - 1]!;
    if (bytes[index] === needle[length]) length++;
    if (length === needle.length) {
      if (offsets.length === 1000) return { offsets, limited: true };
      offsets.push(index - needle.length + 1);
      length = prefix[length - 1]!;
    }
  }
  return { offsets, limited: false };
}

const validMark = ({ offset, length }: ByteRange) =>
  Number.isInteger(offset) && Number.isInteger(length) && offset >= 0 && length > 0;

// 逐行输出十六进制与可读字符，两侧同步标出命中的字节。后面的标记覆盖前面的。
export function markedHex(bytes: Uint8Array, start: number, limit: number, marks: readonly ByteMark[]): ByteFragment[] {
  start = Number.isFinite(start) ? Math.max(0, Math.floor(start)) : 0;
  const end = Math.min(bytes.length, start + limit),
    kinds = new Array<ByteMark['kind'] | undefined>(Math.max(0, end - start));
  for (const mark of marks)
    if (validMark(mark))
      kinds.fill(mark.kind, Math.max(0, mark.offset - start), Math.max(0, mark.offset + mark.length - start));
  const out: ByteFragment[] = [];
  const push = (text: string, kind?: ByteMark['kind']) => {
    const last = out.at(-1);
    if (last && last.kind === kind) last.text += text;
    else if (text) out.push(kind ? { text, kind } : { text });
  };
  for (let row = start; row < end; row += 16) {
    const stop = Math.min(row + 16, end);
    push((row > start ? '\n' : '') + row.toString(16).padStart(8, '0') + '  ');
    for (let index = row; index < stop; index++) {
      const kind = kinds[index - start];
      push(bytes[index]!.toString(16).padStart(2, '0'), kind);
      if (index + 1 < stop) push(' ', kind === kinds[index + 1 - start] ? kind : undefined);
    }
    push(' '.repeat(47 - ((stop - row) * 3 - 1)) + '  |');
    for (let index = row; index < stop; index++) {
      const byte = bytes[index]!;
      push(byte >= 32 && byte <= 126 ? String.fromCharCode(byte) : '.', kinds[index - start]);
    }
    push('|');
  }
  return out;
}

// 按标记切开后逐段解码；标记落在多字节字符中间时，该处显示替换字符。
export function markedText(bytes: Uint8Array, marks: readonly ByteMark[], charset = 'utf-8'): ByteFragment[] {
  const edges = new Set([0, bytes.length]);
  const valid = marks.filter(validMark);
  for (const mark of valid) {
    edges.add(Math.min(bytes.length, mark.offset));
    edges.add(Math.min(bytes.length, mark.offset + mark.length));
  }
  const points = [...edges].sort((a, b) => a - b),
    decoder = new TextDecoder(charset);
  return points.slice(1).map((end, index) => {
    const start = points[index]!,
      kind = valid.filter(mark => mark.offset <= start && mark.offset + mark.length >= end).at(-1)?.kind,
      text = decoder.decode(bytes.subarray(start, end));
    return kind ? { text, kind } : { text };
  });
}

// 以可打印字符为主的内容适合直接按文本阅读。
export function readableText(bytes: Uint8Array): boolean {
  if (!bytes.length || !decodeUTF8(bytes).valid) return false;
  const sample = bytes.subarray(0, 4096);
  return sample.every(byte => byte >= 32 || byte === 9 || byte === 10 || byte === 13);
}
