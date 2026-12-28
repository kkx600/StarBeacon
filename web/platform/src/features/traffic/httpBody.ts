import { formatBytes } from '@starbeacon/shared/utils/format.ts';
import type { HttpMessage } from './packetView';

const printable = (byte: number) => byte >= 32 || byte === 9 || byte === 10 || byte === 13;
const decodes = (bytes: Uint8Array, charset: string) => {
  try {
    new TextDecoder(charset, { fatal: true }).decode(bytes);
    return true;
  } catch {
    return false;
  }
};

// 判断内容能否按文本阅读，返回所用的字符集。没有声明或声明有误时依次尝试 UTF-8 和 GB18030。
export function textCharset(bytes: Uint8Array, declared = ''): string | undefined {
  const sample = bytes.subarray(0, 4096);
  // 允许少量控制字符，常见于行协议的结束符。
  const strange = sample.reduce((count, byte) => count + (printable(byte) ? 0 : 1), 0);
  if (strange > sample.length * 0.02) return;
  // 取样可能切断多字节字符，依次去掉末尾几个字节再判断。
  const cut = sample.length < bytes.length ? 4 : 1;
  for (const charset of ['utf-8', declared, 'gb18030'])
    for (let tail = 0; charset && tail < cut; tail++)
      if (decodes(sample.subarray(0, sample.length - tail), charset)) return charset;
  return;
}

const signatures: [number[], string][] = [
  [[0x4d, 0x5a], 'Windows 可执行文件'],
  [[0x7f, 0x45, 0x4c, 0x46], 'Linux 可执行文件'],
  [[0xca, 0xfe, 0xba, 0xbe], 'Java 类文件'],
  [[0xac, 0xed, 0x00, 0x05], 'Java 序列化数据'],
  [[0x50, 0x4b, 0x03, 0x04], 'ZIP 压缩包（也可能是 Office 文档、JAR 或 APK）'],
  [[0x1f, 0x8b], 'gzip 压缩数据'],
  [[0x28, 0xb5, 0x2f, 0xfd], 'Zstandard 压缩数据'],
  [[0xfd, 0x37, 0x7a, 0x58, 0x5a], 'XZ 压缩数据'],
  [[0x42, 0x5a, 0x68], 'bzip2 压缩数据'],
  [[0x37, 0x7a, 0xbc, 0xaf], '7z 压缩包'],
  [[0x52, 0x61, 0x72, 0x21], 'RAR 压缩包'],
  [[0x21, 0x3c, 0x61, 0x72, 0x63, 0x68, 0x3e], 'Debian 软件包或静态库'],
  [[0x25, 0x50, 0x44, 0x46], 'PDF 文档'],
  [[0x89, 0x50, 0x4e, 0x47], 'PNG 图片'],
  [[0xff, 0xd8, 0xff], 'JPEG 图片'],
  [[0x47, 0x49, 0x46, 0x38], 'GIF 图片'],
];
const images: Record<string, string> = { 'PNG 图片': 'image/png', 'JPEG 图片': 'image/jpeg', 'GIF 图片': 'image/gif' };

export type BinaryKind = { label: string; image?: string; sealed?: boolean };

// 由开头字节识别二进制正文，识别不出时按数据的随机程度判断是否为加密或压缩内容。
export function binaryKind(bytes: Uint8Array): BinaryKind {
  const found = signatures.find(([magic]) => magic.every((byte, index) => bytes[index] === byte));
  if (found) return { label: found[1], image: images[found[1]] };
  if ([0x15, 0x16, 0x17, 0x19].includes(bytes[0]!) && bytes[1] === 0xf1 && (bytes[2] === 0x03 || bytes[2] === 0x04))
    return { label: '微信 mmtls 加密数据，没有密钥无法阅读', sealed: true };
  const sample = bytes.subarray(0, 64 * 1024);
  if (sample.length >= 1024) {
    const counts = new Uint32Array(256);
    for (const byte of sample) counts[byte]!++;
    let entropy = 0;
    for (const count of counts) if (count) entropy -= (count / sample.length) * Math.log2(count / sample.length);
    if (entropy > 7.5) return { label: '二进制内容，看起来是加密或压缩数据', sealed: true };
  }
  return { label: '二进制内容' };
}

// 取出二进制内容中连续的可读字符，便于发现路径、命令和域名。
export function readableStrings(bytes: Uint8Array, least = 6, most = 40): string[] {
  const out: string[] = [];
  let start = 0;
  const end = Math.min(bytes.length, 256 * 1024);
  for (let index = 0; index <= end && out.length < most; index++) {
    if (index < end && bytes[index]! >= 32 && bytes[index]! < 127) continue;
    if (index - start >= least) out.push(String.fromCharCode(...bytes.subarray(start, Math.min(index, start + 512))));
    start = index + 1;
  }
  return out;
}

// 只调整缩进，不解析再生成，数字精度、重复字段和转义都保持原样。
export function indentJSON(text: string): string | undefined {
  try {
    if (typeof JSON.parse(text) !== 'object') return;
  } catch {
    return;
  }
  const tokens = text.match(/"(?:[^"\\]|\\.)*"|[[\]{},:]|[^\s"[\]{},:]+/g) ?? [];
  let out = '',
    depth = 0;
  const line = () => '\n' + '  '.repeat(depth);
  for (let index = 0; index < tokens.length; index++) {
    const token = tokens[index]!,
      next = tokens[index + 1];
    if (token === '{' || token === '[') {
      if (next === '}' || next === ']') out += token + tokens[++index];
      else {
        // 层级极深的内容会让缩进远大于正文本身。
        if (++depth > 64) return;
        out += token + line();
      }
    } else if (token === '}' || token === ']') {
      depth--;
      out += line() + token;
    } else out += token === ',' ? token + line() : token === ':' ? ': ' : token;
  }
  return out;
}

// 便于阅读的正文。没有可以整理的格式时返回空，由调用方显示原文。
export function readableBody(text: string, type = ''): string | undefined {
  if (text.length > 512 * 1024) return;
  if (/json/.test(type) || /^\s*[[{]/.test(text)) return indentJSON(text);
  if (type === 'application/x-www-form-urlencoded' && /^[^\s=&]+=/.test(text)) {
    const fields = text.trim().split('&');
    const decode = (value: string) => {
      try {
        return decodeURIComponent(value.replaceAll('+', ' '));
      } catch {
        return value;
      }
    };
    return fields
      .map(field => {
        const at = field.indexOf('=');
        return at < 0 ? decode(field) : `${decode(field.slice(0, at))} = ${decode(field.slice(at + 1))}`;
      })
      .join('\n');
  }
  return;
}

const packings: Record<string, string> = { br: 'Brotli', zstd: 'Zstandard', gzip: 'gzip', 'x-gzip': 'gzip' };

// 说明正文的类型、大小和完整程度。没有正文时说明原因，请求本来就没有正文的不提示。
export function bodyNotes(http: HttpMessage, head: string, size: number): { title: string; warning: string } {
  const status = Number(head.match(/^HTTP\/\d\.\d (\d{3})/)?.[1] ?? 0),
    declared = http.declared ? `，头部声明 ${formatBytes(http.declared)}` : '';
  if (http.body === 'missing') return { title: '', warning: `抓取的数据里没有这条报文的正文${declared}` };
  if (http.body === 'none') {
    if (!status) return { title: '', warning: '' };
    if (status === 304) return { title: '没有正文：内容没有变化，由客户端使用本地缓存', warning: '' };
    if (http.request?.toUpperCase().startsWith('HEAD ')) return { title: '没有正文：HEAD 请求只返回头部', warning: '' };
    return { title: '没有正文', warning: '' };
  }
  const packing = packings[http.encoding ?? ''] ?? http.encoding;
  const title = [
    '正文',
    http.type,
    packing && packing !== 'identity' && !http.packed ? `${packing} 已解压` : '',
    formatBytes(size),
  ]
    .filter(Boolean)
    .join(' · ');
  const warnings: string[] = [];
  if (http.body === 'partial') warnings.push(`正文只抓到 ${formatBytes(http.captured ?? size)}${declared}`);
  if (http.packed) warnings.push(`正文使用 ${packing} 压缩，没能解开，以下为压缩数据`);
  if (http.limited) warnings.push('解压后的内容过长，只保留开头');
  return { title, warning: warnings.join('；') };
}
