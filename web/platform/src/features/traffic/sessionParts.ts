import { decodeUTF8, type ByteRange } from '@starbeacon/shared/evidence.ts';
import type { ByteMark } from '@starbeacon/shared/evidence.ts';
import { locateRule, type LocatedCondition, type RuleReading } from '../alerts/ruleMatch';
import { decodeBytes, type SessionConversation } from './packetView';

// 同一方向连续的内容合并为一段，HTTP 等请求应答协议中即为一条完整报文。
export type SessionPart = {
  number: number;
  server: boolean;
  time?: string;
  bytes: Uint8Array;
  // 可直接阅读的部分，其余为二进制正文。
  textEnd: number;
};

const printable = (byte: number) => byte >= 32 || byte === 9 || byte === 10 || byte === 13;

// 返回开头可读内容的长度。HTTP 报文按头部与正文分开判断，正文可能是图片或加密数据。
export function readableEnd(bytes: Uint8Array): number {
  const limit = Math.min(bytes.length, 64 * 1024);
  let head = -1;
  if (/^(?:[A-Z]{3,12} \S+ HTTP\/|HTTP\/\d)/.test(new TextDecoder().decode(bytes.subarray(0, 512))))
    for (let index = 3; index < limit; index++)
      if (bytes[index] === 10 && bytes[index - 1] === 13 && bytes[index - 2] === 10 && bytes[index - 3] === 13) {
        head = index + 1;
        break;
      }
  const body = Math.max(0, head),
    sample = bytes.subarray(body, body + 4096);
  if (!sample.length) return bytes.length;
  // 允许少量控制字符，常见于行协议的结束符。
  const strange = sample.reduce((count, byte) => count + (printable(byte) ? 0 : 1), 0);
  if (strange <= sample.length * 0.02 && decodeUTF8(trimPartial(sample)).valid) return bytes.length;
  return body;
}
// 取样可能切断多字节字符，去掉末尾不完整的部分再判断。
function trimPartial(bytes: Uint8Array) {
  let end = bytes.length;
  while (end > bytes.length - 4 && end > 0 && (bytes[end - 1]! & 0xc0) === 0x80) end--;
  return end > 0 && bytes[end - 1]! >= 0xc0 ? bytes.subarray(0, end - 1) : bytes;
}

export function sessionParts(conversation: Pick<SessionConversation, 'segments'>): SessionPart[] {
  const parts: { number: number; server: boolean; time?: string; chunks: Uint8Array[] }[] = [];
  for (const segment of conversation.segments) {
    const last = parts.at(-1),
      bytes = decodeBytes(segment.bytes);
    if (last && last.server === segment.server) last.chunks.push(bytes);
    else parts.push({ number: segment.number, server: segment.server, time: segment.time, chunks: [bytes] });
  }
  return parts.map(({ chunks, ...part }) => {
    const bytes = new Uint8Array(chunks.reduce((sum, chunk) => sum + chunk.length, 0));
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.length;
    }
    return { ...part, bytes, textEnd: readableEnd(bytes) };
  });
}

// 在各段中查找规则条件，取条件最集中的一段；数量相同时取离告警时刻最近的一段。
export function locateSession(
  rule: RuleReading | undefined,
  parts: readonly SessionPart[],
  seconds: number,
  flow: { source: string; destination: string },
): { part: number; conditions: LocatedCondition[] } | undefined {
  if (!rule) return;
  let best: { part: number; conditions: LocatedCondition[]; score: number; distance: number } | undefined;
  parts.forEach((part, index) => {
    const conditions = locateRule(rule, { payload: part.bytes }, flow);
    const score = conditions.filter(item => item.place === 'payload' && item.ranges.length).length,
      distance = Math.abs(Number(part.time ?? 0) - seconds);
    if (score && (!best || score > best.score || (score === best.score && distance < best.distance)))
      best = { part: index, conditions, score, distance };
  });
  return best;
}

export const hitMarks = (conditions: readonly LocatedCondition[]): ByteMark[] =>
  conditions
    .filter(item => item.place === 'payload')
    .flatMap(item => item.ranges)
    .map((range: ByteRange) => ({ ...range, kind: 'rule' as const }));
