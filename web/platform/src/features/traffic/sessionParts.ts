import type { ByteMark, ByteRange } from '@starbeacon/shared/evidence.ts';
import { locateRule, type LocatedCondition, type RuleReading } from '../alerts/ruleMatch';
import { textCharset } from './httpBody';
import { decodeBytes, type HttpMessage, type SessionConversation } from './packetView';

// 会话中的一段。HTTP 为一条完整报文，其他协议为同一方向上连续的内容。
export type SessionPart = {
  number: number;
  server: boolean;
  time?: string;
  bytes: Uint8Array;
  // 可直接阅读的部分，其余为二进制内容。
  textEnd: number;
  // 头部之后的正文所用的字符集。
  charset: string;
  http?: HttpMessage;
};

export function sessionParts(conversation: Pick<SessionConversation, 'segments'>): SessionPart[] {
  const parts: (Pick<SessionPart, 'number' | 'server' | 'time' | 'http'> & { chunks: Uint8Array[] })[] = [];
  for (const { bytes: raw, ...segment } of conversation.segments) {
    const last = parts.at(-1),
      bytes = decodeBytes(raw);
    if (last && last.server === segment.server && !last.http && !segment.http) last.chunks.push(bytes);
    else parts.push({ ...segment, chunks: [bytes] });
  }
  return parts.map(({ chunks, ...part }) => {
    const bytes = new Uint8Array(chunks.reduce((sum, chunk) => sum + chunk.length, 0));
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.length;
    }
    const head = Math.min(part.http?.head ?? 0, bytes.length),
      charset = part.http?.packed ? undefined : textCharset(bytes.subarray(head), part.http?.charset);
    return { ...part, bytes, textEnd: charset ? bytes.length : head, charset: charset ?? 'utf-8' };
  });
}

// 判断报文是否为指定路径的请求或其响应。
export function forPath(part: SessionPart, path?: string): boolean {
  if (!path || !part.http) return false;
  const line = part.http.request ?? new TextDecoder().decode(part.bytes.subarray(0, Math.min(part.http.head, 8192)));
  return line.split(/\s/, 2)[1] === path;
}

// 在各段中查找规则条件，取条件最集中的一段；数量相同时先取告警所指路径的报文，再取离告警时刻最近的一段。
export function locateSession(
  rule: RuleReading | undefined,
  parts: readonly SessionPart[],
  seconds: number,
  flow: { source: string; destination: string },
  path?: string,
): { part: number; conditions: LocatedCondition[] } | undefined {
  if (!rule) return;
  const closer = closest(seconds, path);
  let best: { part: number; conditions: LocatedCondition[]; score: number } | undefined;
  parts.forEach((part, index) => {
    const conditions = locateRule(rule, { payload: part.bytes }, flow);
    const score = conditions.filter(item => item.place === 'payload' && item.ranges.length).length;
    if (score && (!best || score > best.score || (score === best.score && closer(part, parts[best.part]!))))
      best = { part: index, conditions, score };
  });
  return best;
}

// 比较两段哪一段离告警更近。
export function closest(seconds: number, path?: string) {
  const distance = (part: SessionPart) => Math.abs(Number(part.time ?? 0) - seconds);
  return (part: SessionPart, other: SessionPart) => {
    const own = forPath(part, path);
    return own === forPath(other, path) ? distance(part) < distance(other) : own;
  };
}

export const hitMarks = (conditions: readonly LocatedCondition[]): ByteMark[] =>
  conditions
    .filter(item => item.place === 'payload')
    .flatMap(item => item.ranges)
    .map((range: ByteRange) => ({ ...range, kind: 'rule' as const }));
