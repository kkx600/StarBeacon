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
  return conversation.segments.map(segment => {
    const bytes = decodeBytes(segment.bytes),
      head = Math.min(segment.http?.head ?? 0, bytes.length),
      charset = segment.http?.packed ? undefined : textCharset(bytes.subarray(head), segment.http?.charset);
    return { ...segment, bytes, textEnd: charset ? bytes.length : head, charset: charset ?? 'utf-8' };
  });
}

// 判断报文是否为指定路径的请求或其响应。
export function forPath(part: SessionPart, path?: string): boolean {
  if (!path || !part.http) return false;
  const line = part.http.request ?? new TextDecoder().decode(part.bytes.subarray(0, Math.min(part.http.head, 8192)));
  return line.split(/\s/, 2)[1] === path;
}

// 没有命中位置时显示的一段：先取告警所指路径的报文，再取离告警时刻最近的一段。
export function nearestPart(parts: readonly SessionPart[], seconds: number, path?: string): number {
  const distance = (part: SessionPart) => Math.abs(Number(part.time ?? 0) - seconds);
  let best = 0;
  parts.forEach((part, index) => {
    const own = forPath(part, path),
      other = forPath(parts[best]!, path);
    if (own === other ? distance(part) < distance(parts[best]!) : own) best = index;
  });
  return best;
}
