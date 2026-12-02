import type { SearchRequest } from '@starbeacon/shared/types.ts';

const severityWords = { 严重: 'critical', 高危: 'high', 中危: 'medium', 低危: 'low' } as const;
const periodPattern = /(?:最近|过去|近)\s*(\d{1,3})\s*(小时|天)/u;
const explicitFields =
  /(?:源|目的|目标)(?:\s*IP|地址|端口)|(?:应用|传输)?协议|请求(?:方法|路径)|规则\s*(?:编号|SID)|排除|并且|或者|或|且|同时/u;

function filterExpression(text: string): string {
  const quoted: string[] = [];
  const tokens = text
    .replace(/[“"]([^”"]+)[”"]/gu, (_match, value: string) => `\uE000${quoted.push(value) - 1}\uE001`)
    .replace(periodPattern, '')
    .replace(/^(?:请|帮我|检索|搜索|查找|查询|查看)+\s*/u, '')
    .replace(/(?:的\s*)?告警|[。？！!?]$/gu, '')
    .replace(/^\s*的\s*/u, '')
    .replace(/^[\s，、]+|[\s，、]+$/gu, '')
    .split(/\s*(并且|或者|同时|且|或|，|、)\s*/u);
  if (tokens.length > 23) throw new Error('请缩短检索描述。');
  return tokens
    .map((token, index) => {
      if (index % 2 !== 0) return token === '或' || token === '或者' ? ' || ' : ' && ';
      const part = token.trim();
      const excluded = /^排除\s*/u.test(part);
      const condition = part.replace(/^排除\s*/u, '').trim();
      const expression = filterCondition(condition, quoted);
      if (!expression) throw new Error('无法识别该筛选条件，请写明字段和具体值。');
      return excluded ? `!(${expression})` : expression;
    })
    .join('');
}

function filterCondition(text: string, quoted: readonly string[]): string | undefined {
  const level = severityWords[text as keyof typeof severityWords];
  if (level) return `severity == "${level}"`;
  const endpoint = text.match(
    /^(源|目的|目标)\s*(IP(?:地址)?|地址|端口)\s*(?:是|为|等于|属于|[:：])?\s*([a-f0-9.:]+(?:\/\d{1,3})?)$/iu,
  );
  if (endpoint) {
    const side = endpoint[1] === '源' ? 'source' : 'destination';
    const value = endpoint[3];
    if (endpoint[2] === '端口') {
      if (!/^\d{1,5}$/u.test(value) || Number(value) > 65535) return;
      return `${side}.port == ${Number(value)}`;
    }
    const address = JSON.stringify(value);
    return value.includes('/') ? `${side}.ip in {${address}}` : `${side}.ip == ${address}`;
  }
  const protocol = text.match(/^(应用|传输)?协议\s*(?:是|为|[:：])?\s*([a-z0-9-]{1,24})$/iu);
  if (protocol) {
    const value = protocol[2].toLowerCase();
    const transport = protocol[1] === '传输' || (protocol[1] !== '应用' && /^(tcp|udp|icmpv6?)$/u.test(value));
    return `${transport ? 'network.transport' : 'network.protocol'} == "${value}"`;
  }
  const method = text.match(/^(?:HTTP\s*)?请求方法\s*(?:是|为|[:：])?\s*([a-z]{1,16})$/iu);
  if (method) return `http.method == "${method[1].toUpperCase()}"`;
  const sid = text.match(/^规则\s*(?:SID|编号)\s*(?:是|为|[:：])?\s*(\d{1,10})$/iu);
  if (sid) return `rule.id == "${sid[1]}"`;
  const phrase = text.match(/^(请求路径|规则名称)\s*(包含|等于|是|为|[:：])?\s*\uE000(\d{1,2})\uE001$/u);
  if (phrase && quoted[Number(phrase[3])] !== undefined) {
    return `${phrase[1] === '请求路径' ? 'http.path' : 'rule.name'} ${phrase[2] === '包含' ? 'contains' : '=='} ${JSON.stringify(quoted[Number(phrase[3])])}`;
  }
  return;
}

export function naturalAlertQuery(input: string, end = new Date()): SearchRequest {
  const text = input.trim();
  if (!text || new TextEncoder().encode(text).length > 256) throw new Error('请输入不超过 256 字节的检索描述。');
  const quoted = text.match(/[“"]([^”"]+)[”"]/u);
  const filters = text.replace(/[“"][^”"]+[”"]/gu, '');
  const period = filters.match(periodPattern);
  const hours = period ? Number(period[1]) * (period[2] === '天' ? 24 : 1) : 24;
  if (hours < 1 || hours > 31 * 24) throw new Error('检索时间须在 1 小时至 31 天之间。');
  const advanced = explicitFields.test(filters);
  const severities = Object.entries(severityWords).filter(([name]) => filters.includes(name));
  if (!advanced && severities.length > 1) throw new Error('请用“或”连接多个告警级别。');
  const keyword =
    quoted?.[1]?.trim() ??
    filters
      .replace(/(?:请|帮我|检索|搜索|查找|查询|查看|告警|包含|关键字|关键词|规则名称|[：:，。？！、？!])/gu, '')
      .replace(/(?:最近|过去|近)\s*\d{1,3}\s*(小时|天)/gu, '')
      .replace(/严重|高危|中危|低危/gu, '')
      .replace(/^\s*的\s*|\s*的\s*$/gu, '')
      .trim();
  return {
    start: new Date(end.getTime() - hours * 3600000).toISOString(),
    end: end.toISOString(),
    page: 1,
    page_size: 10,
    keyword: advanced ? '' : keyword,
    source_ip: '',
    destination_ip: '',
    protocol: '',
    method: '',
    path: '',
    severity: advanced ? '' : (severities[0]?.[1] ?? ''),
    ...(advanced ? { filter: filterExpression(text) } : {}),
  };
}
