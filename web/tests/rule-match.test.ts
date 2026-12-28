import { describe, expect, it } from 'vitest';
import {
  conditionName,
  contentBytes,
  frameLayout,
  limitText,
  locateRule,
  matchedNetwork,
  readRule,
} from '../platform/src/features/alerts/ruleMatch';

const encode = (text: string) => Uint8Array.from(text, char => char.charCodeAt(0));
const slice = (bytes: Uint8Array, range?: { offset: number; length: number }) =>
  range && String.fromCharCode(...bytes.subarray(range.offset, range.offset + range.length));
const flow = { source: '203.0.113.7', destination: '192.0.2.10' };
const locate = (rule: string, payload?: Uint8Array, packet?: Uint8Array) =>
  locateRule(readRule(rule)!, { payload, packet }, flow);
const request = encode(
  'POST /login?next=/a HTTP/1.1\r\nHost: Example.COM\r\npw: secret\r\nUser-Agent: Go-http-client/2.0\r\nContent-Length: 9\r\n\r\nuser=root',
);
// 以太网、IPv4、TCP SYN。
const frame = Uint8Array.from([
  ...Array<number>(12).fill(1),
  8,
  0,
  0x45,
  ...Array<number>(8).fill(0),
  6,
  0,
  0,
  203,
  0,
  113,
  7,
  192,
  0,
  2,
  10,
  0x1f,
  0x90,
  0x15,
  0x38,
  ...Array<number>(8).fill(0),
  0x50,
  2,
  0,
  0,
  0,
  0,
  0,
  0,
]);

describe('规则命中定位', () => {
  it('HTTP 条件只在对应的报文部分里查找', () => {
    const [method, header, name, agent] = locate(
      'alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"a\\; b"; flow:established,to_server; http.method; content:"POST"; http.header; content:!".etrade.com|3a|443|0d 0a|"; http.header_names; content:"pw|0d 0a|"; nocase; http.user_agent; content:"Go-http-client/"; nocase; startswith; classtype:bad-unknown; sid:1; rev:2; metadata:confidence High, updated_at 2024_03_12;)',
      request,
    );
    expect(slice(request, method!.ranges[0])).toBe('POST');
    expect(method!.ranges).toHaveLength(1);
    expect(header).toMatchObject({ negated: true, ranges: [] });
    expect(conditionName(header!)).toBe('HTTP 头部不包含');
    expect(slice(request, name!.ranges[0])).toBe('pw:');
    expect(slice(request, agent!.ranges[0])).toBe('Go-http-client/');
    // 主机名在引擎里是小写，正文同名内容不算命中。
    const [host, body] = locate(
      'alert http any any -> any any (http.host; content:"example.com"; http.request_body; content:"root"; sid:2;)',
      request,
    );
    expect(slice(request, host!.ranges[0])).toBe('Example.COM');
    expect(slice(request, body!.ranges[0])).toBe('root');
  });

  it('二进制内容按位置限定逐段定位', () => {
    const payload = Uint8Array.from([0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 0, 1]);
    const [first, second] = locate(
      'alert udp $HOME_NET any -> $EXTERNAL_NET [!3478,1023:] (content:"|00 01|"; depth:2; content:"|21 12 a4 42|"; fast_pattern; distance:2; within:4; sid:3;)',
      payload,
    ).filter(item => item.kind === 'content');
    expect(first!.ranges).toEqual([{ offset: 0, length: 2 }]);
    expect(second!.ranges).toEqual([{ offset: 4, length: 4 }]);
    expect(contentBytes('a|3a 20|\\"b')).toEqual([97, 58, 32, 34, 98]);
  });

  it('域名条件兼容 DNS 标签长度和前置点', () => {
    const dns = encode('\x00\x01\x05files\x08myqcloud\x03com\x00');
    const [query] = locate(
      'alert dns any any -> any any (dns.query; dotprefix; content:".myqcloud.com"; nocase; endswith; sid:4;)',
      dns,
    );
    expect(slice(dns, query!.ranges[0])).toBe('\x08myqcloud\x03com');
    const hello = encode('\x16\x03\x01myqcloud.com\x00');
    const [sni] = locate('alert tls any any -> any any (tls.sni; dotprefix; content:".myqcloud.com"; sid:5;)', hello);
    expect(slice(hello, sni!.ranges[0])).toBe('myqcloud.com');
  });

  it('名单和端口类规则在包头中标出地址、端口与标志', () => {
    const [address, port, flags] = locate(
      'alert tcp [198.51.100.0/24,203.0.113.0/25] any -> $HOME_NET 5432 (flow:to_server; flags:S; threshold: type limit, count 5; sid:6;)',
      undefined,
      frame,
    );
    expect(address).toMatchObject({ matched: '203.0.113.0/25', place: 'packet', ranges: [{ offset: 26, length: 4 }] });
    expect(port).toMatchObject({ text: '5432', ranges: [{ offset: 36, length: 2 }] });
    expect(frame[flags!.ranges[0]!.offset]).toBe(2);
    expect(matchedNetwork('[2001:db8::/32]', '2001:db8::1')).toBe('2001:db8::/32');
    expect(matchedNetwork('[2001:db8::/32]', '203.0.113.7')).toBeUndefined();
    expect(matchedNetwork('$HOME_NET', '203.0.113.7')).toBeUndefined();
  });

  it('表达式命中有上限，不支持的写法只展示原文', () => {
    const [match, broken] = locate(
      'alert http any any -> any any (pcre:"/user=\\w+/Pi"; pcre:"/(?<a>x)(?P>a)/"; sid:7;)',
      request,
    );
    expect(slice(request, match!.ranges[0])).toBe('user=root');
    expect(broken!.ranges).toEqual([]);
    expect(readRule('不是规则')).toBeUndefined();
    expect(frameLayout(Uint8Array.from([1, 2, 3]))).toBeUndefined();
    expect(limitText({ name: 'flow', value: 'established,to_server' })).toEqual({
      label: '连接状态',
      text: '已建立连接，客户端到服务端',
    });
  });
});
