import type { ShallowRef } from 'vue';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createMemoryHistory, createRouter } from 'vue-router';
import { registerAnt } from '../packages/shared/src/ant';
import type { Principal } from '../packages/shared/src/types';
import { protocolSections } from '../platform/src/features/alerts/protocolFields';
import { readRule } from '../platform/src/features/alerts/ruleMatch';
import CommunicationContent from '../platform/src/features/traffic/CommunicationContent.vue';
import {
  binaryKind,
  bodyNotes,
  indentJSON,
  readableBody,
  readableStrings,
  textCharset,
} from '../platform/src/features/traffic/httpBody';
import type { HttpMessage, SessionConversation } from '../platform/src/features/traffic/packetView';
import { hitMarks, locateSession, sessionParts } from '../platform/src/features/traffic/sessionParts';
import { session } from '../platform/src/session';
import { principal } from './fixtures';

const { request } = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('../platform/src/session', async () => ({
  session: { api: { request }, current: (await import('vue')).shallowRef(null) },
}));

const base64 = (value: string | Uint8Array) => Buffer.from(value).toString('base64');
const bytes = (value: string) => new TextEncoder().encode(value);
const post = 'POST /shell.php HTTP/1.1\r\nHost: example.test\r\nContent-Length: 10\r\n\r\ncmd=whoami';
const rule = readRule(
  'alert http any any -> any any (msg:"命令执行"; http.uri; content:"/shell.php"; http.request_body; content:"cmd="; sid:9900001; rev:1;)',
)!;
const conversation: SessionConversation = {
  protocol: 'HTTP',
  protocols: ['HTTP'],
  packets: 12,
  started_at: '2026-10-03T01:00:00Z',
  client: { address: '192.0.2.1', port: '5000', bytes: post.length },
  server: { address: '198.51.100.2', port: '80', bytes: 60 },
  segments: [
    { number: 4, server: false, time: '0.1', bytes: base64('GET / HTTP/1.1\r\nHost: example.test\r\n\r\n') },
    { number: 6, server: true, time: '0.2', bytes: base64('HTTP/1.1 200 OK\r\n\r\nhello') },
    { number: 8, server: false, time: '1.0', bytes: base64(post.slice(0, 30)) },
    { number: 9, server: false, time: '1.1', bytes: base64(post.slice(30)) },
    { number: 11, server: true, time: '1.2', bytes: base64('HTTP/1.1 200 OK\r\n\r\nuid=0(root)') },
  ],
  origin: { kind: 'archive', archives: ['packet_1'] },
} as SessionConversation;

describe('会话还原的数据处理', () => {
  it('同一方向连续的内容合并为一条完整报文', () => {
    const parts = sessionParts(conversation);
    expect(parts.map(part => [part.number, part.server])).toEqual([
      [4, false],
      [6, true],
      [8, false],
      [11, true],
    ]);
    expect(new TextDecoder().decode(parts[2]!.bytes)).toBe(post);
  });
  it('每条 HTTP 报文单独成段，正文是二进制时在正文处分开', () => {
    const head = 'HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n',
      image = Uint8Array.from({ length: 200 }, (_, index) => (index * 37) % 256),
      http: HttpMessage = { head: head.length, body: 'complete', type: 'image/png' };
    const parts = sessionParts({
      segments: [
        { number: 1, server: true, bytes: base64(Uint8Array.from([...bytes(head), ...image])), http },
        { number: 1, server: true, bytes: base64(head), http: { ...http, body: 'missing' } },
        { number: 2, server: true, bytes: base64(image) },
        { number: 3, server: true, bytes: base64('后续') },
      ],
    });
    expect(parts.map(part => [part.number, part.textEnd])).toEqual([
      [1, head.length],
      [1, head.length],
      [2, 0],
    ]);
  });
  it('在条件最集中的报文里标出命中位置，没有命中时不标记', () => {
    const parts = sessionParts(conversation),
      flow = { source: '192.0.2.1', destination: '198.51.100.2' };
    const found = locateSession(rule, parts, 1, flow)!;
    expect(found.part).toBe(2);
    const text = hitMarks(found.conditions).map(mark => post.slice(mark.offset, mark.offset + mark.length));
    expect(text).toEqual(['/shell.php', 'cmd=']);
    expect(locateSession(rule, parts.slice(0, 2), 1, flow)).toBeUndefined();
    expect(locateSession(undefined, parts, 1, flow)).toBeUndefined();
  });
  it('多个请求同时满足条件时，选中告警所指路径的报文', () => {
    const agent = readRule(
        'alert http any any -> any any (msg:"工具"; http.user_agent; content:"curl/"; sid:1; rev:1;)',
      )!,
      flow = { source: '', destination: '' };
    const get = (number: number, path: string) => {
      const text = `GET ${path} HTTP/1.1\r\nUser-Agent: curl/8\r\n\r\n`;
      return {
        number,
        server: false,
        time: String(number),
        bytes: base64(text),
        http: { head: text.length, body: 'none' as const },
      };
    };
    const parts = sessionParts({ segments: [get(1, '/a'), get(2, '/b'), get(3, '/c')] });
    expect(locateSession(agent, parts, 3, flow, '/b')!.part).toBe(1);
    expect(locateSession(agent, parts, 3, flow, '/没有')!.part).toBe(2);
    expect(locateSession(agent, parts, 3, flow)!.part).toBe(2);
  });
});

describe('HTTP 正文', () => {
  const gbk = Uint8Array.from([0xd6, 0xd0, 0xce, 0xc4, 0xc4, 0xda, 0xc8, 0xdd]);
  it('识别字符集，取样切断多字节字符时不误判', () => {
    expect(textCharset(bytes('中文内容'.repeat(600)))).toBe('utf-8');
    expect(textCharset(gbk)).toBe('gb18030');
    expect(textCharset(gbk, 'gbk')).toBe('gbk');
    expect(textCharset(bytes('正文'), 'utf-9')).toBe('utf-8');
    expect(textCharset(Uint8Array.from([0xe9, 0x20]), 'iso-8859-1')).toBe('iso-8859-1');
    expect(textCharset(Uint8Array.from({ length: 200 }, (_, index) => (index * 37) % 256))).toBeUndefined();
  });
  it('由开头字节说明二进制内容，加密数据不列出无意义的文字', () => {
    expect(binaryKind(bytes('!<arch>\ndebian-binary')).label).toContain('Debian');
    expect(binaryKind(Uint8Array.from([0x89, 0x50, 0x4e, 0x47])).image).toBe('image/png');
    expect(binaryKind(Uint8Array.from([0x19, 0xf1, 0x04, 0x00])).label).toContain('mmtls');
    let seed = 7;
    const noise = Uint8Array.from({ length: 4096 }, () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) >> 16);
    expect(binaryKind(noise)).toMatchObject({ sealed: true });
    expect(binaryKind(new Uint8Array(4096))).toEqual({ label: '二进制内容' });
    expect(
      readableStrings(Uint8Array.from([0, ...bytes('/bin/sh'), 0, ...bytes('ab'), 0, ...bytes('whoami')])),
    ).toEqual(['/bin/sh', 'whoami']);
  });
  it('整理 JSON 时保持数字、重复字段和转义原样', () => {
    expect(indentJSON('{"id":12345678901234567890,"a":1.0,"a":"x\\u0041,{","b":[],"c":[1,{}]}')).toBe(
      '{\n  "id": 12345678901234567890,\n  "a": 1.0,\n  "a": "x\\u0041,{",\n  "b": [],\n  "c": [\n    1,\n    {}\n  ]\n}',
    );
    expect(indentJSON('[1,2')).toBeUndefined();
    expect(indentJSON('"文字"')).toBeUndefined();
    expect(indentJSON('['.repeat(100) + '1' + ']'.repeat(100))).toBeUndefined();
    expect(readableBody('cmd=cat+%2Fetc%2Fpasswd&bad=%zz&flag', 'application/x-www-form-urlencoded')).toBe(
      'cmd = cat /etc/passwd\nbad = %zz\nflag',
    );
    expect(readableBody('<html></html>', 'text/html')).toBeUndefined();
  });
  it('没有正文、只抓到一部分和没能解压时分别说明', () => {
    const response = 'HTTP/1.1 200 OK',
      note = (value: Partial<HttpMessage>, head = response) =>
        bodyNotes({ head: 1, body: 'complete', ...value }, head, 2048);
    expect(note({ type: 'text/html', encoding: 'br' }).title).toBe('正文 · text/html · Brotli 已解压 · 2.05 KB');
    expect(note({ body: 'none' }, 'HTTP/1.1 304 Not Modified').title).toContain('本地缓存');
    expect(note({ body: 'none', request: 'HEAD /a' }).title).toContain('HEAD');
    expect(note({ body: 'none' }, 'GET / HTTP/1.1')).toEqual({ title: '', warning: '' });
    expect(note({ body: 'missing', declared: 5000 }).warning).toContain('没有这条报文的正文，头部声明 5 KB');
    expect(note({ body: 'partial', captured: 1000, declared: 5000 }).warning).toContain('只抓到 1 KB，头部声明 5 KB');
    expect(note({ packed: true, encoding: 'gzip' })).toMatchObject({
      title: '正文 · 2.05 KB',
      warning: expect.stringContaining('没能解开'),
    });
    expect(note({ limited: true, encoding: 'gzip' }).warning).toContain('只保留开头');
  });
});

describe('协议字段', () => {
  it('其他协议按引擎给出的字段列出，常见字段使用中文名称', () => {
    const sections = protocolSections({
      smb: { command: 'SMB2_COMMAND_CREATE', filename: 'a\\b.exe', session_id: 7 },
      snmp: { version: 2, community: 'public', vars: ['1.3.6.1'] },
      modbus: { request: { function_code: 'RdHoldingRegs' } },
    });
    expect(sections.map(item => item.title)).toEqual(['SMB 文件共享', 'SNMP', 'Modbus']);
    expect(sections[0]!.fields).toContainEqual({ label: '文件名', value: 'a\\b.exe' });
    expect(sections[1]!.fields.map(item => item.label)).toEqual(['版本', '团体名', '变量']);
    expect(sections[2]!.fields[0]).toEqual({ label: '请求 · 功能码', value: 'RdHoldingRegs' });
  });
});

describe('通信内容', () => {
  const user = session.current as ShallowRef<Principal | null>;
  beforeEach(() => (user.value = { ...principal, role: 'admin' }));
  afterEach(() => {
    user.value = null;
    document.body.innerHTML = '';
    request.mockReset();
  });
  async function open(reply: (path: string) => unknown, props = {}) {
    request.mockImplementation(async (path: string) =>
      path === '/packet-files/status' ? { available: true } : reply(path),
    );
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [{ path: '/:rest(.*)', component: { template: '<i />' } }],
    });
    const wrapper = mount(CommunicationContent, {
      attachTo: document.body,
      global: { plugins: [registerAnt, router] },
      props: {
        target: { kind: 'alert', id: 'event_1', digest: 'c'.repeat(64) },
        original: JSON.stringify({ payload: base64(post) }),
        at: '2026-10-03T01:00:01Z',
        transport: 'tcp',
        source: '192.0.2.1',
        destination: '198.51.100.2',
        rule,
        ...props,
      },
    });
    await vi.waitFor(() => expect(request.mock.calls.length).toBeGreaterThan(1));
    await flushPromises();
    return wrapper;
  }
  it('显示双向原始报文，命中内容标红，条件指向会话中的位置', async () => {
    const wrapper = await open(() => conversation);
    expect(request.mock.calls[1]![0]).toBe(`/packet-files/alert/event_1/conversation?sha256=${'c'.repeat(64)}`);
    expect(wrapper.text()).toContain('POST /shell.php HTTP/1.1');
    expect(wrapper.text()).toContain('uid=0(root)');
    expect(wrapper.findAll('mark').map(item => item.text())).toEqual(['/shell.php', 'cmd=']);
    const [conditions, settled] = wrapper.emitted<[{ place: string }[], boolean]>('located')!.at(-1)!;
    expect(settled).toBe(true);
    expect(conditions.map(item => item.place)).toEqual(['session', 'session']);
    expect(wrapper.get('.record-link').attributes('href')).toContain('alert=event_1');
    wrapper.unmount();
  });
  it('正文按类型整理显示，说明压缩、缺失和对应的请求', async () => {
    const message = (number: number, server: boolean, head: string, body: string | Uint8Array, http = {}) => ({
      number,
      server,
      time: '0.1',
      bytes: base64(Uint8Array.from([...bytes(head), ...(typeof body === 'string' ? bytes(body) : body)])),
      http: { head: bytes(head).length, body: 'complete', ...http } as HttpMessage,
    });
    const ok = 'HTTP/1.1 200 OK\r\n\r\n',
      image = Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0, 1, 2, 3]);
    URL.createObjectURL = vi.fn(() => 'blob:图片');
    URL.revokeObjectURL = vi.fn();
    const wrapper = await open(
      () => ({
        ...conversation,
        segments: [
          message(1, false, 'GET /api HTTP/1.1\r\n\r\n', '', { body: 'none' }),
          message(2, true, ok, '{"a":[1]}', { type: 'application/json', encoding: 'gzip', request: 'GET /api' }),
          message(3, true, ok, image, { type: 'image/png' }),
          message(4, true, ok, '', { body: 'missing', declared: 9000 }),
          message(5, true, ok, 'x'.repeat(100_000), { type: 'text/plain' }),
        ],
      }),
      { rule: undefined },
    );
    const parts = wrapper.findAll('.session-part');
    expect(parts).toHaveLength(5);
    expect(parts[0]!.find('.session-title').exists()).toBe(false);
    expect(parts[1]!.text()).toContain('响应 GET /api');
    expect(parts[1]!.text()).toContain('gzip 已解压');
    expect(parts[1]!.findAll('pre')[1]!.element.textContent).toBe('{\n  "a": [\n    1\n  ]\n}');
    expect(parts[2]!.text()).toContain('PNG 图片');
    expect(parts[2]!.find('img').exists()).toBe(false);
    await parts[2]!.get('button').trigger('click');
    expect(parts[2]!.get('img').attributes('src')).toBe('blob:图片');
    expect(parts[3]!.text()).toContain('没有这条报文的正文，头部声明 9 KB');
    const more = parts[4]!.get('button');
    expect(more.text()).toContain('剩余 83.62 KB');
    await more.trigger('click');
    expect(parts[4]!.get('button').text()).toContain('剩余 18.08 KB');
    await wrapper.get('.session-bar input[type="checkbox"]').setValue(false);
    expect(parts[1]!.findAll('pre')[1]!.element.textContent).toBe('{"a":[1]}');
    wrapper.unmount();
    expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:图片');
  });
  it('找不到原包时改看告警载荷并说明原因，命中同样标红', async () => {
    const wrapper = await open(() => {
      throw new Error('原包已超过保留期');
    });
    expect(wrapper.text()).toContain('原包已超过保留期');
    expect(wrapper.get('.byte-content').text()).toContain('POST /shell.php');
    expect(wrapper.findAll('.byte-content mark').map(item => item.text())).toEqual(['/shell.php', 'cmd=']);
    wrapper.unmount();
  });
  it('加密会话没有可读内容时说明原因', async () => {
    const wrapper = await open(() => ({ ...conversation, protocol: 'TLS', protocols: ['TLSv1.3'], segments: [] }), {
      original: '{}',
      rule: undefined,
    });
    expect(wrapper.text()).toContain('会话已加密');
    wrapper.unmount();
  });
});
