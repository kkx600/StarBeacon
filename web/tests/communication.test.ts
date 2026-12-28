import type { ShallowRef } from 'vue';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createMemoryHistory, createRouter } from 'vue-router';
import { registerAnt } from '../packages/shared/src/ant';
import type { Principal } from '../packages/shared/src/types';
import { protocolSections } from '../platform/src/features/alerts/protocolFields';
import { readRule } from '../platform/src/features/alerts/ruleMatch';
import CommunicationContent from '../platform/src/features/traffic/CommunicationContent.vue';
import type { SessionConversation } from '../platform/src/features/traffic/packetView';
import { hitMarks, locateSession, readableEnd, sessionParts } from '../platform/src/features/traffic/sessionParts';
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
  it('头部可读而正文是二进制时，在正文处分开', () => {
    const head = 'HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n',
      image = Uint8Array.from({ length: 200 }, (_, index) => (index * 37) % 256);
    expect(readableEnd(Uint8Array.from([...bytes(head), ...image]))).toBe(head.length);
    expect(readableEnd(image)).toBe(0);
    expect(readableEnd(bytes(post))).toBe(post.length);
    expect(readableEnd(bytes('中文内容'.repeat(600)))).toBe(12 * 600);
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
