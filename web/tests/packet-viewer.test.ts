import { beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createMemoryHistory, createRouter } from 'vue-router';
import { registerAnt } from '../packages/shared/src/ant';
import type { ApiClient } from '../packages/shared/src/api';
import type { Alert } from '../packages/shared/src/types';
import PacketViewer from '../platform/src/features/traffic/PacketViewer.vue';
import {
  fieldAt,
  fieldByPath,
  flowFilter,
  joinFilter,
  readPacketFile,
  sourceName,
  visibleFields,
  type PacketField,
} from '../platform/src/features/traffic/packetView';
import { alertPacketLink, hasPacketFlow } from '../platform/src/features/alerts/alertPackets';
import { session } from '../platform/src/session';

const fields: PacketField[] = [
  { label: 'Frame 7: 80 bytes on wire', name: 'frame', offset: 0, length: 80 },
  {
    label: 'Hypertext Transfer Protocol',
    name: 'http',
    offset: 54,
    length: 26,
    children: [
      { label: 'Host: example.test', name: 'http.host', filter: 'http.host == "example.test"', offset: 60, length: 20 },
      { label: 'File Data', name: 'http.file_data', offset: 0, length: 4, source: 1 },
      { label: '[Request in frame: 3]', name: 'http.request_in', frame: 3, generated: true },
    ],
  },
];
const base64 = (text: string) => Buffer.from(text).toString('base64');

describe('逐包查看的数据处理', () => {
  it('按字节取最具体的字段，并区分重组后的来源', () => {
    expect(fieldAt(fields, 0, 65)).toMatchObject({ path: '1.0', parents: ['/http'] });
    expect(fieldAt(fields, 0, 55)?.path).toBe('1');
    expect(fieldAt(fields, 1, 2)?.path).toBe('1.1');
    expect(fieldAt(fields, 0, 10)).toBeUndefined();
    expect(fieldByPath(fields, '1.0')?.name).toBe('http.host');
    expect(fieldByPath(fields, '9.9')).toBeUndefined();
  });
  it('展开状态按字段名称保持', () => {
    expect(visibleFields(fields, new Set()).map(row => row.path)).toEqual(['0', '1']);
    const open = visibleFields(fields, new Set(['/http']));
    expect(open.map(row => row.path)).toEqual(['0', '1', '1.0', '1.1', '1.2']);
    expect(open[2]!.depth).toBe(1);
  });
  it('组合过滤条件时保留优先级，会话条件区分 IPv6 与端口', () => {
    expect(joinFilter('', 'dns', '&&')).toBe('dns');
    expect(joinFilter('http || dns', 'ip.src == 192.0.2.1', '&&')).toBe('(http || dns) && ip.src == 192.0.2.1');
    expect(
      flowFilter({ a: { ip: '192.0.2.1', port: 5000 }, b: { ip: '198.51.100.2', port: 80 }, transport: 'TCP' }),
    ).toBe('ip.addr == 192.0.2.1 && ip.addr == 198.51.100.2 && tcp.port == 5000 && tcp.port == 80');
    expect(flowFilter({ a: { ip: '2001:db8::1' }, b: { ip: '2001:db8::2' }, transport: 'icmpv6' })).toBe(
      'ipv6.addr == 2001:db8::1 && ipv6.addr == 2001:db8::2',
    );
    expect(flowFilter({ a: {}, b: { ip: '192.0.2.1' } })).toBe('');
  });
  it('字节来源使用中文名称', () => {
    expect(sourceName('Reassembled TCP (2048 bytes)')).toBe('重组 TCP');
    expect(sourceName('Decrypted TLS (12 bytes)')).toBe('解密内容');
    expect(sourceName('Unknown source (3 bytes)')).toBe('Unknown source');
  });
  it('原包仍在载入时继续等待，取消后不再请求', async () => {
    vi.useFakeTimers();
    try {
      const request = vi.fn().mockResolvedValueOnce({ loading: true }).mockResolvedValue({ number: 1 });
      const api = { request } as unknown as ApiClient,
        controller = new AbortController();
      const reading = readPacketFile(api, 'archive', 'packet_1', 'frames/1', controller.signal);
      await vi.advanceTimersByTimeAsync(900);
      expect(await reading).toEqual({ number: 1 });
      request.mockResolvedValue({ loading: true });
      const stopped = expect(readPacketFile(api, 'sample', 's', 'frames/1', controller.signal)).rejects.toThrow();
      controller.abort();
      await vi.advanceTimersByTimeAsync(900);
      await stopped;
      expect(request).toHaveBeenCalledTimes(3);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('从告警定位原包', () => {
  const alert = {
    '@timestamp': '2026-10-03T01:00:00.000Z',
    sensor_id: 'probe_owned',
    source: { ip: '192.0.2.1', port: 5000 },
    destination: { ip: '198.51.100.2', port: 80 },
    network: { transport: 'tcp' },
  } as unknown as Alert;
  it('没有匹配的会话分段时说明原因', async () => {
    const request = vi.fn().mockResolvedValue({ items: [], page: 1, page_size: 100, total: 0 });
    await expect(
      alertPacketLink({ request } as unknown as ApiClient, alert, 'tenant_owned', Date.parse('2026-10-03T03:00:00Z')),
    ).rejects.toThrow('没有找到对应的原包');
    const { body } = request.mock.calls[0]![1];
    expect(body).toMatchObject({
      event_kind: 'flow_segment',
      endpoint_a: '192.0.2.1:5000',
      endpoint_b: '198.51.100.2:80',
      start: '2026-10-03T00:59:59.000Z',
      end: '2026-10-03T02:00:00.000Z',
    });
    // 会话不在分段目录中时，再按时间查找同一时刻的归档。
    expect(request.mock.calls[1]![1].body).toMatchObject({
      endpoint_a: '',
      endpoint_b: '',
      end: '2026-10-03T01:01:00.000Z',
    });
    expect(hasPacketFlow(alert)).toBe(true);
    expect(hasPacketFlow({ ...alert, network: { transport: 'icmp' } } as Alert)).toBe(false);
  });
});

describe('三栏查看', () => {
  beforeEach(() => {
    vi.stubGlobal(
      'ResizeObserver',
      class {
        observe() {}
        disconnect() {}
      },
    );
    vi.spyOn(HTMLElement.prototype, 'clientHeight', 'get').mockReturnValue(400);
  });
  async function open(request: ReturnType<typeof vi.fn>, query = 'archive=packet_1') {
    vi.spyOn(session.api, 'request').mockImplementation(request as never);
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [{ path: '/:rest(.*)', component: PacketViewer }],
    });
    await router.push('/traffic/packets?' + query);
    const wrapper = mount(PacketViewer, { attachTo: document.body, global: { plugins: [registerAnt, router] } });
    await flushPromises();
    await flushPromises();
    return { wrapper, router };
  }
  const row = (number: number, extra = {}) => ({
    number,
    time: `0.00${number}`,
    source: '192.0.2.1',
    destination: '198.51.100.2',
    protocol: 'HTTP',
    length: 80,
    info: `GET /${number}`,
    ...extra,
  });
  const reply = (path: string) =>
    path.includes('/frames?')
      ? {
          items: [row(3), row(7, { problem: true })],
          total: 9,
          matched: 2,
          bytes: 160,
          started_at: '2026-10-03T01:00:00.123456789Z',
        }
      : path.includes('/stream?')
        ? {
            client: { address: '192.0.2.1', port: '5000', bytes: 3 },
            server: { address: '198.51.100.2', port: '80', bytes: 2 },
            segments: [
              { number: 3, server: false, bytes: base64('GET') },
              { number: 7, server: true, bytes: base64('OK') },
            ],
          }
        : {
            number: Number(path.split('/').at(-1)),
            fields,
            sources: [
              { name: 'Frame', bytes: base64('x'.repeat(60) + 'example.test HTTP/1.1') },
              { name: 'Reassembled TCP (4 bytes)', bytes: base64('BODY') },
            ],
            streams: [{ protocol: 'TCP', filter: 'tcp.stream eq 0' }],
          };

  it('打开后选中第一个包，字段与字节互相定位', async () => {
    const { wrapper } = await open(vi.fn(async (path: string) => reply(path)));
    expect(wrapper.findAll('.packet-rows .packet-row')).toHaveLength(2);
    expect(wrapper.get('[aria-selected=true]').text()).toContain('GET /3');
    expect(wrapper.get('.packet-rows .packet-row').text()).toMatch(/:00\.126456/);
    expect(wrapper.get('[data-problem]').text()).toContain('GET /7');
    await wrapper.get('.packet-field[data-path="1"] .field-toggle').trigger('click');
    await wrapper.get('.packet-field[data-path="1.0"]').trigger('click');
    expect(wrapper.findAll('.byte-hex [data-marked]')).toHaveLength(20);
    expect(wrapper.get('.viewer-status').text()).toContain('http.host == "example.test"');
    await wrapper.get('.packet-field[data-path="1.1"]').trigger('click');
    expect(wrapper.get('.viewer-sources [aria-selected=true]').text()).toContain('重组 TCP');
    expect(wrapper.findAll('.byte-hex [data-marked]')).toHaveLength(4);
    await wrapper.get('.viewer-sources button').trigger('click');
    await wrapper.get('.byte-hex [data-at="62"]').trigger('click');
    expect(wrapper.get('.packet-field[aria-selected=true]').text()).toContain('Host: example.test');
    wrapper.unmount();
  });
  it('键盘切换数据包，字段可用作过滤条件并追踪数据流', async () => {
    const request = vi.fn(async (path: string) => reply(path));
    const { wrapper, router } = await open(request);
    await wrapper.get('.packet-scroll').trigger('keydown', { key: 'ArrowDown' });
    await flushPromises();
    expect(request.mock.calls.at(-1)![0]).toBe('/packet-files/archive/packet_1/frames/7');
    await wrapper.get('.viewer-streams button').trigger('click');
    await flushPromises();
    await vi.waitFor(() => expect(document.querySelectorAll('.stream-part')).toHaveLength(2));
    expect(document.querySelector('.stream-part[data-server]')!.textContent).toBe('OK');
    await wrapper.get('.packet-field[data-path="1"] .field-toggle').trigger('click');
    await wrapper.get('.packet-field[data-path="1.0"]').trigger('click');
    await wrapper
      .findAll('.viewer-status button')
      .find(item => item.text() === '用作过滤条件')!
      .trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.query.filter).toBe('http.host == "example.test"');
    expect(request.mock.calls.some(([path]) => path.includes('filter=http.host'))).toBe(true);
    wrapper.unmount();
  });
  it('过滤表达式有误时显示说明并可重新输入', async () => {
    const request = vi.fn(async () => {
      throw new Error('过滤表达式有误："http.bad" is not a valid field');
    });
    const { wrapper } = await open(request, 'sample=sample_1&filter=http.bad');
    expect(request.mock.calls[0]![0 as never]).toContain('/packet-files/sample/sample_1/frames?');
    expect(wrapper.get('[role=alert]').text()).toContain('not a valid field');
    wrapper.unmount();
  });
});
