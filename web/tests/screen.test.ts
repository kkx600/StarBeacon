import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { createMemoryHistory, createRouter } from 'vue-router';
import { h } from 'vue';
import { registerAnt } from '../packages/shared/src/ant';
import type { Alert, Sensor } from '../packages/shared/src/types';
import ScreenWorkspace from '../platform/src/features/overview/ScreenWorkspace.vue';
import { readOrigins } from '../platform/src/features/overview/origins';
import { groupAlerts, sumRates } from '../platform/src/features/overview/useScreen';
import type { Overview } from '../platform/src/features/overview/overview';
import { click } from './fixtures';

vi.unmock('../platform/src/addressInfo');
const { request } = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('../platform/src/session', async () => {
  const { shallowRef } = await import('vue');
  return { session: { api: { request }, current: shallowRef({ id: 'user', tenant_id: 'tenant' }) } };
});

const alert = (id: string, rule: string, destination: string, at: string, severity = 'low') =>
  ({
    event_id: id,
    '@timestamp': at,
    severity,
    rule: { id: rule, name: '规则 ' + rule },
    source: { ip: '10.0.0.8' },
    destination: { ip: destination },
  }) as unknown as Alert;
const rate = (value: number) => ({
  name: 'mirror0',
  rx_bps: value,
  tx_bps: 0,
  rx_pps: 1,
  tx_pps: 0,
  rx_drop_pps: 0,
  rx_peak_bps: value,
});
const sample = (minute: number, value: number) => ({
  at: new Date(Date.UTC(2026, 11, 27, 10, minute)).toISOString(),
  seconds: 60,
  cpu_percent: 10,
  cores: 4,
  load1: 1,
  memory_used: 1,
  memory_total: 2,
  disk_used: 1,
  disk_total: 2,
  interfaces: [rate(value)],
});
const probe = (id: string, status: string, value: number) =>
  ({
    id,
    name: '探针 ' + id,
    registration_id: 'reg_' + id,
    active: true,
    created_at: '',
    last_seen: null,
    status,
    health_summary: { state: 'normal', drop_percent: 0.5 },
    health: {
      cpu_percent: 12.4,
      memory_percent: 34,
      metrics: sample(0, value),
      capture: { interfaces: ['mirror0'], status: 'running', applied_settings: { interfaces: ['mirror0'] } },
    },
  }) as unknown as Sensor;
const distribution = (buckets: { key: string; count: string }[] = []) => ({
  buckets,
  other: '0',
  error_upper_bound: '0',
});
const overview: Overview = {
  window: { start: '2026-12-26T10:00:00.000Z', end: '2026-12-27T10:00:00.000Z' },
  observed_at: '2026-12-27T10:00:00.000Z',
  events: {
    total: '1234',
    interval: 'hour',
    trend: [{ key: '2026-12-27T09:00:00.000Z', count: '7' }],
    severity: distribution([
      { key: 'high', count: '4' },
      { key: 'low', count: '1230' },
    ]),
    protocols: distribution(),
    rules: distribution(),
    sensors: distribution(),
  },
  inventory: { assets: '0', groups: '0', networks: '0', sensors: '2', online: '1', offline: '1', disabled: '0' },
  limitations: [],
};
const origins = {
  total: 1234,
  complete: true,
  sources: [
    { address: '10.0.0.8', public: false, count: 1200, owner: { kind: 'assets', id: 'db', name: '数据库服务器' } },
  ],
  targets: [{ address: '8.8.8.8', public: true, count: 900, location: { code: 'US', country: 'United States' } }],
  regions: [
    { code: 'US', country: 'United States', count: 900 },
    { code: 'CN', country: '中国', province: '江苏省', count: 30 },
  ],
};
let failing = '';
function respond(path: string, options?: { body?: { page: number; page_size: number } }) {
  if (failing && path.startsWith(failing)) return Promise.reject(new Error('读取中断'));
  const values: Record<string, unknown> = {
    '/overview': overview,
    '/overview/origins': origins,
    '/overview/attacks': {
      observed_at: '2026-12-27T10:00:00Z',
      located: true,
      inbound: 12,
      outbound: 900,
      origins: [{ code: 'US', country: '美国', count: 900, position: { longitude: -97, latitude: 39 } }],
      events: [],
    },
    '/alerts/search': {
      items: [
        alert('a', '1', '8.8.8.8', '2026-12-27T10:00:03Z', 'high'),
        alert('b', '2', '8.8.4.4', '2026-12-27T10:00:02Z'),
        alert('c', '1', '8.8.8.8', '2026-12-27T10:00:01Z', 'high'),
      ],
      total: 3,
      page: 1,
      page_size: 100,
    },
    '/traffic/search': {
      items: [],
      total: 0,
      page: options?.body?.page,
      page_size: options?.body?.page_size,
      protocols: [
        { protocol: '', count: 10 },
        { protocol: 'ssh', count: 30 },
      ],
    },
  };
  if (path.startsWith('/sensors/'))
    return Promise.resolve({ step_seconds: 60, items: [sample(0, 2e6), sample(1, 4e6)] });
  if (path.startsWith('/sensors'))
    return Promise.resolve({ items: [probe('a', 'online', 5e6), probe('b', 'offline', 9e9)], next_cursor: '' });
  return Promise.resolve(values[path] ?? { items: [] });
}
async function screen() {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/:pathMatch(.*)*', component: { render: () => h('div') } }],
  });
  await router.push('/overview/screen');
  const wrapper = mount(ScreenWorkspace, {
    global: { plugins: [registerAnt, router], stubs: { ChartView: true } },
    attachTo: document.body,
  });
  await flushPromises();
  return { wrapper, router };
}

describe('态势大屏', () => {
  beforeEach(() => {
    failing = '';
    request.mockReset().mockImplementation(respond);
  });

  it('同时显示实时流量、告警、来源、协议与探针状态，离线探针不计入流量', async () => {
    const { wrapper, router } = await screen();
    const text = wrapper.text();
    for (const value of ['5 Mbit/s', '1,234', '1 / 2', '数据库服务器', '美国', '江苏省', 'SSH', '无应用协议', '0.50%'])
      expect(text).toContain(value);
    expect(text).not.toContain('9 Gbit/s');
    const live = wrapper.findAll('.screen-live li').map(item => item.text());
    expect(live).toHaveLength(2);
    expect(live[0]).toContain('规则 1');
    expect(live[0]).toContain('2 次');
    expect(wrapper.findAll('.screen-probes tbody tr')[0]!.text()).toContain('离线');
    await click('返回');
    await vi.waitFor(() => expect(router.currentRoute.value.path).toBe('/overview/dashboard'));
  });

  it('在线探针采集受阻时标明状态并排在正常探针之前', async () => {
    const blocked = { ...probe('z', 'online', 0), health_summary: { state: 'capture_blocked', drop_percent: null } };
    request.mockImplementation((path: string, ...rest: unknown[]) =>
      path.startsWith('/sensors') && !path.includes('metrics')
        ? Promise.resolve({ items: [probe('a', 'online', 5e6), blocked], next_cursor: '' })
        : (respond as (...args: unknown[]) => unknown)(path, ...rest),
    );
    const { wrapper } = await screen();
    const rows = wrapper.findAll('.screen-probes tbody tr').map(row => row.text());
    expect(rows[0]).toContain('采集受阻');
    expect(rows[1]).toContain('正常');
    expect(wrapper.get('.screen-metrics').text()).toContain('有探针采集受阻');
  });

  it('单项读取失败时说明并保留其他面板，全屏失败有提示', async () => {
    failing = '/overview/origins';
    const { wrapper } = await screen();
    expect(wrapper.get('.screen-failure').text()).toBe('来源统计暂时无法更新');
    expect(wrapper.text()).toContain('1,234');
    expect(() => readOrigins({ sources: [], targets: [], regions: [{ count: -1 }] })).toThrow('未能完整返回');
    const enter = vi.fn().mockRejectedValue(new Error('denied'));
    Object.defineProperty(wrapper.element, 'requestFullscreen', { configurable: true, value: enter });
    await click('全屏展示');
    expect(enter).toHaveBeenCalledOnce();
    expect(document.body.textContent).toContain('无法切换全屏');
  });

  it('重复告警合并计数，多探针流量按分钟相加', () => {
    const rows = ['a', 'b', 'c'].map(id => alert(id, '1', '8.8.8.8', '2026-12-27T10:00:00Z'));
    expect(groupAlerts([...rows, alert('d', '2', '8.8.8.8', '2026-12-27T09:00:00Z')], 5).map(row => row.count)).toEqual(
      [3, 1],
    );
    expect(groupAlerts(rows, 0)).toEqual([]);
    expect(
      sumRates([
        [
          { at: 2, rate: 5 },
          { at: 1, rate: 1 },
        ],
        [{ at: 2, rate: 7 }],
      ]),
    ).toEqual([
      { at: 1, rate: 1 },
      { at: 2, rate: 12 },
    ]);
  });
});
