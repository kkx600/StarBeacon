import { flushPromises, mount } from '@vue/test-utils';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { registerAnt } from '../packages/shared/src/ant';
import ApplicationMetricsWorkspace from '../platform/src/features/applications/ApplicationMetricsWorkspace.vue';
import { validMeterPage } from '../platform/src/features/applications/applicationMetrics';

const { request } = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('../platform/src/session', async () => {
  const { shallowRef } = await import('vue');
  return { session: { api: { request }, current: shallowRef({ id: 'viewer', tenant_id: 'meter_fixture' }) } };
});

const at = '2026-11-27T10:00:00Z';
const metrics = {
  windows: 1,
  limited_windows: 0,
  unknown_drop_windows: 1,
  drops: '0',
  latest: at,
  active_sessions: '1',
  new_sessions: '1',
  ip_bytes: '228000',
  step_seconds: 5,
  series: [{ start: at, windows: 1, ip_bytes: '228000' }],
  products: [{ id: 'example', name: '示例业务', ip_bytes: '228000' }],
  categories: [{ id: 'other_services', ip_bytes: '228000' }],
  assets: [],
  statuses: [{ id: 'candidate', ip_bytes: '228000' }],
  network_domains: ['验收网域'],
};

afterEach(() => request.mockReset());

describe('应用流量页面', () => {
  it('展示已经计量的 IP 字节与最近活跃会话，失败时保留已读取的观测', async () => {
    const traffic = vi.fn().mockResolvedValueOnce(metrics).mockRejectedValueOnce(new Error('应用流量服务异常'));
    const protocols = [
      { protocol: 'tls', count: 750 },
      { protocol: 'ssh', count: 200 },
      { protocol: '', count: 50 },
    ];
    request.mockImplementation((path: string) =>
      path === '/traffic/search'
        ? Promise.resolve({ items: [], total: 0, page: 1, page_size: 10, protocols })
        : traffic(path),
    );
    const wrapper = mount(ApplicationMetricsWorkspace, {
      global: { plugins: [registerAnt], stubs: { ChartView: true } },
    });
    try {
      await flushPromises();
      expect(wrapper.text()).toContain('示例业务');
      expect(wrapper.text()).toContain('228 KB');
      expect(wrapper.text()).toContain('最近窗口活跃会话');
      expect(wrapper.text()).toContain('SSH200 会话 · 20.0%');
      expect(wrapper.text()).toContain('无应用协议 50 会话 · 5.0%');
      expect(request.mock.calls[0]?.[0]).toMatch(/^\/traffic\/application-metrics\?start=.+&end=.+/);
      await wrapper.get('form').trigger('submit');
      await flushPromises();
      expect(wrapper.text()).toContain('应用流量服务异常');
      expect(wrapper.text()).toContain('示例业务');
    } finally {
      wrapper.unmount();
    }
  });

  it('区分未收到窗口与零字节观测，拒绝不完整响应', async () => {
    const empty = {
      ...metrics,
      windows: 0,
      unknown_drop_windows: 0,
      latest: undefined,
      ip_bytes: '0',
      active_sessions: '0',
      new_sessions: '0',
      series: [],
      products: [],
      categories: [],
      statuses: [],
      network_domains: [],
    };
    expect(validMeterPage({ ...empty, ip_bytes: 0 })).toBe(false);
    request.mockResolvedValueOnce(empty);
    const wrapper = mount(ApplicationMetricsWorkspace, { global: { plugins: [registerAnt] } });
    try {
      await flushPromises();
      expect(wrapper.text()).toContain('所选时段未收到计量窗口。');
      expect(wrapper.text()).not.toContain('带宽趋势');
    } finally {
      wrapper.unmount();
    }
  });
});
