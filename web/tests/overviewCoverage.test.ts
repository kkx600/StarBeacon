import { mount, flushPromises } from '@vue/test-utils';
import { beforeEach, describe, it, expect, vi } from 'vitest';
import { registerAnt } from '../packages/shared/src/ant';
import ListPager from '../packages/shared/src/components/ListPager.vue';
import MonitoringCoverage from '../platform/src/features/overview/MonitoringCoverage.vue';
import { validCoverage, type Coverage } from '../platform/src/features/overview/coverage';
import { deferred } from './fixtures';

const { request } = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('../platform/src/session', () => ({
  session: {
    api: { request },
    current: {
      value: { tenant_id: 'tenant_a', id: 'u_viewer', role: 'viewer', access: { asset_group_id: 'group_a' } },
    },
  },
}));
const window = { start: '2026-11-11T10:00:00Z', end: '2026-11-11T10:01:00Z' };
const scope = { tenant_id: 'tenant_a', asset_group_id: 'group_a', organization_id: '', network_domain: '' };
const asset = (i: number): Coverage['items'][number] => ({
  id: 'asset_' + i,
  name: '办公终端 ' + i,
  organization_id: '',
  network_domain: '办公网',
  state: 'observed',
  mirror_at: window.start,
  meter_at: window.end,
  watermark: window.end,
});
const report = (fields: Partial<Coverage> = {}): Coverage => ({
  definition: 'asset-monitoring.v1',
  scope,
  window,
  snapshot: 'a'.repeat(64),
  watermark: window.end,
  observed: 21,
  unseen: 0,
  unknown: 0,
  total: 21,
  page: 1,
  limit: 20,
  items: Array.from({ length: 20 }, (_, i) => asset(i)),
  ...fields,
});
const mountPanel = () =>
  mount(MonitoringCoverage, { props: { window }, global: { plugins: [registerAnt] }, attachTo: document.body });
beforeEach(() => request.mockReset());

describe('授权资产监测覆盖率', () => {
  it('下钻复用同一时间、范围和快照，分母变化时清除旧明细', async () => {
    request.mockResolvedValueOnce(report()).mockResolvedValueOnce(report({ page: 2, items: [asset(20)] }));
    const wrapper = mountPanel();
    try {
      await flushPromises();
      expect(wrapper.text()).toContain('100%');
      await wrapper.get('button.ant-btn-link').trigger('click');
      await flushPromises();
      expect(document.body.textContent).toContain('办公终端 0');
      wrapper.getComponent(ListPager).vm.$emit('change', 2, 20);
      await flushPromises();
      expect(request.mock.calls[1]?.[1].body).toEqual({
        ...window,
        organization_id: '',
        network_domain: '',
        page: 2,
        limit: 20,
        snapshot: 'a'.repeat(64),
      });
      expect(document.body.textContent).toContain('办公终端 20');
      request.mockRejectedValueOnce(new Error('资产范围已变化'));
      wrapper.getComponent(ListPager).vm.$emit('change', 1, 20);
      await flushPromises();
      expect(wrapper.text()).toContain('资产范围已变化');
      expect(wrapper.text()).not.toContain('100%');
    } finally {
      wrapper.unmount();
    }
  });
  it('完整窗口确认零，缺测与空分母分别展示；迟到响应不能替换新范围', async () => {
    const old = deferred<Coverage>();
    request.mockReturnValueOnce(old.promise);
    const wrapper = mountPanel();
    try {
      const signal = request.mock.calls[0]?.[1].signal as AbortSignal;
      const office = { ...scope, network_domain: '办公网' };
      const quiet = { ...asset(1), state: 'unseen' as const, mirror_at: null, meter_at: null };
      request.mockResolvedValueOnce(report({ scope: office, total: 1, observed: 0, unseen: 1, items: [quiet] }));
      await wrapper.get('input[aria-label="网络域"]').setValue('办公网');
      await wrapper.get('form').trigger('submit');
      await flushPromises();
      expect(signal.aborted).toBe(true);
      expect(wrapper.text()).toContain('0%');
      old.resolve(report());
      await flushPromises();
      expect(wrapper.text()).not.toContain('100%');
      request.mockResolvedValueOnce(
        report({
          scope: office,
          total: 1,
          observed: 0,
          unknown: 1,
          watermark: null,
          items: [{ ...quiet, state: 'unknown', watermark: null }],
        }),
      );
      await wrapper.get('form').trigger('submit');
      await flushPromises();
      expect(wrapper.text()).toContain('证据不足');
      expect(wrapper.text()).not.toContain('0%');
      request.mockResolvedValueOnce(report({ scope: office, total: 0, observed: 0, watermark: null, items: [] }));
      await wrapper.get('form').trigger('submit');
      await flushPromises();
      expect(wrapper.text()).toContain('没有在用登记资产');
    } finally {
      wrapper.unmount();
    }
  });
  it('拒绝越权、窗口漂移、重复资产及没有证据的已观测回执', () => {
    for (const value of [
      report({ scope: { ...scope, tenant_id: 'other' } }),
      report({ scope: { ...scope, asset_group_id: '' } }),
      report({ window: { ...window, end: '2026-11-11T11:00:00Z' } }),
      report({ total: 2, observed: 2, items: [asset(0), asset(0)] }),
      report({ total: 1, observed: 1, items: [{ ...asset(0), mirror_at: null, meter_at: null }] }),
      { ...report(), snapshot: undefined },
    ])
      expect(validCoverage(value, scope, window, 1, 20)).toBe(false);
    expect(validCoverage({ ...report(), extra: true }, scope, window, 1, 20)).toBe(true);
  });
});
