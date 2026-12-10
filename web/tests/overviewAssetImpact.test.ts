import { flushPromises, mount } from '@vue/test-utils';
import { ref } from 'vue';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import AssetImpact from '../platform/src/features/overview/AssetImpact.vue';
import { validImpact, type ImpactQueue, type ImpactPage } from '../platform/src/features/overview/assetImpact';
import { registerAnt } from '../packages/shared/src/ant';
import { deferred } from './fixtures';

const { request } = vi.hoisted(() => ({ request: vi.fn() }));
const scope = { tenant_id: 'tenant', asset_group_id: 'group_a', organization_id: '', network_domain: '' };
const principal = () => ({ id: 'u', tenant_id: 'tenant', role: 'viewer', access: { asset_group_id: 'group_a' } });
const current = ref(principal());
vi.mock('../platform/src/session', () => ({
  session: {
    api: { request },
    get current() {
      return current;
    },
  },
}));
const window = { start: '2026-11-01T00:00:00Z', end: '2026-11-02T00:00:00Z' };
const snapshot = 'c'.repeat(64);
function result(queue: ImpactQueue = 'confirmed'): ImpactPage {
  const confirmed = queue === 'confirmed';
  const id = confirmed ? 'asset_1' : 'asset_2';
  const refs = [`asset/${id}/1`, `alert/wire/${'a'.repeat(64)}`];
  if (confirmed) refs.push(`alert/device/${'b'.repeat(64)}`, 'assessment/wire/2');
  return {
    definition: 'critical-asset-impact.v2',
    window,
    scope,
    queue,
    page: 1,
    limit: 20,
    snapshot,
    confirmed: 1,
    pending: 1,
    without_evidence: 1,
    items: [
      {
        id,
        name: confirmed ? '支付服务' : '办公终端',
        organization_id: '',
        network_domain: 'office',
        basis: confirmed ? 'service' : 'alert',
        occurred_at: window.start,
        references: refs,
      },
    ],
  };
}
const panel = () =>
  mount(AssetImpact, { props: { window }, global: { plugins: [registerAnt] }, attachTo: document.body });
beforeEach(() => {
  request.mockReset();
  current.value = principal();
});
describe('受影响关键资产', () => {
  it('说明后续核实的影响归入发生日，兼容旧口径', async () => {
    request.mockResolvedValueOnce(result());
    const w = panel();
    try {
      await flushPromises();
      await w.get('button[aria-label="受影响关键资产的说明"]').trigger('click');
      await vi.waitFor(() => expect(document.body.textContent).toContain('后续补录的已核实影响归入实际发生日'));
      expect(
        validImpact({ ...result(), definition: 'critical-asset-impact.v1' }, scope, window, 'confirmed', 1, 20),
      ).toBe(true);
    } finally {
      w.unmount();
    }
  });
  it('核实与待核实分列，证据下钻和切换队列均核对原快照', async () => {
    request.mockResolvedValueOnce(result()).mockResolvedValueOnce(result()).mockResolvedValueOnce(result('pending'));
    const w = panel();
    try {
      await flushPromises();
      expect(w.text()).toContain('已确认受影响 1');
      expect(w.text()).toContain('另有 1 台关键资产');
      await w.get('button[aria-expanded="false"].ant-btn-link').trigger('click');
      await flushPromises();
      expect(w.text()).toContain('assessment/wire/2');
      await w.get('button[aria-pressed="false"]').trigger('click');
      await flushPromises();
      expect(w.text()).toContain('办公终端');
      expect(w.text()).not.toContain('assessment/wire/2');
      for (const [, arg] of request.mock.calls.slice(1)) expect(arg.body).toMatchObject({ ...window, snapshot });
    } finally {
      w.unmount();
    }
  });
  it('切换资产组取消旧响应，缺证据和服务失败都不显示零影响', async () => {
    const old = deferred<ImpactPage>();
    request.mockReturnValueOnce(old.promise);
    const w = panel();
    try {
      const signal = request.mock.calls[0][1].signal;
      request.mockResolvedValueOnce({
        ...result(),
        scope: { ...scope, asset_group_id: 'group_b' },
        confirmed: 0,
        pending: 0,
        without_evidence: 2,
        items: [],
      });
      current.value = { ...principal(), access: { asset_group_id: 'group_b' } };
      await flushPromises();
      old.resolve(result());
      await flushPromises();
      expect(signal.aborted).toBe(true);
      expect(w.text()).not.toContain('支付服务');
      expect(w.text()).toContain('已确认受影响 暂无可核实记录');
      request.mockRejectedValueOnce(new Error('资产范围或证据已变化'));
      await w.get('button[aria-pressed="false"]').trigger('click');
      await flushPromises();
      expect(w.text()).toContain('资产范围或证据已变化');
      expect(w.text()).not.toContain('受影响 0');
    } finally {
      w.unmount();
    }
  });
  it('拒绝跨组、错误资产引用和半开窗口末的明细', () => {
    const p = result();
    const valid = (v: ImpactPage) => validImpact(v, scope, window, 'confirmed', 1, 20);
    expect(valid(p)).toBe(true);
    expect(valid({ ...p, scope: { ...scope, asset_group_id: 'group_b' } })).toBe(false);
    expect(
      valid({ ...p, items: [{ ...p.items[0], references: ['asset/asset_2/1', ...p.items[0].references.slice(1)] }] }),
    ).toBe(false);
    expect(valid({ ...p, items: [{ ...p.items[0], occurred_at: window.end }] })).toBe(false);
    expect(valid({ ...p, items: [{ ...p.items[0], occurred_at: '2026-11-01T23:59:59.999999999Z' }] })).toBe(true);
  });
});
