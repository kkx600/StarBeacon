import { flushPromises, mount } from '@vue/test-utils';
import { afterEach, describe, expect, it, vi } from 'vitest';
import GroupAssetImpact from '../platform/src/features/overview/GroupAssetImpact.vue';
import { registerAnt } from '../packages/shared/src/ant';

const { request } = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('../platform/src/session', () => ({
  session: { api: { request }, current: { value: { id: 'observer', tenant_id: 'hq' } } },
}));
const path = '/overview/group-asset-impact';
const window = { start: '2026-12-01T00:00:00Z', end: '2026-12-08T00:00:00Z' };
const clipped = { ...window, start: '2026-12-03T00:00:00.000001Z' };
const east = { tenant_id: 'east', name: '东区', window },
  west = { tenant_id: 'west', name: '西区', window: clipped };
const eastCounts = { window, confirmed: '3', pending: '2', without_evidence: '0' };
const westCounts = { window: clipped, confirmed: '1', pending: '0', without_evidence: '4' };
const start = () => mount(GroupAssetImpact, { props: { window }, global: { plugins: [registerAnt] } });
let panel: ReturnType<typeof start>;
async function open() {
  panel = start();
  await flushPromises();
  expect(request).not.toHaveBeenCalled();
  const details = panel.get('details');
  (details.element as HTMLDetailsElement).open = true;
  await details.trigger('toggle');
  await flushPromises();
  return panel;
}
afterEach(() => {
  panel?.unmount();
  request.mockReset();
});
describe('集团关键资产影响按授权期间对账', () => {
  it('分别展示两家实际期间，整期和半期的三项数量按公司合计，失败公司可重新核对', async () => {
    let available = false;
    request.mockImplementation(async (url: string, options: { body: unknown }) => {
      expect(options.body).toEqual(window);
      if (url === path) return { window, items: [east, west] };
      if (url.endsWith('/east')) return eastCounts;
      if (!available) throw Error('资产历史不完整');
      return westCounts;
    });
    const view = await open();
    expect(view.text()).toContain('已观测（含部分期间）');
    expect(view.text()).toContain('已核对 1／2 家');
    expect(view.text()).toContain('暂不可用');
    expect(view.findAll('time').map(t => t.attributes('datetime'))).toEqual([
      window.start,
      window.end,
      clipped.start,
      clipped.end,
    ]);
    available = true;
    await view.get('button[aria-label="核对西区"]').trigger('click');
    await flushPromises();
    expect(view.text()).toMatch(/合计（含部分期间）.*已核实受影响 4.*仅关联告警 2.*缺少证据 4.*已核对 2／2 家/);
  });
  it('核对期间撤销或重签时丢弃原委托的计数，区分真实零值和待核对', async () => {
    let n = 0;
    request.mockImplementation(async (url: string) => {
      if (url === path)
        return {
          window,
          items: ++n === 1 ? [east, west] : [{ ...west, window: { ...clipped, start: '2026-12-03T00:00:00.000002Z' } }],
        };
      return url.endsWith('/east') ? eastCounts : westCounts;
    });
    const view = await open();
    expect(view.text()).not.toContain('东区');
    expect(view.text()).toContain('尚未取得可核对的关键资产数量');
    expect(view.text()).toContain('待核对');
    request.mockImplementation(async (url: string) =>
      url === path ? { window, items: [east] } : { window, confirmed: '0', pending: '0', without_evidence: '0' },
    );
    await view
      .findAll('button')
      .find(b => b.text().includes('核对全部'))!
      .trigger('click');
    await flushPromises();
    expect(view.text()).toMatch(/合计.*已核实受影响 0.*缺少证据 0/);
    expect(view.text()).not.toContain('含部分期间');
  });
  it('响应的实际起点早于授权一微秒时停止合计，切换期间清空旧状态', async () => {
    request.mockImplementation(async (url: string, opts: { body: typeof window }) =>
      url === path
        ? { window: opts.body, items: opts.body.start === window.start ? [west] : [] }
        : { ...westCounts, window: { ...clipped, start: '2026-12-03T00:00:00Z' } },
    );
    const view = await open();
    expect(view.text()).toContain('暂不可用');
    expect(view.text()).not.toContain('含部分期间');
    await view.setProps({ window: { ...window, start: '2026-12-07T00:00:00Z' } });
    await flushPromises();
    expect(view.text()).toContain('所选期间没有可共享关键资产影响的子公司');
    expect(view.text()).not.toContain('西区');
  });
});
