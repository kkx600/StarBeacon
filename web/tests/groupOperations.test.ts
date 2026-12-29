import { flushPromises, mount } from '@vue/test-utils';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ref } from 'vue';
import GroupAlerts from '../platform/src/features/overview/GroupAlerts.vue';
import GroupOperations from '../platform/src/features/overview/GroupOperations.vue';
import { registerAnt } from '../packages/shared/src/ant';

const { request } = vi.hoisted(() => ({ request: vi.fn() }));
const user = () => ({
  id: 'reader',
  tenant_id: 'hq',
  role: 'viewer',
  access: { permissions: ['observations.read'], asset_group_id: '' },
});
const current = ref(user());
vi.mock('../platform/src/session', () => ({
  session: {
    api: { request },
    get current() {
      return current;
    },
  },
}));
const window = { start: '2026-12-01T00:00:00Z', end: '2026-12-08T00:00:00.000001Z' };
const base = '/overview/group-operations';
const east = { tenant_id: 'east', name: '东区公司' },
  west = { tenant_id: 'west', name: '西区公司' };
const unknown = { status: 'unknown', count: null };
const eastCounts = {
  window,
  overdue: { status: 'complete', count: '2' },
  open: { status: 'observed', count: '0' },
  unverified: unknown,
};
const mountPanel = () => mount(GroupOperations, { props: { window }, global: { plugins: [registerAnt] } });
let view: ReturnType<typeof mountPanel>;
async function open() {
  view = mountPanel();
  expect(request).not.toHaveBeenCalled();
  const el = view.get('details');
  (el.element as HTMLDetailsElement).open = true;
  await el.trigger('toggle');
  await flushPromises();
}
afterEach(() => {
  view?.unmount();
  request.mockReset();
  current.value = user();
});
describe('集团运营汇总', () => {
  it('分别合计三项指标，一家公司读取失败时保留另一家，观测到零与未知分别显示', async () => {
    let ready = false;
    request.mockImplementation(async (path: string, options: { body: unknown }) => {
      expect(options.body).toEqual(window);
      if (path === base) return { window, items: [east, west] };
      if (path.endsWith('/east')) return eastCounts;
      if (!ready) throw Error('子公司暂不可用');
      return {
        window,
        overdue: { status: 'complete', count: '3' },
        open: unknown,
        unverified: { status: 'observed', count: '4' },
      };
    });
    await open();
    const totals = () => view.get('[aria-label="子公司运营统计合计"]').text();
    expect(totals()).toMatch(/逾期调查任务\s*已观测 2.*期末采集异常\s*已观测 0.*历史状态待核实\s*未知/);
    expect(view.text()).toContain('暂不可用');
    ready = true;
    await view.get('button[aria-label="核对西区公司"]').trigger('click');
    await flushPromises();
    expect(totals()).toMatch(/逾期调查任务\s*合计 5.*期末采集异常\s*已观测 0.*历史状态待核实\s*已观测 4/);
    expect(view.findAll('tbody tr').at(-1)?.text()).toContain('未知');
  });
  it('撤销委托时丢弃途中收到的数量，受限资产组不发起查询', async () => {
    let lists = 0;
    request.mockImplementation(async (path: string) =>
      path === base ? { window, items: ++lists === 1 ? [east] : [] } : eastCounts,
    );
    await open();
    expect(view.text()).toContain('该时点没有已授权运营汇总的子公司');
    expect(view.text()).not.toContain('东区公司');
    current.value.access.asset_group_id = 'limited';
    await flushPromises();
    expect(view.find('details').exists()).toBe(false);
    expect(request).toHaveBeenCalledTimes(3);
  });
  it('拒绝另一统计时点和把采样标成完整总数的响应，选择新时间清除旧数量', async () => {
    const another = { ...window, end: '2026-12-08T00:00:00.000002Z' };
    request.mockImplementation(async (path: string, options: { body: typeof window }) => {
      if (path === base) return { window: options.body, items: options.body.end === window.end ? [east, west] : [] };
      return path.endsWith('/east')
        ? { ...eastCounts, window: another }
        : { ...eastCounts, open: { status: 'complete', count: '0' } };
    });
    await open();
    expect(view.get('[aria-label="子公司运营统计合计"]').text()).not.toContain('已观测 0');
    for (const company of [east, west]) {
      expect(view.get('tr[data-row-key="' + company.tenant_id + '"]').text()).toContain('暂不可用');
    }
    await view.setProps({ window: another });
    await flushPromises();
    expect(view.text()).toContain('该时点没有已授权运营汇总的子公司');
  });
  it('告警汇总区分完整与已观测，按级别合计', async () => {
    const metric = (status: string, ...counts: string[]) =>
      Object.fromEntries(
        ['total', 'critical', 'high', 'medium', 'low'].map((key, i) => [key, { status, count: counts[i] }]),
      );
    request.mockImplementation(async (path: string) => {
      if (path === '/overview/group-alerts') return { window, items: [east, west] };
      return {
        window,
        ...(path.endsWith('/east')
          ? metric('complete', '30', '1', '4', '10', '15')
          : metric('observed', '1200', '0', '200', '400', '600')),
      };
    });
    view = mount(GroupAlerts, { props: { window }, global: { plugins: [registerAnt] } });
    const el = view.get('details');
    (el.element as HTMLDetailsElement).open = true;
    await el.trigger('toggle');
    await flushPromises();
    expect(view.get('[aria-label="子公司告警统计合计"]').text()).toMatch(/告警总数\s*已观测 1,230.*高危\s*已观测 204/);
    expect(view.get('tr[data-row-key="east"]').text()).toContain('30');
    expect(view.get('tr[data-row-key="west"]').text()).toContain('已观测 1,200');
  });
});
