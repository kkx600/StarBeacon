import { flushPromises, mount } from '@vue/test-utils';
import { afterEach, describe, expect, it, vi } from 'vitest';
import GroupRiskSummary from '../platform/src/features/overview/GroupRiskSummary.vue';
import { registerAnt } from '../packages/shared/src/ant';

const { request } = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('../platform/src/session', () => ({
  session: { api: { request }, current: { value: { id: 'group_viewer', tenant_id: 'hq' } } },
}));
const at = '2025-12-08T09:00:00.000Z';
const east = { tenant_id: 'east', name: '东区' },
  west = { tenant_id: 'west', name: '西区' };
const path = '/overview/group-risk';
const start = () => mount(GroupRiskSummary, { props: { asOf: at }, global: { plugins: [registerAnt] } });
type Wrapper = ReturnType<typeof start>;
let panel: Wrapper | undefined;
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
describe('集团风险逐家对账', () => {
  it('展开后按同一时点合计，部分来源失败时显示已观测，逐家重试后恢复完整数', async () => {
    let failed = true;
    request.mockImplementation(async (url: string, options: { body: { as_of: string } }) => {
      expect(options.body).toEqual({ as_of: at });
      if (url === path) return { as_of: at, items: [east, west] };
      if (url === path + '/west' && failed) throw new Error('来源暂不可用');
      return {
        as_of: at,
        high: url.endsWith('/west') ? '0' : '12',
        uncertain: '1',
        history_incomplete: false,
        counts_complete: true,
      };
    });
    const w = await open();
    expect(w.text()).toContain('已观测 · 待处理高风险 12 · 证据不足 1');
    expect(w.text()).toContain('暂不可用');
    failed = false;
    await w.get('button[aria-label="核对西区"]').trigger('click');
    await flushPromises();
    expect(w.text()).toContain('合计 · 待处理高风险 12 · 证据不足 2');
    expect(w.text()).toContain('已核对 2／2 家');
  });
  it('两家均已响应时，缺少来源回执的公司只计入已观测', async () => {
    request.mockImplementation(async (url: string) =>
      url === path
        ? { as_of: at, items: [east, west] }
        : {
            as_of: at,
            high: '2',
            uncertain: '1',
            history_incomplete: false,
            ...(url.endsWith('/east') ? { counts_complete: false } : {}),
          },
    );
    const w = await open();
    expect(w.text()).toContain('已观测 · 待处理高风险 4 · 证据不足 2');
    expect(w.text()).toContain('已核对 2／2 家');
    expect(w.text()).not.toContain('合计');
  });
  it('以返回时的授权名单剔除已撤销公司，变更时点后清空旧结果', async () => {
    let lists = 0;
    request.mockImplementation(async (url: string, options: { body: { as_of: string } }) => {
      const time = options.body.as_of;
      if (url === path) return { as_of: time, items: time === at ? (++lists === 1 ? [east, west] : [west]) : [] };
      return { as_of: time, high: url.endsWith('/east') ? '99' : '0', uncertain: '0', history_incomplete: true };
    });
    const w = await open();
    expect(w.text()).not.toContain('东区');
    expect(w.text()).not.toContain('99');
    expect(w.text()).toContain('已观测 · 待处理高风险 0');
    await w.get('input[aria-label="集团风险统计时点"]').setValue('2025-12-01T13:00');
    await flushPromises();
    expect(w.text()).toContain('所选时点没有可共享风险汇总的子公司');
    expect(w.text()).not.toContain('西区');
  });
  it('切换统计时点期间返回的旧数量不会进入新窗口', async () => {
    let release!: (v: unknown) => void;
    request.mockImplementation(async (url: string, options: { body: { as_of: string } }) => {
      const time = options.body.as_of;
      if (url === path) return { as_of: time, items: time === at ? [east] : [] };
      return new Promise(resolve => {
        release = resolve;
      });
    });
    const w = await open();
    expect(w.text()).toContain('正在核对');
    await w.setProps({ asOf: '2025-12-07T09:00:00.000Z' });
    await flushPromises();
    release({ as_of: at, high: '99', uncertain: '1', history_incomplete: false });
    await flushPromises();
    expect(w.text()).toContain('没有可共享');
    expect(w.text()).not.toContain('99');
  });
});
