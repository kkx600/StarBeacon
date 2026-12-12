import { flushPromises, mount, RouterLinkStub } from '@vue/test-utils';
import { describe, expect, it, vi } from 'vitest';
import OverviewPriorities from '../platform/src/features/overview/OverviewPriorities.vue';
import { registerAnt } from '../packages/shared/src/ant';

const { request } = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('../platform/src/session', () => ({
  session: { api: { request }, current: { value: { id: 'u_admin', tenant_id: 't_office', role: 'admin' } } },
}));
const window = { start: '2026-11-15T01:00:00Z', end: '2026-11-16T01:00:00Z' };

describe('总览优先处理区', () => {
  it.each([false, true])('按授权请求指标，读取失败可单独展开重试，受限视图为 %s', async restricted => {
    request.mockReset().mockRejectedValue(new Error('本轮统计暂不可用'));
    const w = mount(OverviewPriorities, {
      props: { window, restricted },
      global: { plugins: [registerAnt], stubs: { RouterLink: RouterLinkStub } },
    });
    try {
      const count = restricted ? 2 : 4;
      await vi.dynamicImportSettled();
      await flushPromises();
      const buttons = w.findAll('button[aria-expanded="false"]');
      expect(buttons).toHaveLength(count);
      expect(request).toHaveBeenCalledTimes(count);
      expect(w.find('form').exists()).toBe(false);
      expect(w.text().includes('逾期调查任务')).toBe(!restricted);
      expect(w.text().includes('证据采集异常')).toBe(!restricted);
      for (const button of buttons) {
        expect(button.text()).toContain('读取失败');
        expect(button.text()).not.toContain('0');
        await button.trigger('click');
        const panel = w.get('[role="alert"]');
        expect(panel.text()).toContain('本轮统计暂不可用');
        expect(w.findAll('button[aria-expanded="true"]')).toHaveLength(1);
        expect(w.findAll('[role="alert"]')).toHaveLength(1);
        await panel.get('button').trigger('click');
        await flushPromises();
      }
      expect(request).toHaveBeenCalledTimes(count * 2);
      await buttons[count - 1]!.trigger('click');
      expect(w.find('[role="alert"]').exists()).toBe(false);
    } finally {
      w.unmount();
    }
  });
});
