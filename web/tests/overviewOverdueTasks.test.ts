import { flushPromises, mount, RouterLinkStub } from '@vue/test-utils';
import { ref } from 'vue';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Principal } from '../packages/shared/src/types';
import { registerAnt } from '../packages/shared/src/ant';
import OverdueTasks from '../platform/src/features/overview/OverdueTasks.vue';
import { validOverdueTasks, type OverdueTasksPage } from '../platform/src/features/overview/overdueTasks';
import { deferred } from './fixtures';

const { request } = vi.hoisted(() => ({ request: vi.fn() }));
const investigator: Principal = {
  id: 'reader',
  tenant_id: 'tenant_a',
  username: '调查员',
  role: 'viewer',
  incident_access: true,
  csrf_token: 'token',
};
const current = ref<Principal | null>(investigator);
vi.mock('../platform/src/session', () => ({
  session: {
    api: { request },
    get current() {
      return current;
    },
  },
}));
const window = { start: '2026-11-03T00:00:00Z', end: '2026-11-04T00:00:00Z' };
const result = (): OverdueTasksPage => ({
  definition: 'incident-task-backlog.v1',
  window,
  tenant_id: 'tenant_a',
  page: 1,
  limit: 20,
  snapshot: 'c'.repeat(64),
  total: 1,
  items: [
    {
      id: 'task_carried',
      incident_id: 'case_a',
      revision: 2,
      title: '核对值班记录',
      status: 'in_progress',
      assignee_name: '值班员',
      due_at: '2026-10-31T10:00:00Z',
    },
  ],
});
const panel = () =>
  mount(OverdueTasks, { props: { window }, global: { plugins: [registerAnt], stubs: { RouterLink: RouterLinkStub } } });
beforeEach(() => {
  current.value = { ...investigator };
  request.mockReset();
});

describe('期末逾期调查任务', () => {
  it('包含上期遗留，明细沿用期末快照并能打开原事件', async () => {
    request.mockResolvedValue(result());
    const w = panel();
    try {
      await flushPromises();
      expect(w.text()).toContain('期末逾期 1 项');
      expect(w.text()).not.toContain('核对值班记录');
      await w.get('button[aria-expanded="false"].ant-btn').trigger('click');
      await flushPromises();
      expect(request.mock.calls[1]![1].body).toMatchObject({ ...window, snapshot: result().snapshot });
      expect(w.text()).toContain('核对值班记录');
      expect(w.text()).toContain('处理中');
      expect(w.getComponent(RouterLinkStub).props('to')).toEqual({
        path: '/incidents',
        query: { incident_id: 'case_a' },
      });
      request.mockRejectedValueOnce(new Error('任务修订不完整'));
      await w.setProps({ window: { ...window, start: '2026-11-02T00:00:00Z' } });
      await flushPromises();
      expect(w.text()).toContain('任务修订不完整');
      expect(w.text()).not.toContain('期末逾期 0');
    } finally {
      w.unmount();
    }
  });
  it('撤权时中止请求，普通观测或资产组会话均不显示调查任务', async () => {
    const pending = deferred<OverdueTasksPage>();
    request.mockReturnValueOnce(pending.promise);
    const w = panel();
    try {
      const signal = request.mock.calls[0]![1].signal;
      current.value = { ...investigator, incident_access: false };
      await flushPromises();
      pending.resolve(result());
      await flushPromises();
      expect(signal.aborted).toBe(true);
      expect(w.text()).toBe('');
      current.value = { ...investigator, access: { permissions: ['incidents.manage'], asset_group_id: 'group_a' } };
      await flushPromises();
      expect(w.text()).toBe('');
      expect(request).toHaveBeenCalledTimes(1);
    } finally {
      w.unmount();
    }
  });
  it('拒绝其他租户、已完成任务或截止时点相等的行，区分真实空清单', () => {
    const p = result();
    const valid = (value: unknown) => validOverdueTasks(value, 'tenant_a', window, 1, 20);
    expect(valid(p)).toBe(true);
    expect(valid({ ...p, total: 0, items: [] })).toBe(true);
    expect(valid({ ...p, tenant_id: 'other' })).toBe(false);
    expect(valid({ ...p, items: [{ ...p.items[0], status: 'completed' }] })).toBe(false);
    expect(valid({ ...p, items: [{ ...p.items[0], due_at: window.end }] })).toBe(false);
    expect(valid({ ...p, items: [{ ...p.items[0], due_at: '2026-11-03T23:59:59.999999999Z' }] })).toBe(true);
  });
});
