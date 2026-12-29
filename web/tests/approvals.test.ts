import { flushPromises, mount } from '@vue/test-utils';
import { shallowRef } from 'vue';
import { createMemoryHistory, createRouter } from 'vue-router';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { registerAnt } from '../packages/shared/src/ant';
import ApprovalLevels from '../platform/src/features/approvals/ApprovalLevels.vue';
import {
  approvalLevels,
  approverNames,
  encodeLevels,
  mayApprove,
  validApprovers,
} from '../platform/src/features/approvals/approvers';
import {
  canDecide,
  readRequests,
  submissionKind,
  type ResponseRequest,
} from '../platform/src/features/approvals/responseRequests';
import { readPlans } from '../platform/src/features/decisions/automation';
import AutomationSettings from '../platform/src/features/settings/AutomationSettings.vue';
import AiOpsView from '../platform/src/views/AiOpsView.vue';
import { principal } from './fixtures';

const { request } = vi.hoisted(() => ({ request: vi.fn() }));
const current = shallowRef({ ...principal });
vi.mock('../platform/src/session', () => ({
  session: {
    api: { request },
    get current() {
      return current;
    },
  },
}));
const people = {
  items: [
    { id: principal.id, name: '管理员', plan_access: true },
    { id: 'user_lead', name: '安全主管', plan_access: true },
    { id: 'user_duty', name: '值班员', plan_access: false },
  ],
};
const pending: ResponseRequest = {
  id: 'request_' + '1'.repeat(32),
  sensor_id: 'sensor_edge',
  sensor_name: '出口采集器',
  kind: 'response.block',
  intent: { connector_id: 'firewall_edge', target_ip: '198.51.100.10', ttl_seconds: 300, reason: '持续扫描业务系统' },
  approver_ids: ['user_lead', []],
  approvals: [],
  created_by: 'user_duty',
  created_at: '2026-12-29T01:00:00Z',
  confirm_until: '2099-12-29T02:00:00Z',
  state: 'pending',
  note: '',
  task_id: '',
  closed_at: null,
};
const settings = {
  revision: 3,
  ceiling: 'full',
  paused: false,
  emergency_stopped: false,
  manual_approvers: ['user_lead'],
};
const metrics = {
  timezone: 'UTC',
  start: '2026-12-29T00:00:00Z',
  end: '2026-12-30T00:00:00Z',
  triage_count: 0,
  triage_mean_ms: null,
  pending: 0,
  executed: 0,
  automatic: 0,
  rejected: 0,
  protected: 0,
};
async function router(path: string) {
  const result = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/:all(.*)*', component: { template: '<div />' } }],
  });
  await result.push(path);
  return result;
}
const button = (text: string, root: ParentNode = document.body) =>
  [...root.querySelectorAll('button')].find(v => v.textContent?.replace(/\s/g, '') === text)!;

beforeEach(() => {
  document.body.innerHTML = '';
  request.mockReset();
  current.value = { ...principal };
});

describe('分级审批', () => {
  it('审批级别与接口格式一致，各级须能由不同的人完成', () => {
    expect(encodeLevels([['user_lead'], ['user_duty', 'user_lead'], []])).toEqual([
      'user_lead',
      ['user_duty', 'user_lead'],
      [],
    ]);
    expect(encodeLevels([[], []])).toBeUndefined();
    expect(approvalLevels(2, ['user_lead'])).toEqual([['user_lead'], []]);
    expect(validApprovers(['user_lead', 'user_lead'], 2)).toBe(false);
    expect(validApprovers(['user_lead'], 2)).toBe(false);
    expect(validApprovers([['user_lead', 'user_duty'], 'user_lead'], 2)).toBe(true);
    expect(approverNames(['user_lead', 'user_gone'], people.items)).toBe('安全主管、user_gone');
  });

  it('只允许轮到的人确认，并给后面的级别留出审批人', () => {
    expect(mayApprove([[], 'user_lead'], [], 'user_lead')).toBe(false);
    expect(mayApprove([[], 'user_lead'], [], 'user_duty')).toBe(true);
    expect(mayApprove([[], 'user_lead'], ['user_duty'], 'user_lead')).toBe(true);
    expect(mayApprove(undefined, ['user_duty'], 'user_duty')).toBe(false);
    expect(canDecide(pending, 'user_lead')).toBe(true);
    expect(canDecide(pending, 'user_duty')).toBe(false);
    expect(canDecide({ ...pending, state: 'expired' }, 'user_lead')).toBe(false);
  });

  it('可以增加和移除审批级别', async () => {
    const w = mount(ApprovalLevels, {
      props: { levels: [['user_lead']], approvers: people.items, 'onUpdate:levels': levels => w.setProps({ levels }) },
      global: { plugins: [registerAnt] },
    });
    expect(w.text()).not.toContain('移除');
    await w.findAll('button').at(-1)!.trigger('click');
    expect(w.props('levels')).toEqual([['user_lead'], []]);
    await w.findAll('button')[0]!.trigger('click');
    expect(w.props('levels')).toEqual([[]]);
    await w.setProps({ optional: true, levels: [] });
    expect(w.text().replace(/\s/g, '')).toContain('添加审批');
  });

  it('提交回执区分任务与申请，不完整的申请不当作空列表', async () => {
    expect(submissionKind({ id: 'task_' + 'a'.repeat(32) })).toBe('task');
    expect(submissionKind({ id: pending.id })).toBe('request');
    expect(submissionKind({ id: 'other' })).toBeUndefined();
    request.mockResolvedValue({ items: [{ ...pending, state: 'issued' }] });
    await expect(readRequests(new AbortController().signal)).rejects.toThrow('处置申请未完整返回');
  });

  it('审批人在值守页同意申请，驳回须填写原因', async () => {
    let row: ResponseRequest = pending;
    current.value = { ...principal, id: 'user_lead' };
    request.mockImplementation(async (path: string, options?: { method?: string; body?: unknown }) => {
      if (path === '/decision-automation') return { settings, scenes: [] };
      if (path.startsWith('/decision-plans/metrics?')) return metrics;
      if (path === '/decision-policies/approvers') return people;
      if (path === '/response-requests') return { items: [row] };
      if (options?.method === 'POST')
        return (row = { ...pending, approvals: [{ actor_id: 'user_lead', revision: 1, at: '2026-12-29T01:05:00Z' }] });
      return { items: [], next_cursor: '' };
    });
    const w = mount(AiOpsView, {
      attachTo: document.body,
      global: { plugins: [registerAnt, await router('/ai/ai-ops?view=requests')] },
    });
    await flushPromises();
    expect(w.text()).toContain('处置申请（1）');
    expect(w.text()).toContain('198.51.100.10');
    expect(w.text()).toContain('第 1 级 安全主管');
    button('驳回').click();
    await flushPromises();
    expect(button('驳回处置').disabled).toBe(true);
    button('返回').click();
    await flushPromises();
    button('同意').click();
    await flushPromises();
    button('同意处置').click();
    await flushPromises();
    expect(request).toHaveBeenCalledWith(
      '/response-requests/' + pending.id + '/decision',
      expect.objectContaining({ body: { decision: 'approve', reason: '' } }),
    );
    expect(w.text()).toContain('安全主管 已同意');
    expect(button('同意')).toBeUndefined();
    w.unmount();
  });

  it('有决策策略权限的审批人可以看到他人策略产生的方案', async () => {
    const plan = {
      run: {
        schema_version: 'decision-continuous.v1',
        tenant_id: principal.tenant_id,
        created_by: 'user_owner',
        state: 'awaiting_confirmation',
        id: 'continuous_one',
        evaluation_id: 'evaluation_one',
        sha256: 'a'.repeat(64),
        event_id: 'event_one',
        policy_id: 'policy_one',
        policy_revision: 1,
        target_ip: '192.0.2.10',
        created_at: '2026-12-29T01:00:00Z',
        expires_at: '2027-06-29T01:00:00Z',
      },
      state: 'awaiting_confirmation',
      task_id: '',
      task_state: '',
    };
    request.mockResolvedValue({ items: [plan], next_cursor: '' });
    const signal = new AbortController().signal;
    await expect(readPlans('', 20, signal)).rejects.toThrow('待确认方案未完整返回');
    current.value = { ...principal, decision_policy_access: true };
    expect((await readPlans('', 20, signal)).items).toHaveLength(1);
  });

  it('自动处置设置保存人工处置审批，并说明场景为什么不能自动执行', async () => {
    const scene = {
      id: 'policy_scan',
      name: '扫描处置',
      revision: 4,
      active: true,
      level: 'full',
      effective: 'full',
      small_block_max_seconds: 7200,
      blockers: ['device_unverified', 'score_samples'],
    };
    request.mockImplementation(async (path: string, options?: { method?: string }) => {
      if (options?.method === 'PUT') return { ...settings, revision: 4, manual_approvers: [] };
      if (path === '/decision-automation')
        return { settings, scenes: [scene, { ...scene, id: 'policy_ready', blockers: [] }] };
      if (path === '/decision-policies/approvers') return people;
      return { items: [], required_samples: 50 };
    });
    const w = mount(AutomationSettings, {
      attachTo: document.body,
      global: { plugins: [registerAnt, await router('/system/settings')] },
    });
    await flushPromises();
    expect(w.text()).toContain('联动设备没有验证过，改为人工确认');
    expect(w.text()).toContain('人工结论不足 50 条，改为人工确认');
    expect(w.text()).toContain('已满足');
    expect(w.text()).toContain('安全主管');
    button('移除').click();
    await flushPromises();
    await w.get('form').trigger('submit');
    await flushPromises();
    expect(request).toHaveBeenCalledWith(
      '/decision-automation',
      expect.objectContaining({
        method: 'PUT',
        body: { expected_revision: 3, ceiling: 'full', paused: false, manual_approvers: [] },
      }),
    );
    w.unmount();
  });
});
