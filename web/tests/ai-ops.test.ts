import { randomUUID, webcrypto } from 'node:crypto';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { DOMWrapper, flushPromises, mount } from '@vue/test-utils';
import { shallowRef } from 'vue';
import { createMemoryHistory, createRouter } from 'vue-router';
import { Select, message } from 'ant-design-vue';
import { registerAnt } from '../packages/shared/src/ant';
import { ApiError } from '../packages/shared/src/api';
import { goJSONDigest } from '../packages/shared/src/utils/goJSONDigest';
import { click, closedMessage, principal } from './fixtures';
import { analysisOverview, analysisProvider, chatJob } from './analysisFixtures';
import { triageDigest, triageEvent, triageJob, triagePage } from './triageFixtures';
import { naturalAlertQuery } from '../platform/src/features/copilot/search';
import CopilotDrawer from '../platform/src/features/copilot/CopilotDrawer.vue';
import CopilotAnalysis from '../platform/src/features/copilot/CopilotAnalysis.vue';
import CopilotAlertTriage from '../platform/src/features/copilot/CopilotAlertTriage.vue';
import AutomationSettings from '../platform/src/features/settings/AutomationSettings.vue';
import TriageCalibration from '../platform/src/features/settings/TriageCalibration.vue';
import EmergencySettings from '../platform/src/features/settings/EmergencySettings.vue';
import { readEmergency, resumeEmergency, stopEmergency } from '../platform/src/features/settings/emergency';
import DecisionPolicyForm from '../platform/src/features/decisions/DecisionPolicyForm.vue';
import {
  orderedPolicy,
  type PolicyChange,
  type PolicyRecord,
} from '../platform/src/features/decisions/decisionPolicies';
import { readActivity, readAutomation, readMetrics, readPlans } from '../platform/src/features/decisions/automation';
import AiOpsView from '../platform/src/views/AiOpsView.vue';
import App from '../platform/src/App.vue';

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
const settings = { revision: 2, ceiling: 'full', paused: false, emergency_stopped: false, manual_approvers: [] };
const metrics = {
  timezone: 'UTC',
  start: '2026-11-26T00:00:00Z',
  end: '2026-11-27T00:00:00Z',
  triage_count: 18,
  triage_mean_ms: 2450,
  pending: 0,
  executed: 3,
  automatic: 2,
  rejected: 1,
  protected: 4,
};
async function routerFor(path: string) {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      {
        path: '/ai/ai-ops',
        component: AiOpsView,
        meta: { title: 'AI 值守', navWorkspace: 'ai-ops', navGroup: 'ai', admin: true },
      },
      { path: '/main', component: { template: '<h1>同租户页面</h1>' }, meta: { title: '同租户页面' } },
      { path: '/ai/assistant', component: { template: '<h1>智能对话</h1>' } },
      { path: '/sensors/tasks', component: { template: '<h1>任务记录</h1>' } },
      { path: '/system/settings', component: { template: '<h1>系统设置</h1>' } },
      { path: '/response/policies', component: { template: '<h1>决策策略</h1>' } },
      { path: '/alerts/list', component: { template: '<h1>告警列表</h1>' } },
    ],
  });
  await router.push(path);
  return router;
}
beforeEach(() => {
  current.value = { ...principal };
  request.mockReset();
  vi.stubGlobal('crypto', { subtle: webcrypto.subtle, randomUUID });
  vi.spyOn(message, 'success').mockImplementation(closedMessage);
});
describe('AI 值守和全局助手', () => {
  it('值守显示急停，管理员可定位系统设置，查看者只读', async () => {
    request.mockImplementation(async (path: string) => {
      if (path === '/decision-automation') return { settings: { ...settings, emergency_stopped: true }, scenes: [] };
      if (path.startsWith('/decision-plans/metrics?')) return metrics;
      return { items: [], next_cursor: '' };
    });
    const router = await routerFor('/ai/ai-ops');
    const wrapper = mount(AiOpsView, { global: { plugins: [registerAnt, router] } });
    await flushPromises();
    expect(wrapper.text()).toContain('应急停止已生效');
    expect(wrapper.text()).not.toContain('暂停自动处置');
    expect(wrapper.get('a[href*="section=emergency"]').text()).toBe('查看应急控制');
    current.value = { ...principal, role: 'viewer' };
    await flushPromises();
    expect(wrapper.find('a[href*="section=emergency"]').exists()).toBe(false);
    expect(wrapper.text()).toContain('应急停止已生效');
  });

  it('应急控制保留原请求键，逐条查看回读并恢复原操作', async () => {
    const endpoint = '/decision-automation/emergency';
    const started = '2026-11-27T04:00:00Z';
    const running = { id: 'emergency_fixture', revoke_active: true, started_at: started, resumed_at: null };
    const completed = { ...running, resumed_at: '2026-11-27T04:01:00Z' };
    const first = {
      original_task_id: 'task_alpha',
      sensor_id: 'sensor_1',
      source_kind: 'gateway.block_flow',
      lease_until: '2026-11-27T04:00:30Z',
      task_id: 'task_revoke',
      code: '',
      state: 'revoked',
      verified_at: '2026-11-27T04:00:17Z',
    };
    const second = {
      ...first,
      original_task_id: 'task_zeta',
      source_kind: 'response.block',
      task_id: '',
      code: 'receipt_missing',
      state: 'unknown',
      verified_at: null,
    };
    let emergency: typeof running | typeof completed | null = null;
    let submissions = 0;
    request.mockImplementation(async (path: string, options) => {
      if (path === endpoint && options.method === 'POST') {
        if (++submissions === 1) throw new Error('连接中断，结果待核对');
        return (emergency = running);
      }
      if (path === endpoint + '/' + running.id + '/resume') return (emergency = completed);
      if (path.startsWith(endpoint + '?')) {
        if (!emergency) return { emergency, items: [], next_cursor: '' };
        if (path.includes('cursor=task_alpha')) return { emergency, items: [second], next_cursor: '' };
        return { emergency, items: [first], next_cursor: first.original_task_id };
      }
      throw new Error(path);
    });
    const router = await routerFor('/system/settings?section=emergency');
    const wrapper = mount(EmergencySettings, { attachTo: document.body, global: { plugins: [registerAnt, router] } });
    await flushPromises();
    const body = new DOMWrapper(document.body);
    await click('应急停止');
    await body.get('.ant-modal input[type="checkbox"]').setValue(true);
    await click('确认停止');
    await flushPromises();
    expect(body.get('.ant-modal').text()).toContain('连接中断，结果待核对');
    expect(body.get('.ant-modal input[type="checkbox"]').attributes('disabled')).toBeDefined();
    await click('确认停止');
    await flushPromises();
    const commands = request.mock.calls.filter(([path]) => path === endpoint);
    expect(commands).toHaveLength(2);
    expect(commands[0]?.[1].headers).toEqual(commands[1]?.[1].headers);
    expect(commands[1]?.[1].body).toEqual({ revoke_active: true });
    expect(wrapper.text()).toContain('已撤销');
    expect(wrapper.get('a[href*="task=task_alpha"]').text()).toBe('task_alpha');
    await click('下一页');
    await flushPromises();
    expect(wrapper.text()).toContain('结果未知');
    await click('上一页');
    await flushPromises();
    await click('解除应急停止');
    await click('确认解除');
    await flushPromises();
    expect(request).toHaveBeenCalledWith(
      endpoint + '/' + running.id + '/resume',
      expect.objectContaining({ method: 'POST' }),
    );
    expect(wrapper.text()).toContain('未启用');
    expect(wrapper.text()).toContain('已撤销');
  });

  it('应急控制拒绝损坏的分页与操作回执', async () => {
    const signal = new AbortController().signal;
    const item = {
      id: 'emergency_fixture',
      revoke_active: false,
      started_at: '2026-11-27T04:00:00Z',
      resumed_at: null,
    };
    for (const data of [
      {},
      { emergency: item, items: [], next_cursor: 'task_invented' },
      { emergency: item, items: [{ state: 'revoked' }], next_cursor: '' },
      { emergency: { ...item, started_at: 'invalid' }, items: [], next_cursor: '' },
      { emergency: null, items: [], next_cursor: 'task_invented' },
    ]) {
      request.mockResolvedValueOnce(data);
      await expect(readEmergency('', '', 20, signal)).rejects.toThrow('未完整返回');
    }
    request.mockResolvedValueOnce({ emergency: item, items: [], next_cursor: '' });
    await expect(readEmergency('emergency_other', '', 20, signal)).rejects.toThrow('未完整返回');
    request.mockResolvedValueOnce(item);
    await expect(stopEmergency(true, 'emergency_key', signal)).rejects.toThrow('停止回执待核对');
    request.mockResolvedValueOnce(item);
    await expect(resumeEmergency(item.id, signal)).rejects.toThrow('恢复回执待核对');
  });

  it('绑定实际指标、暂停回执与同一列表的处置流水', async () => {
    let saved = settings;
    request.mockImplementation(async (path: string) => {
      if (path === '/decision-automation') return { settings: saved, scenes: [] };
      if (path === '/decision-automation/pause') return (saved = { ...settings, revision: 3, paused: true });
      if (path.startsWith('/decision-plans/metrics?')) return metrics;
      if (path.startsWith('/decision-plans/activity?'))
        return {
          items: [
            {
              id: 'task_owned',
              at: metrics.start,
              kind: 'release',
              state: 'revoked',
              object: '192.0.2.12',
              code: '',
              task_id: 'task_owned',
            },
          ],
          next_cursor: '',
        };
      if (path.startsWith('/decision-plans?')) return { items: [], next_cursor: '' };
      throw new Error(path);
    });
    const router = await routerFor('/ai/ai-ops');
    const wrapper = mount(AiOpsView, { global: { plugins: [registerAnt, router] } });
    await flushPromises();
    expect(wrapper.text()).toContain('平均 2.45 秒');
    expect(wrapper.text()).toContain('自动执行 2');
    expect(wrapper.text()).toContain('没有待确认的方案');
    expect(wrapper.get('a[href*="section=automation"]').text()).toBe('自动处置设置');
    await wrapper
      .findAll('button')
      .find(button => button.text() === '暂停自动处置')!
      .trigger('click');
    await flushPromises();
    expect(request).toHaveBeenCalledWith('/decision-automation/pause', {
      method: 'POST',
      signal: expect.any(AbortSignal),
    });
    expect(wrapper.text()).toContain('人机协同');
    await wrapper
      .findAll('button')
      .find(button => button.text() === '查看处置流水')!
      .trigger('click');
    await flushPromises();
    expect(wrapper.findAll('table')).toHaveLength(1);
    expect(wrapper.text()).toContain('设备解除回读');
    expect(wrapper.text()).toContain('已解除');
  });

  it('查看者在当前页打开助手，只检索授权数据且切换账号即清空抽屉', async () => {
    current.value = { ...principal, role: 'viewer' };
    request.mockResolvedValue({ items: [], total: 7, page: 1, page_size: 10 });
    const router = await routerFor('/main');
    const wrapper = mount(App, { attachTo: document.body, global: { plugins: [registerAnt, router] } });
    try {
      await wrapper.get('.copilot-entry').trigger('click');
      await vi.waitFor(() => expect(document.querySelector('.ant-drawer-content')).toBeTruthy());
      const drawer = new DOMWrapper(document.querySelector('.ant-drawer-content')!);
      expect(drawer.text()).toContain('同租户页面');
      expect(drawer.text()).not.toContain('打开智能对话');
      expect(router.currentRoute.value.path).toBe('/main');
      await drawer.get('input[aria-label="检索描述"]').setValue('查询最近 12 小时的高危告警');
      await drawer.get('form').trigger('submit');
      await flushPromises();
      expect(drawer.text()).toContain('7 条匹配告警');
      expect(request.mock.calls.map(([path]) => path)).toEqual(['/alerts/search']);
      expect(request.mock.calls[0]?.[1].body).toMatchObject({ severity: 'high', keyword: '' });
      current.value = { ...current.value, id: 'viewer_second' };
      await vi.waitFor(() => expect(document.querySelector('.ant-drawer-content')).toBeNull());
    } finally {
      wrapper.unmount();
    }
  });

  it('自然语言时间和级别不会污染指名的规则关键字', () => {
    const now = new Date('2026-11-26T12:00:00Z');
    const query = naturalAlertQuery('检索近 2 天的中危告警 “高危扫描检测”', now);
    expect(query).toMatchObject({ start: '2026-11-24T12:00:00.000Z', severity: 'medium', keyword: '高危扫描检测' });
    expect(() => naturalAlertQuery('最近 32 天的告警', now)).toThrow('31 天');
    expect(naturalAlertQuery('查询高危或低危告警', now).filter).toBe('severity == "high" || severity == "low"');
    expect(naturalAlertQuery('过去 6 小时的告警，源 IP 192.0.2.0/24 且 目的端口 443', now)).toMatchObject({
      start: '2026-11-26T06:00:00.000Z',
      severity: '',
      keyword: '',
      filter: 'source.ip in {"192.0.2.0/24"} && destination.port == 443',
    });
    expect(() => naturalAlertQuery('源 IP 192.0.2.1 或 范围随便扩大', now)).toThrow('无法识别');
  });

  it('管理员核对模型许可、原提交与真正的编排草稿', async () => {
    const response = {
      ...chatJob,
      template: 'playbook-draft.v1',
      request: { ...chatJob.request, purpose: 'playbook_draft', question: '告警入库后核对再通知值班组' },
      evidence: { ...chatJob.evidence, segments: [] },
      answer: {
        summary: '告警触发后通知',
        observations: [],
        recommendations: [],
        steps: [
          { kind: 'trigger', description: '告警进入平台' },
          { kind: 'notify', description: '通知值班组' },
        ],
      },
    };
    let attempted = false;
    request.mockImplementation(async (path: string, options: { method?: string } = {}) => {
      if (path === '/models/providers') return { items: [analysisProvider], available: true };
      if (path === '/analysis/jobs' && options.method === 'POST') {
        if (!attempted) {
          attempted = true;
          throw new ApiError(0, 'network_unavailable', '原请求结果未知');
        }
        return response;
      }
      if (path.startsWith('/analysis/threads/'))
        return { id: response.request.thread_id, title: response.request.question, jobs: [response], next_cursor: '' };
      return { items: [], next_cursor: '', model_execution_available: true };
    });
    const wrapper = mount(CopilotAnalysis, {
      props: { draft: true, context: 'AI 值守' },
      global: { plugins: [registerAnt] },
    });
    await flushPromises();
    wrapper.getComponent(Select).vm.$emit('update:value', analysisProvider.id);
    await wrapper.get('textarea').setValue(response.request.question);
    await wrapper.get('form').trigger('submit');
    expect(attempted).toBe(false);
    await wrapper.get('input[type=checkbox]').setValue(true);
    await wrapper.get('form').trigger('submit');
    await flushPromises();
    expect(wrapper.text()).toContain('核对原提交');
    await wrapper.get('form').trigger('submit');
    await flushPromises();
    const sends = request.mock.calls.filter(
      ([path, options]) => path === '/analysis/jobs' && options.method === 'POST',
    );
    expect(sends).toHaveLength(2);
    expect(sends[0]?.[1].body).toMatchObject({
      question: response.request.question,
      purpose: 'playbook_draft',
      thread_id: '',
      allow_context: true,
    });
    expect(sends[0]?.[1].headers).toEqual(sends[1]?.[1].headers);
    expect(wrapper.text()).toContain('告警触发后通知');
    expect(wrapper.text()).toContain('通知值班组');
    expect(sends.every(([path]) => path === '/analysis/jobs')).toBe(true);
  });

  it('告警研判提交固定观测标记并显示原事实，抽屉的处置入口保持只读', async () => {
    request.mockImplementation(async (path: string, options: { body?: object; method?: string } = {}) =>
      path === '/models/providers'
        ? { items: [analysisProvider], available: true }
        : options.method === 'POST'
          ? { ...triageJob, request: options.body }
          : triagePage,
    );
    const wrapper = mount(CopilotAlertTriage, {
      props: { alert: { eventID: triageEvent, digest: triageDigest, title: '测试告警' } },
      global: { plugins: [registerAnt] },
    });
    await flushPromises();
    wrapper.getComponent(Select).vm.$emit('update:value', analysisProvider.id);
    await wrapper.get('input[type=checkbox]').setValue(true);
    await wrapper.get('form').trigger('submit');
    await flushPromises();
    expect(request).toHaveBeenCalledWith(
      '/alerts/' + triageEvent + '/triage?sha256=' + triageDigest,
      expect.objectContaining({
        method: 'POST',
        body: expect.objectContaining({ observation_only: true, raw_sha256: triageDigest }),
      }),
    );
    expect(wrapper.text()).toContain('观察到攻击尝试');
    expect(wrapper.text()).toContain('/owned-validation');
    expect(wrapper.findAll('button').map(button => button.text())).toEqual(['开始研判']);
  });

  it('普通统计问答带入当前页面名称并保留服务端事实引用', async () => {
    request.mockImplementation(async (path: string, options: { method?: string } = {}) => {
      if (path === '/models/providers') return { items: [analysisProvider], available: true };
      if (path === '/analysis/jobs' && options.method === 'POST') return chatJob;
      if (path.startsWith('/analysis/threads/'))
        return { id: chatJob.request.thread_id, title: '统计问答', jobs: [chatJob], next_cursor: '' };
      return { items: [], next_cursor: '', model_execution_available: true };
    });
    const wrapper = mount(CopilotAnalysis, {
      props: { draft: false, context: '流量分析', question: '哪些告警需要核对' },
      global: { plugins: [registerAnt] },
    });
    await flushPromises();
    wrapper.getComponent(Select).vm.$emit('update:value', analysisProvider.id);
    await wrapper.get('input[type=checkbox]').setValue(true);
    await wrapper.get('form').trigger('submit');
    await flushPromises();
    expect(wrapper.text()).toContain('alerts.total');
    expect(request).toHaveBeenCalledWith(
      '/analysis/jobs',
      expect.objectContaining({
        method: 'POST',
        body: expect.objectContaining({ question: '当前页面为「流量分析」。哪些告警需要核对', allow_context: true }),
      }),
    );
  });

  it('解释以当前总览筛选和真实处置指标为准，示例可直接查找并打开告警', async () => {
    const router = await routerFor('/main');
    request.mockImplementation(async (path: string) => {
      if (path.startsWith('/decision-plans/metrics?')) return metrics;
      if (path === '/alerts/search')
        return {
          items: [
            { event_id: 'event_1', '@timestamp': '2026-10-02T00:00:00Z', severity: 'high', rule: { name: 'API 命中' } },
          ],
          total: 1,
        };
      return { items: [], next_cursor: '', execution_available: false };
    });
    const wrapper = mount(CopilotDrawer, {
      props: { context: '态势总览', workspace: 'overview', overview: analysisOverview, chatPath: '/ai/assistant' },
      attachTo: document.body,
      global: { plugins: [registerAnt, router] },
    });
    try {
      await flushPromises();
      const drawer = new DOMWrapper(document.querySelector('.ant-drawer-content')!);
      await click('解释本页数据');
      expect(drawer.text()).toContain('页面所选时段已索引告警 2 条');
      expect(request).not.toHaveBeenCalled();
      await wrapper.setProps({ context: 'AI 值守', workspace: 'ai-ops', overview: undefined });
      await click('解释本页数据');
      await flushPromises();
      expect(drawer.text()).toContain('已完成研判 18 条');
      // 没有带入告警时不显示研判入口。
      expect(drawer.text()).not.toContain('研判这条告警');
      await click('最近24小时的高危告警');
      expect(drawer.text()).toContain('1 条匹配告警');
      expect(drawer.get('.copilot-result a').attributes('href')).toContain('/alerts/list?alert=event_1&at=');
      expect(drawer.get('a[href="/ai/assistant"]').text()).toBe('打开智能对话');
    } finally {
      wrapper.unmount();
    }
  });

  it.each(['admin', 'viewer'] as const)('系统设置按当前授权打开原场景修订并核对全局上限（%s）', async role => {
    current.value = { ...principal, role, decision_policy_access: role === 'viewer' };
    const record: PolicyRecord = {
      id: 'policy_owned',
      tenant_id: principal.tenant_id,
      created_by: principal.id,
      revision: 3,
      active: true,
      name: '测试场景',
      description: '',
      created_at: '2026-11-26T00:00:00Z',
      expires_at: '2027-01-26T00:00:00Z',
      definition_sha256: '',
      definition: {
        schema_version: 'decision-policy.v1',
        mode: 'approval',
        expression: 'confidence >= threshold',
        threshold: 0.8,
        candidate_action: 'block_source',
        max_age_seconds: 3600,
        protected_prefixes: [],
        continuous: { provider_id: analysisProvider.id, provider_revision: analysisProvider.revision },
      },
    };
    record.definition_sha256 = await goJSONDigest(orderedPolicy(record.definition));
    let saved = { ...settings, paused: true };
    request.mockImplementation(async (path: string, options: { method?: string; body?: unknown } = {}) => {
      if (path === '/decision-automation' && options.method === 'PUT') {
        saved = { ...(options.body as typeof saved), revision: 3 };
        return saved;
      }
      if (path === '/decision-automation')
        return {
          settings: saved,
          scenes: [
            {
              id: record.id,
              name: record.name,
              revision: 3,
              active: true,
              level: 'approval',
              effective: 'approval',
              small_block_max_seconds: 7200,
              blockers: [],
            },
          ],
        };
      if (path.endsWith('/revisions/3')) return record;
      if (path === '/decision-policies' && options.method === 'POST') {
        const change = options.body as PolicyChange;
        return {
          ...record,
          revision: 4,
          definition: change.definition,
          definition_sha256: await goJSONDigest(orderedPolicy(change.definition)),
        };
      }
      if (path === '/decision-calibrations') return { items: [], required_samples: 50, recent_samples: 30 };
      if (path === '/decision-policies/approvers') return { items: [] };
      if (path === '/models/providers' || path === '/decision-policies/providers')
        return { items: [analysisProvider], available: true };
      throw new Error(path);
    });
    const router = await routerFor('/system/settings');
    const wrapper = mount(AutomationSettings, { attachTo: document.body, global: { plugins: [registerAnt, router] } });
    try {
      await flushPromises();
      expect(wrapper.text()).toContain('测试场景');
      expect(wrapper.text()).toContain('7200 秒');
      const pause = wrapper.get('input[type=checkbox]');
      if (role === 'admin') {
        await pause.setValue(false);
        await wrapper.get('form').trigger('submit');
        await flushPromises();
        expect(request).toHaveBeenCalledWith(
          '/decision-automation',
          expect.objectContaining({
            method: 'PUT',
            body: { expected_revision: 2, ceiling: 'full', paused: false, manual_approvers: [] },
          }),
        );
      } else {
        expect(pause.attributes('disabled')).toBeDefined();
        await wrapper.get('form').trigger('submit');
        expect(request.mock.calls.some(([, options]) => options?.method === 'PUT')).toBe(false);
      }
      await click('编辑');
      await vi.waitFor(() => expect(wrapper.findComponent(DecisionPolicyForm).exists()).toBe(true));
      expect(wrapper.getComponent(DecisionPolicyForm).props('record')).toEqual(record);
      expect(document.querySelector('.ant-modal')?.textContent).toContain('场景自动化级别');
      const chooser = wrapper
        .getComponent(DecisionPolicyForm)
        .findAllComponents(Select)
        .find(select => select.attributes('aria-label') === '场景自动化级别');
      expect(chooser).toBeDefined();
      chooser!.vm.$emit('update:value', 'observe');
      await new DOMWrapper(document.body).get('.ant-modal form').trigger('submit');
      await vi.waitFor(() => expect(wrapper.findComponent(DecisionPolicyForm).exists()).toBe(false));
      expect(request).toHaveBeenCalledWith(
        '/decision-policies',
        expect.objectContaining({
          method: 'POST',
          body: expect.objectContaining({
            id: record.id,
            expected_revision: 3,
            definition: { ...record.definition, automation_level: 'observe' },
          }),
        }),
      );
    } finally {
      wrapper.unmount();
    }
  });

  it('读取接口的结构错误不会变成零统计或可操作的方案', async () => {
    const signal = new AbortController().signal;
    for (const body of [
      { settings: { revision: 0, ceiling: 'observe', paused: false }, scenes: [{ id: 'bad/id' }] },
      { settings: { revision: 0, ceiling: 'invalid', paused: true }, scenes: [] },
    ]) {
      request.mockResolvedValueOnce(body);
      await expect(readAutomation(signal)).rejects.toThrow('未完整返回');
    }
    request.mockResolvedValueOnce({ ...metrics, automatic: metrics.executed + 1 });
    await expect(readMetrics(signal)).rejects.toThrow('未完整返回');
    request.mockResolvedValueOnce({
      items: [{ state: 'awaiting_confirmation', run: { created_by: 'foreign' } }],
      next_cursor: '',
    });
    await expect(readPlans('', 20, signal)).rejects.toThrow('未完整返回');
    request.mockResolvedValueOnce({ items: [], next_cursor: '非法游标' });
    await expect(readActivity('', 20, signal)).rejects.toThrow('未完整返回');
  });

  it('研判准确率列出换算关系，准确率下降后由管理员恢复', async () => {
    const report = {
      samples: 110,
      correct: 88,
      bands: [{ from: 0.9, to: 1, samples: 110, correct: 88, accuracy: 0.795, lower: 0.716 }],
      qualified: true,
      error: 0.1,
      recent_samples: 30,
      recent_accuracy: 0.4,
      expected_accuracy: 0.94,
      degraded: true,
    };
    const suspended = {
      provider_id: 'provider_owned',
      provider_name: '本地模型',
      provider_revision: 3,
      current: true,
      report,
      computed_at: '2026-12-01T00:00:00Z',
      suspended_at: '2026-12-01T00:00:00Z' as string | null,
      resumed_at: null as string | null,
    };
    const learning = {
      ...suspended,
      provider_revision: 2,
      current: false,
      suspended_at: null,
      report: {
        ...report,
        samples: 12,
        correct: 9,
        bands: [],
        qualified: false,
        recent_samples: 0,
        recent_accuracy: 0,
        expected_accuracy: 0,
        degraded: false,
      },
    };
    let items = [suspended, learning];
    request.mockImplementation(async (path: string, options: { method?: string } = {}) => {
      if (path === '/decision-calibrations') return { items, required_samples: 50, recent_samples: 30 };
      if (path === '/decision-calibrations/provider_owned/3/resume' && options.method === 'POST') {
        items = [{ ...suspended, suspended_at: null, resumed_at: '2026-12-02T00:00:00Z' }, learning];
        return { resumed: true };
      }
      throw new Error(path);
    });
    const wrapper = mount(TriageCalibration, {
      props: { admin: false },
      attachTo: document.body,
      global: { plugins: [registerAnt] },
    });
    try {
      await flushPromises();
      expect(wrapper.text()).toContain('已改为人工确认');
      expect(wrapper.text()).toContain('90%–100% → 80%');
      expect(wrapper.text()).toContain('40%，预期 94%');
      expect(wrapper.text()).toContain('还差 38 条');
      expect(wrapper.text()).not.toContain('恢复自动处置');
      await wrapper.setProps({ admin: true });
      await click('恢复自动处置');
      await vi.waitFor(() => expect(document.querySelector('.ant-modal-confirm')).not.toBeNull());
      document.querySelector<HTMLButtonElement>('.ant-modal-confirm .ant-btn-primary')!.click();
      await vi.waitFor(() => expect(wrapper.text()).toContain('已按结论换算'));
      expect(wrapper.text()).not.toContain('已改为人工确认');
      request.mockResolvedValueOnce({ items: [{ ...suspended, report: {} }], required_samples: 50 });
      await click('刷新准确率');
      await vi.waitFor(() => expect(wrapper.text()).toContain('研判准确率未完整返回'));
    } finally {
      wrapper.unmount();
    }
  });
});
