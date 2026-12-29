import { flushPromises, mount } from '@vue/test-utils';
import { createMemoryHistory, createRouter } from 'vue-router';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { registerAnt } from '../packages/shared/src/ant';
import ActionCard from '../platform/src/features/analysis/ActionCard.vue';
import type { ActionResult, AssistantAction } from '../platform/src/features/analysis/actions';
import type { AnalysisJob } from '../platform/src/features/analysis/analysis';
import { chatJob } from './analysisFixtures';

const { request } = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('../platform/src/session', () => ({
  session: { api: { request }, current: { value: { id: 'user_owned', tenant_id: 'tenant_owned', role: 'admin' } } },
}));
const block: AssistantAction = { kind: 'block_ip', target_ip: '198.51.100.10', minutes: 10, reason: '持续扫描' };
function job(executed: ActionResult[] = [], finished = new Date().toISOString()): AnalysisJob {
  return { ...chatJob, finished_at: finished, executed };
}
function devices(ttl = 3600) {
  const at = new Date().toISOString();
  return {
    items: [
      {
        sensor_id: 'sensor_edge',
        sensor_name: '出口采集器',
        registration_id: 'registration_edge',
        sensor_status: 'online',
        last_seen: at,
        host_observed_at: at,
        observation: 'fresh',
        task_supported: true,
        qualification: 'verified',
        connector_id: 'firewall_edge',
        config_sha256: 'a'.repeat(64),
        device_id: 'firewall',
        version: 'fixture/1',
        status: 'ready',
        observed_at: at,
        max_ttl_seconds: ttl,
      },
    ],
    next_cursor: '',
    query: { sensor_id: '', device_id: '', status: '', cursor: '', limit: 100 },
    observed_at: at,
  };
}
async function card(action: AssistantAction, current = job()) {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/:all(.*)*', component: { template: '<div />' } }],
  });
  const wrapper = mount(ActionCard, {
    props: { job: current, action, ordinal: 1 },
    global: { plugins: [registerAnt, router] },
    attachTo: document.body,
  });
  await flushPromises();
  return wrapper;
}
const button = (text: string) =>
  [...document.querySelectorAll('button')].find(v => v.textContent?.replace(/\s/g, '') === text)!;

beforeEach(() => {
  document.body.innerHTML = '';
  request.mockReset();
});

describe('助手操作建议', () => {
  it('确认后才执行，封禁使用所选设备，完成后显示结果', async () => {
    request.mockImplementation(async (path: string) =>
      path.startsWith('/response-connectors?')
        ? devices()
        : { ordinal: 1, kind: 'request', object: 'request_' + '1'.repeat(32), at: '2026-12-29T01:00:00Z' },
    );
    const wrapper = await card(block);
    expect(wrapper.text()).toContain('198.51.100.10，10 分钟');
    expect(request).not.toHaveBeenCalled();
    button('核对并执行').click();
    await vi.waitFor(() => expect(document.body.textContent).toContain('firewall · 出口采集器'));
    expect(request.mock.calls.some(([, options]) => options?.method === 'POST')).toBe(false);
    button('确认执行').click();
    await flushPromises();
    expect(request).toHaveBeenLastCalledWith(
      `/analysis/jobs/${chatJob.id}/actions/1`,
      expect.objectContaining({
        method: 'POST',
        body: { sensor_id: 'sensor_edge', connector_id: 'firewall_edge', config_sha256: 'a'.repeat(64) },
      }),
    );
    expect(wrapper.text()).toContain('已提交审批，查看处置申请');
    expect(button('核对并执行')).toBeUndefined();
    wrapper.unmount();
  });

  it('没有合适的设备时不能执行，失败原因保留在确认框', async () => {
    request.mockResolvedValue(devices(300));
    const wrapper = await card(block);
    button('核对并执行').click();
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain('没有就绪、并且允许这个时长的联动设备'),
    );
    expect(button('确认执行').disabled).toBe(true);
    wrapper.unmount();
    document.body.innerHTML = '';
    request.mockReset();
    request.mockRejectedValue(new Error('告警已经有新的结论，请刷新后核对'));
    const other = await card({
      kind: 'assess_alert',
      record: 'file_gone',
      verdict: 'false_positive',
      reason: '内部扫描',
    });
    expect(other.text()).toContain('此前引用的告警：误报');
    button('核对并执行').click();
    await flushPromises();
    button('确认执行').click();
    await flushPromises();
    expect(document.body.textContent).toContain('告警已经有新的结论');
    expect(other.text()).toContain('核对并执行');
    other.unmount();
  });

  it('已经执行和过期的建议不能再次执行', async () => {
    const report: AssistantAction = { kind: 'create_report', period: 'daily', date: '2026-12-28', reason: '用户要求' };
    const done = await card(
      report,
      job([{ ordinal: 1, kind: 'report', object: 'analysis_one', at: '2026-12-29T01:00:00Z' }]),
    );
    expect(done.text()).toContain('报告正在生成，查看报告');
    expect(done.find('button').exists()).toBe(false);
    done.unmount();
    const old = await card(report, job([], '2020-01-01T00:00:00Z'));
    expect(old.text()).toContain('2026-12-28 所在周期的日报');
    expect(old.text()).toContain('已超过 24 小时');
    expect(old.find('button').exists()).toBe(false);
    old.unmount();
  });
});
