import { beforeEach, describe, expect, it, vi } from 'vitest';
import { DOMWrapper, flushPromises, mount } from '@vue/test-utils';
import { defineComponent, h } from 'vue';
import { Checkbox, Select, Switch, message } from 'ant-design-vue';
import { createMemoryHistory, createRouter } from 'vue-router';
import { ApiError } from '../packages/shared/src/api';
import { registerAnt } from '../packages/shared/src/ant';
import {
  planRunState,
  validPlan,
  validPlanPage,
  validPlanSpec,
  validPlanRun,
  validRunPage,
  type ReportPlan,
  type ReportPlanChange,
  type ReportPlanRun,
} from '../platform/src/features/analysis/plans';
import { useReportPlans } from '../platform/src/features/analysis/useReportPlans';
import ReportPlanForm from '../platform/src/features/analysis/ReportPlanForm.vue';
import ReportPlansWorkspace from '../platform/src/features/analysis/ReportPlansWorkspace.vue';
import ReportsView from '../platform/src/views/ReportsView.vue';
import { analysisJob, analysisProvider, analysisRow } from './analysisFixtures';
import { button, click, closedMessage, deferred } from './fixtures';
import { platformScreenRoutes } from './routeFixtures';

const { request, download } = vi.hoisted(() => ({ request: vi.fn(), download: vi.fn() }));
vi.mock('../platform/src/session', async () => ({
  session: { api: { request, download }, current: (await import('vue')).shallowRef({ role: 'admin' }) },
}));
const plan: ReportPlan = {
  id: 'plan_owned',
  revision: 1,
  spec: {
    name: '安全日度计划',
    kind: 'daily',
    timezone: 'Asia/Shanghai',
    at: '09:00',
    enabled: true,
    provider_id: '',
    provider_revision: 0,
    allow_context: false,
  },
  next_at: '2026-10-04T01:00:00Z',
  updated_at: '2026-10-03T04:00:00Z',
};
const page = { items: [plan], limit: 32, execution_available: true, model_execution_available: true };
const run: ReportPlanRun = {
  id: 'planrun_owned',
  plan_revision: 1,
  due_at: '2026-10-03T01:00:00Z',
  effective_at: '2026-10-03T01:00:00Z',
  skipped_from: null,
  skipped_until: null,
  request: analysisJob.request,
  state: 'submitted',
  code: 'report_submitted',
  analysis_id: analysisJob.id,
  analysis_state: 'succeeded',
  created_at: '2026-10-03T01:00:01Z',
  finished_at: '2026-10-03T01:00:02Z',
  expires_at: '2027-04-01T01:00:01Z',
};
const runPage = { items: [run], next_cursor: '' };
const formProps = {
  record: null,
  providers: [analysisProvider],
  available: true,
  modelsAvailable: true,
  busy: false,
  error: '',
  unconfirmed: false,
};
const global = { plugins: [registerAnt] };
beforeEach(() => {
  request.mockReset();
  download.mockReset();
  request.mockImplementation((path: string, options?: { body?: ReportPlanChange; method?: string }) =>
    Promise.resolve(
      path === '/analysis/plans'
        ? options?.method === 'POST'
          ? {
              id: options.body!.id,
              revision: options.body!.expected_revision + 1,
              spec: options.body!.spec,
              next_at: options.body!.spec.enabled ? plan.next_at : null,
              updated_at: plan.updated_at,
            }
          : page
        : path.includes('/runs')
          ? runPage
          : path === '/models/providers'
            ? { items: [analysisProvider], available: true }
            : path.startsWith('/analysis/jobs?')
              ? { items: [analysisRow], next_cursor: '', model_execution_available: true }
              : analysisJob,
    ),
  );
  vi.spyOn(message, 'success').mockImplementation(closedMessage);
});
function host() {
  let state!: ReturnType<typeof useReportPlans>;
  const wrapper = mount(
    defineComponent({
      setup() {
        state = useReportPlans();
        return () => h('div');
      },
    }),
  );
  return { state, wrapper };
}
async function fill(label: string, value: string) {
  const input = document.body.querySelector<HTMLInputElement>('input[aria-label="' + label + '"]')!;
  expect(input).not.toBeNull();
  input.value = value;
  input.dispatchEvent(new Event('input', { bubbles: true }));
  await flushPromises();
}

describe('报告计划契约', () => {
  it('拒绝缺失字段、无效模型授权、时区、修订与伪造状态', () => {
    expect(validPlanSpec(plan.spec)).toBe(true);
    expect(validPlan(plan)).toBe(true);
    expect(validPlanPage(page)).toBe(true);
    expect(validPlanRun(run)).toBe(true);
    expect(validRunPage(runPage)).toBe(true);
    for (const bad of [
      null,
      {},
      { ...plan.spec, name: ' ' },
      { ...plan.spec, name: '换\n行' },
      { ...plan.spec, at: '9:00' },
      { ...plan.spec, at: '24:00' },
      { ...plan.spec, kind: 'constructor' },
      { ...plan.spec, timezone: 'Local' },
      { ...plan.spec, timezone: '../etc' },
      { ...plan.spec, timezone: 'unknown/zone' },
      { ...plan.spec, provider_revision: 1 },
      { ...plan.spec, allow_context: true },
      { ...plan.spec, provider_id: 'provider_owned', provider_revision: 1, allow_context: false },
      { ...plan.spec, provider_id: 'bad/id', provider_revision: 1, allow_context: true },
      { ...plan.spec, provider_id: 'provider_owned', provider_revision: 9007199254740992, allow_context: true },
    ])
      expect(validPlanSpec(bad)).toBe(false);
    for (const bad of [
      { ...plan, id: '../plan' },
      { ...plan, revision: 0 },
      { ...plan, next_at: null },
      { ...plan, spec: { ...plan.spec, enabled: false }, next_at: plan.next_at },
    ])
      expect(validPlan(bad)).toBe(false);
    for (const bad of [
      { ...page, limit: 50 },
      { ...page, items: [plan, plan] },
      { ...page, items: null },
      { ...page, execution_available: null },
    ])
      expect(validPlanPage(bad)).toBe(false);
    for (const bad of [
      null,
      {},
      { ...run, state: 'toString' },
      { ...run, analysis_state: 'constructor' },
      { ...run, analysis_id: '' },
      { ...run, plan_revision: 0 },
      { ...run, effective_at: '2026-10-01T00:00:00Z' },
      { ...run, skipped_from: run.due_at },
      { ...run, request: { ...run.request, kind: 'chat' } },
      { ...run, request: { ...run.request, window: { start: 'bad', end: 'bad' } } },
      { ...run, request: { ...run.request, period: 'invalid' } },
      { ...run, state: 'preparing' },
    ])
      expect(validPlanRun(bad)).toBe(false);
    expect(validRunPage({ ...runPage, items: [run, run] })).toBe(false);
    expect(validRunPage({ ...runPage, next_cursor: 'bad/id' })).toBe(false);
  });
  it('区分报告提交、结果未知、过期与停机错过范围', () => {
    expect(planRunState(run)).toBe('已完成');
    expect(planRunState({ ...run, analysis_state: 'uncertain' })).toBe('结果未知');
    expect(planRunState({ ...run, analysis_state: '' })).toBe('报告已到保留期限');
    const preparing = {
      ...run,
      state: 'preparing' as const,
      analysis_id: '',
      analysis_state: '',
      code: '',
      finished_at: null,
    };
    expect(validPlanRun(preparing)).toBe(true);
    expect(planRunState(preparing)).toBe('准备统计');
    expect(planRunState({ ...preparing, state: 'failed' })).toBe('本周期未提交');
    expect(planRunState({ ...preparing, state: 'cancelled' })).toBe('已取消');
    const skipped = {
      ...run,
      due_at: '2026-10-01T01:00:00Z',
      skipped_from: '2026-10-01T01:00:00Z',
      skipped_until: run.effective_at,
    };
    expect(validPlanRun(skipped)).toBe(true);
    expect(validPlanRun({ ...skipped, skipped_until: skipped.skipped_from })).toBe(false);
    expect(validPlanRun({ ...skipped, skipped_from: '2026-09-30T01:00:00Z' })).toBe(false);
  });
});

describe('计划读取与保存', () => {
  it('迟到列表不覆盖当前观测，无效响应保留上次数据', async () => {
    const first = deferred<typeof page>();
    request.mockReturnValueOnce(first.promise);
    const { state, wrapper } = host();
    const oldSignal = request.mock.lastCall?.[1].signal as AbortSignal;
    await state.refresh();
    first.resolve({ ...page, items: [] });
    await flushPromises();
    expect(oldSignal.aborted).toBe(true);
    expect(state.items.value).toEqual([plan]);
    request.mockResolvedValueOnce({});
    await state.refresh();
    expect(state.error.value).toContain('未能完整返回');
    expect(state.items.value).toEqual([plan]);
    request.mockRejectedValueOnce('offline');
    await state.refresh();
    expect(state.error.value).toBe('报告计划读取失败');
    wrapper.unmount();
    expect(await state.refresh()).toBeUndefined();
  });
  it('运行记录只显示当前页，换计划和关闭隔离迟到响应', async () => {
    const { state, wrapper } = host();
    await flushPromises();
    request.mockResolvedValueOnce({ ...runPage, next_cursor: 'cursor_owned' });
    await state.loadRuns(plan.id);
    request.mockResolvedValueOnce({ items: [{ ...run, id: 'older_run' }], next_cursor: '' });
    state.nextPage();
    await flushPromises();
    expect(state.runs.value.map(row => row.id)).toEqual(['older_run']);
    expect(request.mock.lastCall?.[0]).toContain('before=cursor_owned');
    const first = deferred<typeof runPage>();
    request.mockReturnValueOnce(first.promise);
    const loading = state.loadRuns('old_plan');
    await state.loadRuns(plan.id);
    first.resolve({ items: [], next_cursor: '' });
    await loading;
    expect(state.runs.value).toEqual([run]);
    request.mockResolvedValueOnce({});
    await state.loadRuns(plan.id);
    expect(state.runsError.value).toContain('未能完整返回');
    expect(state.runs.value).toEqual([run]);
    request.mockRejectedValueOnce('offline');
    await state.loadRuns(plan.id);
    expect(state.runsError.value).toBe('计划运行记录读取失败');
    state.closeRuns();
    expect(state.runs.value).toEqual([]);
    expect(state.next.value).toBe('');
    wrapper.unmount();
    expect(await state.loadRuns(plan.id)).toBeUndefined();
  });
  it('保存未知结果只能确认精确原输入，确定拒绝可重新配置', async () => {
    const { state } = host();
    await flushPromises();
    const change = { id: plan.id, expected_revision: 1, spec: { ...plan.spec, enabled: false } };
    request.mockRejectedValueOnce(new Error('保存连接中断'));
    await state.save(change);
    expect(state.unconfirmed.value).toBe(true);
    const original = structuredClone(request.mock.lastCall?.[1].body);
    await state.save({ ...change, spec: { ...change.spec, name: '改变输入' } });
    expect(state.actionError.value).toContain('确认原请求');
    expect((await state.confirm())?.spec.enabled).toBe(false);
    expect(request.mock.calls.filter(c => c[1]?.method === 'POST').at(-1)?.[1].body).toEqual(original);
    expect(state.unconfirmed.value).toBe(false);
    request.mockRejectedValueOnce(new ApiError(409, 'conflict', '计划修订已变化'));
    await state.save(change);
    expect(state.unconfirmed.value).toBe(false);
    state.clearAction();
    expect(state.actionError.value).toBe('');
    request.mockResolvedValueOnce({ ...plan, revision: 2, spec: { ...plan.spec, name: '不匹配' } });
    await state.save(change);
    expect(state.unconfirmed.value).toBe(true);
    state.clearAction();
    expect(state.actionError.value).toContain('确认原请求');
    request.mockRejectedValueOnce('offline');
    await state.confirm();
    expect(state.actionError.value).toBe('报告计划保存结果未确认');
  });
  it('重复提交、卸载和中断响应不会继续写入页面', async () => {
    const { state, wrapper } = host();
    await flushPromises();
    const pending = deferred<typeof plan>();
    request.mockReturnValueOnce(pending.promise);
    const sending = state.save({ id: plan.id, expected_revision: 0, spec: plan.spec });
    expect(await state.save({ id: plan.id, expected_revision: 0, spec: plan.spec })).toBeUndefined();
    const signal = request.mock.lastCall?.[1].signal as AbortSignal;
    wrapper.unmount();
    expect(signal.aborted).toBe(true);
    pending.resolve(plan);
    expect(await sending).toBeUndefined();
    expect(await state.save({ id: plan.id, expected_revision: 0, spec: plan.spec })).toBeUndefined();
    expect(await state.confirm()).toBeUndefined();
  });
});

describe('计划配置交互', () => {
  it('统计计划填写自然周期和时区，模型计划需要持续授权', async () => {
    const wrapper = mount(ReportPlanForm, { props: formProps, global, attachTo: document.body });
    await flushPromises();
    expect(button('保存计划').disabled).toBe(true);
    await fill('计划名称', '集团安全报告');
    await fill('计划执行时间', '19:20');
    await wrapper.findAllComponents(Select)[0]!.setValue('weekly', 'value');
    await wrapper.findComponent(Switch).setValue(false, 'checked');
    await click('保存计划');
    expect(wrapper.emitted('save')?.[0]?.[0]).toMatchObject({
      expected_revision: 0,
      spec: {
        name: '集团安全报告',
        kind: 'weekly',
        at: '19:20',
        enabled: false,
        provider_id: '',
        allow_context: false,
      },
    });
    await wrapper.findAllComponents(Select)[1]!.setValue(analysisProvider.id, 'value');
    expect(button('保存计划').disabled).toBe(true);
    await wrapper.findComponent(Checkbox).setValue(true, 'checked');
    await click('保存计划');
    expect(wrapper.emitted('save')?.at(-1)?.[0]).toMatchObject({
      spec: { provider_id: analysisProvider.id, provider_revision: analysisProvider.revision, allow_context: true },
    });
    await wrapper.findAllComponents(Select)[1]!.setValue('', 'value');
    await click('保存计划');
    expect(wrapper.emitted('save')?.at(-1)?.[0]).toMatchObject({
      spec: { provider_id: '', provider_revision: 0, allow_context: false },
    });
    await click('取消');
    expect(wrapper.emitted('close')).toHaveLength(1);
  });
  it('模型修订变化撤销旧勾选，停用模型不能继续获得许可', async () => {
    const record = {
      ...plan,
      spec: {
        ...plan.spec,
        provider_id: analysisProvider.id,
        provider_revision: analysisProvider.revision,
        allow_context: true,
      },
    };
    const wrapper = mount(ReportPlanForm, { props: { ...formProps, record }, global, attachTo: document.body });
    await flushPromises();
    expect(button('保存计划').disabled).toBe(true);
    await wrapper.findComponent(Checkbox).setValue(true, 'checked');
    expect(button('保存计划').disabled).toBe(false);
    await wrapper.setProps({ providers: [{ ...analysisProvider, revision: analysisProvider.revision + 1 }] });
    expect(button('保存计划').disabled).toBe(true);
    await wrapper.findComponent(Checkbox).setValue(true, 'checked');
    await click('保存计划');
    expect(wrapper.emitted('save')?.[0]?.[0]).toMatchObject({
      expected_revision: 1,
      spec: { provider_revision: analysisProvider.revision + 1 },
    });
    await wrapper.setProps({ providers: [] });
    expect(document.body.textContent).toContain('计划绑定的模型未满足执行条件');
    expect(button('保存计划').disabled).toBe(true);
  });
  it('执行服务不可用可保存停用计划，未知保存冻结表单', async () => {
    const wrapper = mount(ReportPlanForm, {
      props: { ...formProps, available: false, modelsAvailable: false },
      global,
      attachTo: document.body,
    });
    await flushPromises();
    await fill('计划名称', '停用计划');
    expect(button('保存计划').disabled).toBe(false);
    await click('保存计划');
    expect(wrapper.emitted('save')?.[0]?.[0]).toMatchObject({ spec: { enabled: false } });
    await fill('计划报告时区', 'invalid/timezone');
    expect(button('保存计划').disabled).toBe(true);
    await wrapper.setProps({ unconfirmed: true, error: '保存结果未返回' });
    expect(document.body.textContent).toContain('保存结果尚未确认');
    expect(button('取消').disabled).toBe(true);
    await click('确认保存结果');
    expect(wrapper.emitted('confirm')).toHaveLength(1);
    await wrapper.setProps({ busy: true });
    expect(button('确认保存结果').disabled).toBe(true);
    expect(wrapper.findComponent(ModalName()).props('closable')).toBe(false);
  });
});
function ModalName() {
  return { name: 'AModal' };
}

describe('报告计划工作台', () => {
  it('刷新运行失败继续显示上次记录与明确的恢复入口', async () => {
    const wrapper = mount(ReportPlansWorkspace, { global, attachTo: document.body });
    await flushPromises();
    await click('运行记录');
    request.mockRejectedValueOnce(new Error('运行服务暂不可用'));
    await click('刷新记录');
    expect(wrapper.text()).toContain('上次成功读取的运行记录');
    expect(wrapper.findAll('tbody tr.ant-table-row')).toHaveLength(1);
    await click('重试');
    expect(wrapper.text()).not.toContain('运行服务暂不可用');
  });
  it('创建、查看运行、下载报告和返回始终展示一个业务表格', async () => {
    const wrapper = mount(ReportPlansWorkspace, { global, attachTo: document.body });
    await flushPromises();
    expect(wrapper.findAll('.ant-table')).toHaveLength(1);
    await click('创建计划');
    await fill('计划名称', '部门安全日报');
    await click('保存计划');
    expect(message.success).toHaveBeenCalledWith('报告计划已保存');
    await click('运行记录');
    expect(wrapper.findAll('.ant-table')).toHaveLength(1);
    expect(wrapper.text()).toContain('计划运行记录');
    await click('刷新记录');
    vi.spyOn(message, 'error').mockImplementation(closedMessage);
    download.mockRejectedValueOnce(new Error('下载暂不可用'));
    await click('下载PDF');
    expect(download).toHaveBeenCalledWith(`/analysis/jobs/${analysisJob.id}/report`, expect.any(AbortSignal));
    expect(document.body.querySelector('[role="dialog"]')).toBeNull();
    await click('返回计划');
    expect(wrapper.findAll('.ant-table')).toHaveLength(1);
    expect(wrapper.text()).toContain('报告计划');
    await click('配置');
    await click('取消');
  });
  it('错过槽位、过期报告、失败记录和分页保留明确的状态', async () => {
    const skipped = {
      ...run,
      due_at: '2026-10-01T01:00:00Z',
      skipped_from: '2026-10-01T01:00:00Z',
      skipped_until: run.effective_at,
      analysis_state: '',
    };
    request.mockImplementation((path: string) =>
      Promise.resolve(
        path === '/analysis/plans'
          ? page
          : path.includes('/runs')
            ? {
                items: [
                  skipped,
                  {
                    ...run,
                    id: 'failed_run',
                    state: 'failed',
                    code: 'preparation_unavailable',
                    analysis_id: '',
                    analysis_state: '',
                  },
                  {
                    ...run,
                    id: 'preparing_run',
                    state: 'preparing',
                    code: '',
                    analysis_id: '',
                    analysis_state: '',
                    finished_at: null,
                  },
                ],
                next_cursor: 'after_run',
              }
            : path === '/models/providers'
              ? { items: [], available: true }
              : { items: [], next_cursor: '', model_execution_available: false },
      ),
    );
    const wrapper = mount(ReportPlansWorkspace, { global, attachTo: document.body });
    await flushPromises();
    await click('运行记录');
    expect(wrapper.text()).toContain('错过槽位范围');
    expect(wrapper.text()).toContain('报告已到保留期限');
    expect(wrapper.text()).toContain('本周期未提交');
    expect(wrapper.text()).toContain('准备统计');
    expect(button('下载PDF').disabled).toBe(true);
    request.mockResolvedValueOnce({ items: [{ ...run, id: 'older_run' }], next_cursor: '' });
    await click('下一页');
    expect(wrapper.findAll('tbody tr.ant-table-row')).toHaveLength(1);
    expect(wrapper.text()).toContain('第 2 页 · 本页 1 条');
  });
  it('停用结果未知保留原请求确认，确定停用后不暗示已取消报告', async () => {
    const wrapper = mount(ReportPlansWorkspace, { global, attachTo: document.body });
    await flushPromises();
    await click('停用');
    request.mockRejectedValueOnce(new Error('操作结果未知'));
    await click('停用计划');
    expect(wrapper.text()).toContain('计划操作结果尚未确认');
    expect(button('创建计划').disabled).toBe(true);
    await click('确认保存结果');
    expect(message.success).toHaveBeenCalledWith('报告计划保存结果已确认');
    await click('停用');
    await click('停用计划');
    expect(message.success).toHaveBeenCalledWith('报告计划已设为停用');
  });
  it('空状态、执行服务故障和恢复入口不冒充正常数据', async () => {
    request.mockImplementation((path: string) =>
      path === '/analysis/plans'
        ? Promise.resolve({ ...page, items: [], execution_available: false, model_execution_available: false })
        : path === '/models/providers'
          ? Promise.reject(new Error('模型服务不可用'))
          : Promise.resolve({ items: [], next_cursor: '', model_execution_available: false }),
    );
    const wrapper = mount(ReportPlansWorkspace, { global, attachTo: document.body });
    await flushPromises();
    expect(wrapper.text()).toContain('还没有报告计划');
    expect(wrapper.text()).toContain('计划执行服务异常');
    await click('创建计划');
    await click('取消');
    request.mockRejectedValueOnce(new Error('读取失败'));
    await click('刷新');
    expect(wrapper.text()).toContain('读取失败');
    await click('重试');
  });
  it('报告记录和计划页签使用规范路径', async () => {
    const router = createRouter({ history: createMemoryHistory(), routes: platformScreenRoutes(ReportsView) });
    await router.push('/reports/plans');
    const wrapper = mount(defineComponent({ template: '<router-view />' }), {
      global: { plugins: [registerAnt, router] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(wrapper.text()).toContain('报告计划');
    await click('报告记录');
    expect(router.currentRoute.value.path).toBe('/reports/records');
    expect(wrapper.text()).toContain('报告记录');
    expect(wrapper.findAll('.ant-table')).toHaveLength(1);
    await click('报告计划');
    expect(router.currentRoute.value.path).toBe('/reports/plans');
  });
});

it('计划原生表单提交保留受限计划与期望修订', async () => {
  const w = mount(ReportPlanForm, { props: formProps, global, attachTo: document.body });
  await flushPromises();
  await fill('计划名称', '安全日度计划');
  await new DOMWrapper(document.querySelector('.ant-modal form')!).trigger('submit');
  await vi.waitFor(() => expect(w.emitted('save')).toHaveLength(1));
  expect(w.emitted('save')?.[0]?.[0]).toMatchObject({
    expected_revision: 0,
    spec: { name: '安全日度计划', kind: 'daily', provider_id: '', allow_context: false },
  });
});
