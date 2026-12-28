import { beforeEach, describe, expect, it, vi } from 'vitest';
import { DOMWrapper, flushPromises, mount } from '@vue/test-utils';
import { defineComponent, h } from 'vue';
import { Checkbox, Select, message } from 'ant-design-vue';
import { createRouter, createMemoryHistory } from 'vue-router';
import { ApiError } from '../packages/shared/src/api';
import { registerAnt } from '../packages/shared/src/ant';
import { useAnalysis } from '../platform/src/features/analysis/useAnalysis';
import {
  analysisFacts,
  blankRequest,
  totalAlerts,
  validJob,
  working,
} from '../platform/src/features/analysis/analysis';
import AssistantWorkspace from '../platform/src/features/analysis/AssistantWorkspace.vue';
import ReportsWorkspace from '../platform/src/features/analysis/ReportsWorkspace.vue';
import AnalysisDetail from '../platform/src/features/analysis/AnalysisDetail.vue';
import ReportDownload from '../platform/src/features/analysis/ReportDownload.vue';
import {
  analysisJob,
  analysisProvider,
  analysisRow,
  chatJob,
  conversation,
  analysisOverview,
} from './analysisFixtures';
import { button, click, closedMessage, deferred } from './fixtures';
const { request, download } = vi.hoisted(() => ({ request: vi.fn(), download: vi.fn() }));
vi.mock('../platform/src/session', async () => ({
  session: { api: { request, download }, current: (await import('vue')).shallowRef({ role: 'admin' }) },
}));
const list = { items: [analysisRow], next_cursor: '', model_execution_available: true };
beforeEach(() => {
  request.mockReset();
  download.mockReset();
  request.mockImplementation((path: string) =>
    Promise.resolve(
      path === '/models/providers'
        ? { items: [analysisProvider], available: true }
        : path.startsWith('/analysis/jobs?')
          ? list
          : path.startsWith('/analysis/threads/')
            ? conversation
            : path.startsWith('/analysis/threads')
              ? {
                  items: [
                    {
                      id: conversation.id,
                      title: conversation.title,
                      updated_at: chatJob.created_at,
                      last_job_id: chatJob.id,
                      state: 'succeeded',
                    },
                  ],
                  next_cursor: '',
                }
              : analysisJob,
    ),
  );
  vi.spyOn(message, 'info').mockImplementation(closedMessage);
  vi.spyOn(message, 'error').mockImplementation(closedMessage);
});
function host(group: 'chat' | 'reports' = 'reports') {
  let state!: ReturnType<typeof useAnalysis>;
  const wrapper = mount(
    defineComponent({
      setup() {
        state = useAnalysis(group);
        return () => h('div');
      },
    }),
  );
  return { state, wrapper };
}
async function context() {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', component: { template: '<div/>' } },
      { path: '/ai/models', component: { template: '<div>模型配置</div>' } },
    ],
  });
  await router.push('/');
  return { router, global: { plugins: [registerAnt, router] } };
}

describe('分析状态与持久作业交互', () => {
  it('不完整列表或对话保留上次有效数据并提示错误', async () => {
    const { state } = host();
    await flushPromises();
    request.mockResolvedValueOnce({ items: null, next_cursor: '', model_execution_available: true });
    await state.refresh();
    expect(state.items.value).toEqual([analysisRow]);
    expect(state.error.value).toBe('分析记录未能完整返回');
    const chat = host('chat');
    await flushPromises();
    request
      .mockResolvedValueOnce(list)
      .mockResolvedValueOnce({ items: [{ id: 'thread_owned', state: 'invented' }], next_cursor: '' });
    await chat.state.refresh();
    expect(chat.state.threads.value).toHaveLength(1);
    expect(chat.state.error.value).toBe('对话记录未能完整返回');
    await chat.state.loadThread(conversation.id);
    request.mockResolvedValueOnce({
      ...conversation,
      jobs: [{ ...chatJob, request: { ...chatJob.request, thread_id: 'another_thread' } }],
    });
    await chat.state.loadThread(conversation.id);
    expect(chat.state.conversation.value).toEqual(conversation);
    expect(chat.state.detailError.value).toBe('对话内容未能完整返回');
    request.mockResolvedValueOnce({ ...conversation, next_cursor: 'older_owned' });
    await chat.state.loadThread(conversation.id, 'cursor_owned');
    expect(chat.state.conversation.value?.jobs).toHaveLength(1);
  });
  it('列表分页、刷新和迟到响应遵守当前选择', async () => {
    const first = deferred<typeof list>();
    request.mockReturnValueOnce(first.promise);
    const { state, wrapper } = host();
    const signal = request.mock.lastCall?.[1].signal as AbortSignal;
    state.refresh();
    await flushPromises();
    expect(signal.aborted).toBe(true);
    first.resolve({ items: [], next_cursor: '', model_execution_available: false });
    await flushPromises();
    expect(state.items.value).toEqual([analysisRow]);
    request.mockResolvedValueOnce({ ...list, next_cursor: 'cursor_owned' });
    await state.refresh();
    request.mockResolvedValueOnce({
      items: [{ ...analysisRow, id: 'next_owned' }],
      next_cursor: 'after_owned',
      model_execution_available: true,
    });
    state.nextPage();
    await flushPromises();
    expect(request.mock.lastCall?.[0]).toContain('before=cursor_owned');
    expect(state.items.value.map(row => row.id)).toEqual(['next_owned']);
    request.mockRejectedValueOnce('offline');
    await state.refresh();
    expect(state.error.value).toBe('分析记录读取失败');
    wrapper.unmount();
    expect(await state.refresh()).toBeUndefined();
  });
  it('提交结果未知保留精确输入与幂等键，改变输入前须确认', async () => {
    const { state } = host();
    await flushPromises();
    const input = blankRequest('daily');
    input.period = '2026-10-02';
    request.mockRejectedValueOnce(new Error('连接中断'));
    await state.submit(input);
    const key = request.mock.lastCall?.[1].headers['Idempotency-Key'];
    expect(state.unconfirmed.value).toBe(true);
    await state.submit({ ...input, period: '2026-10-01' });
    expect(state.actionError.value).toContain('确认原请求');
    request.mockResolvedValueOnce(analysisJob);
    expect((await state.confirm())?.id).toBe(analysisJob.id);
    expect(state.unconfirmed.value).toBe(false);
    expect(request.mock.calls.filter(c => c[0] === '/analysis/jobs').at(-1)?.[1].headers['Idempotency-Key']).toBe(key);
    request.mockRejectedValueOnce(new ApiError(429, 'quota', '额度不足'));
    await state.submit(input);
    expect(state.unconfirmed.value).toBe(false);
    request.mockResolvedValueOnce({});
    await state.submit(input);
    expect(state.unconfirmed.value).toBe(true);
    expect(state.actionError.value).toContain('未能完整返回');
    request.mockRejectedValueOnce('offline');
    await state.confirm();
    expect(state.actionError.value).toBe('分析提交结果未确认');
  });
  it('对话记录隔离迟到结果、分页历史和逐作业刷新', async () => {
    const { state } = host('chat');
    await flushPromises();
    expect(state.threads.value).toHaveLength(1);
    const first = deferred<typeof conversation>();
    request.mockReturnValueOnce(first.promise);
    const old = state.loadThread('old_thread');
    await state.loadThread(conversation.id);
    first.resolve({ ...conversation, id: 'old_thread' });
    await old;
    expect(state.conversation.value?.id).toBe(conversation.id);
    request.mockResolvedValueOnce({
      ...conversation,
      jobs: [{ ...chatJob, id: 'older_owned' }],
      next_cursor: 'older_owned',
    });
    await state.loadThread(conversation.id, 'cursor_owned');
    expect(state.conversation.value?.jobs.map(j => j.id)).toEqual(['older_owned', chatJob.id]);
    request.mockResolvedValueOnce({ ...chatJob, state: 'running' });
    await state.loadJob(chatJob.id);
    expect(state.conversation.value?.jobs.at(-1)?.state).toBe('running');
    request.mockResolvedValueOnce({});
    await state.loadJob(chatJob.id);
    expect(state.detailError.value).toContain('未能完整返回');
    request.mockRejectedValueOnce('offline');
    await state.loadThread(conversation.id);
    expect(state.detailError.value).toBe('对话记录读取失败');
    request.mockRejectedValueOnce('offline');
    await state.loadJob(chatJob.id);
    expect(state.detailError.value).toBe('分析结果读取失败');
    state.clear();
    expect(state.selected.value).toBeNull();
    expect(state.detailError.value).toBe('');
  });
  it('只轮询可见的执行中作业，结束或离开页面后停止查询', async () => {
    vi.useFakeTimers();
    const { state, wrapper } = host();
    await flushPromises();
    request.mockResolvedValueOnce({ ...analysisJob, state: 'queued' });
    await state.loadJob(analysisJob.id);
    request.mockResolvedValueOnce({ ...analysisJob, state: 'running' });
    await vi.advanceTimersByTimeAsync(1000);
    expect(state.selected.value?.state).toBe('running');
    vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('hidden');
    const count = request.mock.calls.length;
    await vi.advanceTimersByTimeAsync(3000);
    expect(request).toHaveBeenCalledTimes(count);
    vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('visible');
    request.mockResolvedValueOnce(analysisJob);
    await vi.advanceTimersByTimeAsync(1000);
    expect(state.selected.value?.state).toBe('succeeded');
    const final = request.mock.calls.length;
    await vi.advanceTimersByTimeAsync(1000);
    expect(request).toHaveBeenCalledTimes(final);
    wrapper.unmount();
    await vi.advanceTimersByTimeAsync(1000);
    expect(request).toHaveBeenCalledTimes(final);
  });
  it('取消失败和未知响应保留反馈，取消不宣称没有计费', async () => {
    const { state } = host('chat');
    await flushPromises();
    await state.loadThread(conversation.id);
    request.mockRejectedValueOnce(new Error('取消未确认'));
    await state.cancel(chatJob.id);
    expect(state.actionError.value).toBe('取消未确认');
    request.mockResolvedValueOnce({});
    await state.cancel(chatJob.id);
    expect(state.actionError.value).toContain('取消结果未能完整返回');
    request.mockResolvedValueOnce({ ...chatJob, state: 'uncertain', cancel_requested: true });
    await state.cancel(chatJob.id);
    expect(state.conversation.value?.jobs[0]?.cancel_requested).toBe(true);
    request.mockRejectedValueOnce('offline');
    await state.cancel(chatJob.id);
    expect(state.actionError.value).toBe('取消请求未确认');
  });
  it('重复操作和卸载后的迟到响应不会继续改变界面', async () => {
    const { state, wrapper } = host();
    await flushPromises();
    const pending = deferred<typeof analysisJob>();
    request.mockReturnValueOnce(pending.promise);
    const sending = state.submit(blankRequest('daily'));
    expect(await state.submit(blankRequest('daily'))).toBeUndefined();
    expect(await state.cancel('id_owned')).toBeUndefined();
    const signal = request.mock.lastCall?.[1].signal as AbortSignal;
    wrapper.unmount();
    expect(signal.aborted).toBe(true);
    pending.resolve(analysisJob);
    expect(await sending).toBeUndefined();
    expect(state.selected.value).toBeNull();
    expect(await state.loadJob('id_owned')).toBeUndefined();
    expect(await state.loadThread('thread_owned')).toBeUndefined();
    expect(await state.submit(blankRequest('daily'))).toBeUndefined();
    expect(await state.confirm()).toBeUndefined();
  });
});

describe('分析详情与来源', () => {
  it('不接受原型属性状态、统计断档、整数溢出或未知来源', () => {
    const invalid = [
      { ...analysisJob, state: 'toString' },
      { ...analysisJob, request: { ...analysisJob.request, kind: 'constructor' } },
      {
        ...analysisJob,
        evidence: { ...analysisJob.evidence, window: { ...analysisOverview.window, end: '2026-10-03T16:00:00Z' } },
      },
      {
        ...analysisJob,
        evidence: {
          ...analysisJob.evidence,
          segments: [{ ...analysisOverview, events: { ...analysisOverview.events, total: '9223372036854775808' } }],
        },
      },
      {
        ...analysisJob,
        result: { ...analysisJob.result, usage: { input_tokens: 10, output_tokens: 20, total_tokens: 31 } },
      },
      {
        ...analysisJob,
        answer: { ...analysisJob.answer!, observations: [{ text: '错误引用', sources: ['invented.fact'] }] },
      },
    ];
    for (const value of invalid) expect(validJob(value)).toBe(false);
  });
  it('精确整数与合法快照保持可复核，无效响应不能伪装为空数据', () => {
    expect(validJob(analysisJob)).toBe(true);
    for (const invalid of [
      null,
      1,
      {},
      { ...analysisJob, id: 'bad/id' },
      { ...analysisJob, state: 'invented' },
      { ...analysisJob, evidence: { ...analysisJob.evidence, segments: [] } },
      {
        ...analysisJob,
        evidence: {
          ...analysisJob.evidence,
          segments: [{ ...analysisOverview, events: { ...analysisOverview.events, total: 'bad' } }],
        },
      },
    ])
      expect(validJob(invalid)).toBe(false);
    const large = {
      ...analysisJob,
      evidence: {
        ...analysisJob.evidence,
        segments: [
          { ...analysisOverview, events: { ...analysisOverview.events, total: '9223372036854775807' } },
          { ...analysisOverview, events: { ...analysisOverview.events, total: '9223372036854775807' } },
        ],
      },
    };
    expect(totalAlerts(large)).toBe('18446744073709551614');
    expect(analysisFacts(large).find(f => f.id === 'alerts.total')?.value).toBe('18446744073709551614');
    expect(working('running')).toBe(true);
    expect(working('failed')).toBe(false);
  });
  it('模型叙述转义、来源和用量可查看，未知耗时不显示为零', async () => {
    const wrapper = mount(AnalysisDetail, {
      props: { open: true, job: analysisJob, loading: false, error: '', busy: false },
      global: { plugins: [registerAnt] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(document.body.textContent).toContain('0 / 40 / 40');
    expect(document.body.textContent).toContain('alerts.total');
    expect(document.body.textContent).toContain('统计值');
    expect(document.body.textContent).toContain('分析标识');
    expect(document.body.textContent).toContain(analysisJob.id);
    await wrapper.setProps({
      job: {
        ...analysisJob,
        answer: { ...analysisJob.answer!, summary: '<script>untrusted</script>' },
        result: { state: 'uncertain', code: 'provider_result_unknown', usage: null, duration_ms: null },
        state: 'uncertain',
        cancel_requested: true,
      },
      error: '结果读取超时',
    });
    expect(document.body.querySelector('script')).toBeNull();
    expect(document.body.textContent).toContain('<script>untrusted</script>');
    const usageLabel = [...document.body.querySelectorAll('.analysis-metadata dt')].find(
      label => label.textContent === '输入 Token / 输出 Token / 总 Token',
    );
    expect(usageLabel?.nextElementSibling?.textContent?.trim()).toBe('无数据');
    expect(document.body.textContent).not.toContain('0 ms');
    expect(document.body.textContent).toContain('上次成功读取');
    await wrapper.setProps({
      job: {
        ...analysisJob,
        state: 'running',
        cancel_requested: false,
        result: { ...analysisJob.result, duration_ms: 0 },
      },
    });
    await click('取消分析');
    expect(wrapper.emitted('cancel')).toEqual([[analysisJob.id]]);
    expect(document.body.textContent).toContain('0 ms');
    await wrapper.setProps({
      job: {
        ...analysisJob,
        answer: null,
        result: { ...analysisJob.result, code: 'statistics_only', returned_model: undefined, usage: null },
      },
    });
    expect(document.body.textContent).toContain('完整统计来源仍可复核');
    (document.body.querySelector('.ant-modal-close') as HTMLButtonElement).click();
    await flushPromises();
    expect(wrapper.emitted('close')).toHaveLength(1);
    await wrapper.setProps({ job: null, error: '服务不可用' });
    expect(document.body.textContent).toContain('服务不可用');
    await click('重试');
    expect(wrapper.emitted('retry')).toHaveLength(1);
  });
  it('导出经认证读取结果，下载失败保留可读反馈', async () => {
    vi.useFakeTimers();
    const objectURL = vi.fn().mockReturnValue('blob:owned'),
      revoke = vi.fn();
    vi.stubGlobal('URL', Object.assign(class extends URL {}, { createObjectURL: objectURL, revokeObjectURL: revoke }));
    const anchor = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    download.mockResolvedValueOnce(new Blob(['%PDF-1.7\n%%EOF'], { type: 'application/pdf' }));
    mount(ReportDownload, {
      props: { id: analysisJob.id },
      global: { plugins: [registerAnt] },
      attachTo: document.body,
    });
    await flushPromises();
    await click('下载PDF');
    expect(download).toHaveBeenCalledWith('/analysis/jobs/' + analysisJob.id + '/report', expect.any(AbortSignal));
    expect(objectURL).toHaveBeenCalledOnce();
    expect((anchor.mock.contexts[0] as HTMLAnchorElement).download).toBe(`starbeacon-${analysisJob.id}.pdf`);
    expect(document.body.querySelector('[role="dialog"]')).toBeNull();
    await vi.advanceTimersByTimeAsync(1000);
    expect(revoke).toHaveBeenCalledWith('blob:owned');
    download.mockRejectedValueOnce(new Error('导出失败'));
    await click('下载PDF');
    expect(message.error).toHaveBeenCalledWith('导出失败');
    download.mockRejectedValueOnce('offline');
    await click('下载PDF');
    expect(message.error).toHaveBeenCalledWith('报告导出失败');
  });
});

describe('智能助手交互', () => {
  it('空对话、模型选择、数据许可、发送和历史查看可操作', async () => {
    const { global } = await context();
    const wrapper = mount(AssistantWorkspace, { global, attachTo: document.body });
    await flushPromises();
    expect(wrapper.text()).toContain('想了解什么？');
    expect(button('发送').disabled).toBe(true);
    // 只有一个可用模型时直接选用，示例问题填入输入框。
    const picker = wrapper.findAllComponents(Select)[0]!;
    expect(picker.props('value')).toBe(analysisProvider.id);
    // 输入框在页面底部，下拉一律向上展开。
    expect(wrapper.findAllComponents(Select).map(item => item.props('placement'))).toEqual(['topLeft', 'topLeft']);
    await wrapper.get('.assistant-examples button').trigger('click');
    expect(wrapper.get<HTMLTextAreaElement>('textarea[aria-label="问题"]').element.value).toContain('规则');
    await wrapper.get('textarea[aria-label="问题"]').setValue('请解释当前统计。');
    request.mockImplementation((path: string) =>
      Promise.resolve(
        path === '/analysis/jobs'
          ? chatJob
          : path.startsWith('/analysis/threads/')
            ? conversation
            : path.startsWith('/analysis/jobs?')
              ? list
              : path.startsWith('/analysis/threads')
                ? {
                    items: [
                      {
                        id: conversation.id,
                        title: conversation.title,
                        updated_at: chatJob.created_at,
                        last_job_id: chatJob.id,
                        state: 'succeeded',
                      },
                    ],
                    next_cursor: '',
                  }
                : { items: [analysisProvider], available: true },
      ),
    );
    // 输入法选词的回车不发送，首次使用模型先确认发送范围。
    await wrapper.get('textarea').trigger('keydown', { key: 'Enter', keyCode: 229 });
    expect(document.body.textContent).not.toContain('同意并发送');
    await wrapper.get('textarea').trigger('keydown', { key: 'Enter' });
    await flushPromises();
    expect(request.mock.calls.some(c => c[0] === '/analysis/jobs')).toBe(false);
    await click('同意并发送');
    expect(request.mock.calls.find(c => c[0] === '/analysis/jobs')?.[1].body).toMatchObject({
      kind: 'chat',
      allow_context: true,
      provider_revision: 2,
      question: '请解释当前统计。',
    });
    expect(wrapper.text()).toContain(chatJob.answer!.summary);
    expect((wrapper.get('textarea').element as HTMLTextAreaElement).value).toBe('');
    await click('查看依据');
    expect(document.body.textContent).toContain('统计来源');
    (document.body.querySelector('.ant-modal-close') as HTMLButtonElement).click();
    await flushPromises();
    await click('新建对话');
    expect(wrapper.text()).toContain('想了解什么？');
    await wrapper.get('.assistant-history nav button').trigger('click');
    await flushPromises();
    expect(wrapper.get('.assistant-history [aria-current]').text()).toContain(conversation.title);
    expect(wrapper.get('.assistant-question').text()).toBe(chatJob.request.question);
  });
  it('连接中断后确认原请求，等待与取消结果保留实际状态', async () => {
    const { global } = await context();
    const wrapper = mount(AssistantWorkspace, { global, attachTo: document.body });
    await flushPromises();
    // 同一模型在页面会话内只确认一次，上一条用例已经同意。
    await wrapper.get('textarea').setValue('调查问题');
    request.mockRejectedValueOnce(new Error('提交连接中断'));
    await click('发送');
    expect(wrapper.text()).toContain('请先核对，避免重复提问');
    request.mockImplementation((path: string) =>
      Promise.resolve(
        path === '/analysis/jobs'
          ? { ...chatJob, state: 'running', answer: null }
          : path.startsWith('/analysis/threads/')
            ? { ...conversation, jobs: [{ ...chatJob, state: 'running', answer: null }] }
            : path.endsWith('/cancel')
              ? { ...chatJob, state: 'uncertain', cancel_requested: true, answer: null }
              : path.startsWith('/analysis/jobs?')
                ? list
                : path.startsWith('/analysis/threads')
                  ? { items: [], next_cursor: '' }
                  : analysisJob,
      ),
    );
    await click('核对提交结果');
    expect(wrapper.text()).toContain('正在思考');
    // 回答期间可以先写下一个问题，但不能发送。
    expect(wrapper.get<HTMLTextAreaElement>('textarea').element.disabled).toBe(false);
    await click('停止');
    expect(message.info).toHaveBeenCalledWith('正在停止，已生成的内容会保留');
    expect(wrapper.text()).toContain('已停止，没有生成内容');
  });
  it('未配置模型和读取异常提供业务说明与恢复入口', async () => {
    request.mockImplementation((path: string) =>
      path === '/models/providers'
        ? Promise.resolve({ items: [], available: false })
        : path.startsWith('/analysis/jobs?')
          ? Promise.resolve({ ...list, model_execution_available: false })
          : Promise.resolve({ items: [], next_cursor: '' }),
    );
    const { router, global } = await context();
    const wrapper = mount(AssistantWorkspace, { global, attachTo: document.body });
    await flushPromises();
    expect(wrapper.text()).toContain('还没有可用的模型');
    expect(wrapper.text()).toContain('模型执行服务没有运行');
    expect(wrapper.text()).toContain('暂无对话记录');
    await click('配置模型');
    expect(router.currentRoute.value.path).toBe('/ai/models');
  });
});

describe('报告中心交互', () => {
  it('统计范围改变后必须重新确认本次模型数据许可', async () => {
    const wrapper = mount(ReportsWorkspace, { global: { plugins: [registerAnt] }, attachTo: document.body });
    await flushPromises();
    await click('生成报告');
    await wrapper
      .findAllComponents(Select)
      .find(select => select.props('id') === 'report-model')!
      .setValue(analysisProvider.id, 'value');
    await wrapper.findComponent(Checkbox).setValue(true, 'checked');
    expect(button('开始生成').disabled).toBe(false);
    const date = document.body.querySelector<HTMLInputElement>('input[aria-label="周期内日期"]')!;
    expect(date).not.toBeNull();
    date.value = '2026-10-01';
    date.dispatchEvent(new Event('input', { bubbles: true }));
    await flushPromises();
    expect(button('开始生成').disabled).toBe(true);
    await wrapper.findComponent(Checkbox).setValue(true, 'checked');
    expect(button('开始生成').disabled).toBe(false);
    await click('取消');
  });
  it('报告列表直接下载，统计报告生成后返回列表', async () => {
    const wrapper = mount(ReportsWorkspace, { global: { plugins: [registerAnt] }, attachTo: document.body });
    await flushPromises();
    expect(wrapper.findAll('.ant-table')).toHaveLength(1);
    download.mockRejectedValueOnce(new Error('下载暂不可用'));
    await click('下载PDF');
    expect(download).toHaveBeenCalledWith(`/analysis/jobs/${analysisRow.id}/report`, expect.any(AbortSignal));
    expect(document.body.querySelector('[role="dialog"]')).toBeNull();
    await click('生成报告');
    expect(document.body.textContent).toContain('仅生成统计报告');
    await click('开始生成');
    expect(request.mock.calls.find(c => c[0] === '/analysis/jobs')?.[1].body).toMatchObject({
      kind: 'daily',
      provider_id: '',
      provider_revision: 0,
    });
    expect(wrapper.findComponent({ name: 'AModal' }).props('open')).toBe(false);
  });
  it('通知链接进入报告记录后自动下载指定报告，下载失败仍可重试', async () => {
    const { router, global } = await context();
    await router.push('/?download=analysis_notice');
    download.mockRejectedValueOnce(new Error('报告已过期'));
    const wrapper = mount(ReportsWorkspace, { global });
    try {
      await flushPromises();
      expect(download).toHaveBeenCalledWith('/analysis/jobs/analysis_notice/report', expect.any(AbortSignal));
      expect(wrapper.findAll('button').filter(button => button.text() === '下载 PDF')).toHaveLength(2);
      expect(wrapper.find('[role=dialog]').exists()).toBe(false);
    } finally {
      wrapper.unmount();
    }
  });
  it('模型报告需本次许可，提交未知保留表单和原请求', async () => {
    const wrapper = mount(ReportsWorkspace, { global: { plugins: [registerAnt] }, attachTo: document.body });
    await flushPromises();
    await click('生成报告');
    await wrapper
      .findAllComponents(Select)
      .find(select => select.props('id') === 'report-model')!
      .setValue(analysisProvider.id, 'value');
    expect(button('开始生成').disabled).toBe(true);
    await wrapper.findComponent(Checkbox).setValue(true, 'checked');
    request.mockRejectedValueOnce(new Error('结果未确认'));
    await click('开始生成');
    expect(document.body.textContent).toContain('提交结果尚未确认');
    expect(button('取消').disabled).toBe(true);
    request.mockResolvedValueOnce(analysisJob);
    await click('确认提交结果');
    expect(wrapper.findComponent({ name: 'AModal' }).props('open')).toBe(false);
  });
  it('空报告、分页、模型故障和列表异常均可恢复', async () => {
    request.mockImplementation((path: string) =>
      path === '/models/providers'
        ? Promise.reject(new Error('模型配置服务不可用'))
        : Promise.resolve({ items: [], next_cursor: '', model_execution_available: false }),
    );
    const wrapper = mount(ReportsWorkspace, { global: { plugins: [registerAnt] }, attachTo: document.body });
    await flushPromises();
    expect(wrapper.text()).toContain('可生成统计报告');
    expect(wrapper.text()).toContain('还没有报告');
    request.mockResolvedValueOnce({ ...list, next_cursor: 'cursor_owned' });
    await click('刷新');
    expect(button('下一页').disabled).toBe(false);
    request.mockResolvedValueOnce({
      items: [{ ...analysisRow, id: 'older_owned' }],
      next_cursor: '',
      model_execution_available: true,
    });
    await click('下一页');
    expect(wrapper.findAll('tbody tr.ant-table-row')).toHaveLength(1);
    expect(wrapper.text()).toContain('第 2 页 · 本页 1 条');
    request.mockRejectedValueOnce(new Error('报告服务不可用'));
    await click('刷新');
    expect(wrapper.text()).toContain('报告服务不可用');
    await click('重试');
    await click('生成报告');
    await click('取消');
    expect(wrapper.findComponent({ name: 'AModal' }).props('open')).toBe(false);
  });
});

it('报告原生表单提交读取当前周期与统计模式', async () => {
  const w = mount(ReportsWorkspace, { global: { plugins: [registerAnt] }, attachTo: document.body });
  await flushPromises();
  await click('生成报告');
  const form = document.querySelector('.ant-modal form');
  expect(form).not.toBeNull();
  await new DOMWrapper(form!).trigger('submit');
  await vi.waitFor(() =>
    expect(request.mock.calls.some(c => c[0] === '/analysis/jobs' && c[1]?.method === 'POST')).toBe(true),
  );
  expect(request.mock.calls.find(c => c[0] === '/analysis/jobs')?.[1].body).toMatchObject({
    kind: 'daily',
    provider_id: '',
    provider_revision: 0,
  });
});
