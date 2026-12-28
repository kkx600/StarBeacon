import { beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { message } from 'ant-design-vue';
import { createMemoryHistory, createRouter } from 'vue-router';
import { registerAnt } from '../packages/shared/src/ant';
import AssistantWorkspace from '../platform/src/features/analysis/AssistantWorkspace.vue';
import { validJob, type AnalysisJob } from '../platform/src/features/analysis/analysis';
import { extractText, prepareFile, type AttachmentRecord } from '../platform/src/features/analysis/attachments';
import { renderAnswer } from '../platform/src/features/analysis/markdown';
import { analysisProvider, chatJob, conversation } from './analysisFixtures';
import { button, click, closedMessage } from './fixtures';

const { request, readPDF } = vi.hoisted(() => ({ request: vi.fn(), readPDF: vi.fn() }));
vi.mock('../platform/src/session', () => ({
  session: { api: { request }, current: { value: { id: 'user_owned', role: 'admin', tenant_id: 'tenant_owned' } } },
}));
vi.mock('../platform/src/features/analysis/pdfText', () => ({ readPDF }));

const record = (change: Partial<AttachmentRecord> = {}): AttachmentRecord => ({
  id: 'file_log',
  kind: 'text',
  name: '防火墙.log',
  size: 20,
  tokens: 1500,
  media_type: 'text/plain',
  ...change,
});
const answered: AnalysisJob = {
  ...chatJob,
  template: 'chat.v2',
  answer: {
    summary: '',
    observations: [],
    recommendations: [],
    text: '共 **2** 条 [[alerts.total]]',
    links: [{ title: '公告', url: 'https://example.com/a' }],
    unverified: 1,
  },
  evidence: {
    ...chatJob.evidence,
    chat: {
      attachments: [{ ...record(), sent_tokens: 600 }],
      turns: 1,
      dropped_turns: 2,
      input_tokens: 900,
      context_tokens: 32768,
      web_search: false,
    },
  },
};
const thread = {
  id: conversation.id,
  title: conversation.title,
  updated_at: chatJob.created_at,
  last_job_id: chatJob.id,
  state: 'succeeded',
};
let providers = [analysisProvider];
let job = answered;
function respond(path: string, options?: { method?: string; file?: File; body?: { kind?: string } }) {
  if (path === '/models/providers') return { items: providers, available: true };
  if (path === '/analysis/attachments')
    return record(
      options?.file?.type.startsWith('image/') ? { id: 'file_image', kind: 'image', name: '截图.png' } : {},
    );
  if (path === '/analysis/references') return record({ id: 'file_ref', kind: 'platform', name: '告警 扫描' });
  if (path.startsWith('/analysis/attachments/'))
    return options?.method === 'DELETE' ? {} : { ...record(), text: '拒绝 192.0.2.9' };
  if (path === '/alerts/search')
    return {
      items: [
        {
          event_id: 'event_owned',
          raw_sha256: 'a'.repeat(64),
          '@timestamp': chatJob.created_at,
          severity: 'high',
          rule: { name: '扫描' },
          source: { ip: '192.0.2.9' },
          destination: { ip: '10.0.0.8' },
        },
      ],
      total: 1,
    };
  if (path.startsWith('/rules/')) return { rule: { sid: 2013926, message: '规则甲' }, package_name: '规则包' };
  if (path.startsWith('/incidents?'))
    return { items: [{ id: 'case_a', spec: { title: '横向移动', severity: 'high' } }] };
  if (path.startsWith('/inventory/assets?')) return { items: [{ id: 'asset_a', data: { name: '数据库' } }] };
  if (path === '/analysis/jobs') return job;
  if (path.startsWith('/analysis/jobs?')) return { items: [], next_cursor: '', model_execution_available: true };
  if (path === '/analysis/threads') return { items: [thread], next_cursor: '' };
  if (path.startsWith('/analysis/threads/')) return options?.method ? {} : { ...conversation, jobs: [job] };
  return job;
}
beforeEach(() => {
  request.mockReset();
  request.mockImplementation((path: string, options) => Promise.resolve(respond(path, options)));
  readPDF.mockReset();
  providers = [analysisProvider];
  job = answered;
  vi.spyOn(message, 'success').mockImplementation(closedMessage);
  vi.stubGlobal('URL', Object.assign(class extends URL {}, { createObjectURL: () => 'blob:a', revokeObjectURL() {} }));
  // 测试环境没有画布，图片直接按原尺寸通过。
  vi.stubGlobal('createImageBitmap', () => Promise.resolve({ width: 100, height: 50, close() {} }));
});
async function open(path = '/ai/assistant') {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/:all(.*)*', component: { template: '<i/>' } }],
  });
  await router.push(path);
  const wrapper = mount(AssistantWorkspace, { global: { plugins: [registerAnt, router] }, attachTo: document.body });
  await flushPromises();
  return wrapper;
}
async function pick(wrapper: Awaited<ReturnType<typeof open>>, ...files: File[]) {
  const input = wrapper.get<HTMLInputElement>('input[type="file"]');
  Object.defineProperty(input.element, 'files', { configurable: true, value: files });
  await input.trigger('change');
  await flushPromises();
  await vi.waitFor(() => expect(wrapper.find('[data-state="uploading"]').exists()).toBe(false));
}
async function menu(name: string) {
  await vi.waitFor(() =>
    expect(
      [...document.body.querySelectorAll('.ant-dropdown-menu-item')].some(item => item.textContent?.includes(name)),
    ).toBe(true),
  );
  [...document.body.querySelectorAll<HTMLElement>('.ant-dropdown-menu-item')]
    .find(item => item.textContent?.includes(name))!
    .click();
  await flushPromises();
}

describe('回答排版', () => {
  it('不输出 HTML 和图片，链接在新窗口打开，引用显示统计值', () => {
    const { html, used } = renderAnswer(
      '# 结论\n<script>alert(1)</script> ![外发](https://evil.example/?data=1) [官网](https://example.com) [脚本](javascript:alert(1)) 见 [[alerts.total]] 和 [[unknown.id]]\n\n| a | b |\n| - | - |\n| 1 | 2 |',
      [{ id: 'alerts.total', label: '告警总数', value: '<b>2</b>' }],
    );
    const view = document.createElement('div');
    view.append(...new DOMParser().parseFromString(html, 'text/html').body.childNodes);
    expect(view.querySelector('script, img, b')).toBeNull();
    expect(view.textContent).toContain('<script>');
    const links = [...view.querySelectorAll('a')];
    expect(
      links.every(
        item => /^https:/.test(item.getAttribute('href')!) && item.target === '_blank' && item.rel.includes('noopener'),
      ),
    ).toBe(true);
    expect(html).not.toContain('href="javascript');
    expect(view.querySelector('.answer-source')!.getAttribute('title')).toBe('告警总数：<b>2</b>');
    expect(used.map(item => item.id)).toEqual(['alerts.total']);
    expect(view.textContent).toContain('[[unknown.id]]');
    expect(view.querySelector('.answer-table table')).not.toBeNull();
  });
  it('接受对话的文本回答，拒绝来历不明的链接和错误的发送说明', () => {
    expect(validJob(answered)).toBe(true);
    expect(
      validJob({ ...answered, answer: { ...answered.answer, links: [{ title: 'x', url: 'javascript:1' }] } }),
    ).toBe(false);
    expect(validJob({ ...answered, answer: { ...answered.answer, text: '' } })).toBe(false);
    expect(validJob({ ...answered, evidence: { ...answered.evidence, chat: { attachments: 'x' } } })).toBe(false);
  });
});

describe('附件', () => {
  it('上传、查看、移除，并随问题发送', async () => {
    const wrapper = await open();
    await pick(wrapper, new File(['日志'], '防火墙.log', { type: 'text/plain' }));
    expect(wrapper.get('.composer-files').text()).toContain('约 1.5K Token');
    expect(wrapper.get('.composer-usage').text()).toContain('1.5K / 32K');
    await wrapper.get('.file-name').trigger('click');
    await vi.waitFor(() => expect(document.body.querySelector('.attachment-text')?.textContent).toBe('拒绝 192.0.2.9'));
    await wrapper.get('.file-remove').trigger('click');
    expect(request).toHaveBeenLastCalledWith('/analysis/attachments/file_log', { method: 'DELETE' });
    expect(wrapper.find('.composer-files').exists()).toBe(false);
    await pick(wrapper, new File(['日志'], '防火墙.log'));
    await wrapper.get('textarea').setValue('分析日志');
    await click('发送');
    await click('同意并发送');
    await vi.waitFor(() =>
      expect(request.mock.calls.find(call => call[0] === '/analysis/jobs')?.[1].body).toMatchObject({
        question: '分析日志',
        attachments: ['file_log'],
      }),
    );
    expect(wrapper.find('.composer-files').exists()).toBe(false);
    // 如实说明没有完整发送的内容，并列出网页来源。
    const turn = wrapper.get('.assistant-turn').text();
    for (const text of ['防火墙.log 过长，只发送了前 40%', '较早的 2 轮对话超出上下文', '去掉了 1 处无法对应', '公告'])
      expect(turn).toContain(text);
    expect(wrapper.get('.answer-links a').attributes('rel')).toContain('noopener');
  });
  it('没有识图能力的模型不能带图片，上传失败说明原因', async () => {
    const wrapper = await open();
    const area = wrapper.get('textarea');
    await area.setValue('看图');
    await area.trigger('paste', { clipboardData: { files: [new File(['png'], '截图.png', { type: 'image/png' })] } });
    await vi.waitFor(() => expect(wrapper.get('.composer-problem').text()).toContain('没有开启图片识别'));
    expect(button('发送').disabled).toBe(true);
    await wrapper.get('.file-remove').trigger('click');
    request.mockRejectedValueOnce(new Error('不支持这种文件'));
    await wrapper.get('.composer-box').trigger('drop', { dataTransfer: { files: [new File(['x'], 'a.bin')] } });
    await vi.waitFor(() => expect(wrapper.get('.composer-files').text()).toContain('不支持这种文件'));
    expect(wrapper.get('.composer-problem').text()).toContain('没有添加成功');
    await pick(wrapper, ...Array.from({ length: 11 }, (_, index) => new File(['x'], `${index}.log`)));
    expect(wrapper.get('.composer-problem').text()).toContain('没有添加成功');
    expect(wrapper.findAll('.composer-files li')).toHaveLength(10);
  });
  it('转换 PDF，拒绝空文件、过大文件、加密和扫描件', async () => {
    const pdf = new File(['%PDF'], '手册.pdf', { type: 'application/pdf' });
    readPDF.mockResolvedValueOnce({ text: '第一页', pages: 1 });
    const converted = await prepareFile(pdf);
    expect([converted.name, converted.type, await converted.text()]).toEqual(['手册.pdf', 'text/plain', '第一页']);
    readPDF.mockResolvedValueOnce({ text: '', pages: 3 });
    await expect(prepareFile(pdf)).rejects.toThrow('扫描件');
    readPDF.mockRejectedValueOnce(Object.assign(new Error('x'), { name: 'PasswordException' }));
    await expect(prepareFile(pdf)).rejects.toThrow('密码');
    readPDF.mockRejectedValueOnce(new Error('x'));
    await expect(prepareFile(pdf)).rejects.toThrow('损坏');
    await expect(prepareFile(new File([], '空.txt'))).rejects.toThrow('空的');
    const huge = new File(['x'], '大.log');
    Object.defineProperty(huge, 'size', { value: 21 * 1024 * 1024 });
    await expect(prepareFile(huge)).rejects.toThrow('20 MB');
    vi.stubGlobal('createImageBitmap', () => Promise.reject(new Error('x')));
    await expect(prepareFile(new File(['x'], 'a.heic', { type: 'image/heic' }))).rejects.toThrow('PNG 或 JPEG');
  });
  it('只取文字时不保留附件', async () => {
    expect(await extractText(new File(['接口'], '接口.md'))).toBe('拒绝 192.0.2.9');
    expect(request).toHaveBeenLastCalledWith('/analysis/attachments/file_log', { method: 'DELETE' });
    await expect(extractText(new File(['x'], 'a.png', { type: 'image/png' }))).rejects.toThrow('不支持图片');
  });
});

describe('引用、联网与对话管理', () => {
  it('按类型查找平台记录并添加为附件', async () => {
    const wrapper = await open();
    await wrapper.get('[aria-label="添加附件"]').trigger('click');
    await menu('引用平台记录');
    await vi.waitFor(() =>
      expect(document.body.querySelector('.reference-list')?.textContent).toContain('192.0.2.9 → 10.0.0.8'),
    );
    document.body.querySelector<HTMLInputElement>('.reference-list input')!.click();
    await flushPromises();
    for (const [label, expected] of [
      ['事件', '横向移动'],
      ['资产', '数据库'],
    ] as const) {
      [...document.body.querySelectorAll<HTMLInputElement>('.reference-tools input[type="radio"]')]
        .find(item => item.closest('label')?.textContent === label)!
        .click();
      await vi.waitFor(() => expect(document.body.querySelector('.reference-list')?.textContent).toContain(expected));
    }
    await click('添加1项');
    await vi.waitFor(() => expect(wrapper.get('.composer-files').text()).toContain('告警 扫描'));
    expect(request).toHaveBeenCalledWith(
      '/analysis/references',
      expect.objectContaining({ body: { kind: 'alert', id: 'event_owned', sha256: 'a'.repeat(64) } }),
    );
  });
  it('从告警带入时自动引用并填好问题', async () => {
    const wrapper = await open(`/ai/assistant?alert=event_owned&sha256=${'a'.repeat(64)}&name=扫描`);
    await vi.waitFor(() => expect(wrapper.get('.composer-files').text()).toContain('告警 扫描'));
    expect(wrapper.get<HTMLTextAreaElement>('textarea').element.value).toContain('是否像误报');
  });
  it('联网开关跟随模型，发送时带上并单独确认', async () => {
    const plain = await open();
    expect(plain.get<HTMLButtonElement>('.composer-toggle').element.disabled).toBe(true);
    plain.unmount();
    providers = [{ ...analysisProvider, id: 'provider_web', web_search: 'builtin', search_by_default: true }];
    const wrapper = await open();
    expect(wrapper.get('.composer-toggle').attributes('aria-pressed')).toBe('true');
    await wrapper.get('textarea').setValue('查公告');
    await click('发送');
    expect(document.body.textContent).toContain('可能用问题中的内容搜索网页');
    await click('同意并发送');
    await vi.waitFor(() =>
      expect(request.mock.calls.find(call => call[0] === '/analysis/jobs')?.[1].body).toMatchObject({
        web_search: true,
      }),
    );
  });
  it('改名、删除、复制回答', async () => {
    const wrapper = await open();
    await wrapper.get('.assistant-history nav button').trigger('click');
    await flushPromises();
    const write = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal('navigator', Object.assign(Object.create(navigator), { clipboard: { writeText: write } }));
    await click('复制');
    expect(write).toHaveBeenCalledWith('共 **2** 条');
    await wrapper.get('.history-more').trigger('click');
    await menu('改名');
    const input = document.body.querySelector<HTMLInputElement>('input[aria-label="对话名称"]')!;
    input.value = '边界防火墙';
    input.dispatchEvent(new Event('input'));
    await flushPromises();
    await click('保存');
    expect(request).toHaveBeenCalledWith(
      '/analysis/threads/thread_owned',
      expect.objectContaining({ method: 'PATCH', body: { title: '边界防火墙' } }),
    );
    await wrapper.get('.history-more').trigger('click');
    await menu('删除');
    await vi.waitFor(() => expect(document.body.textContent).toContain('删除这个对话？'));
    [...document.body.querySelectorAll<HTMLButtonElement>('.ant-modal-confirm-btns button')].at(-1)!.click();
    await vi.waitFor(() => expect(message.success).toHaveBeenCalledWith('对话已删除'));
    expect(wrapper.text()).toContain('想了解什么？');
  });
  it('逐字显示生成中的内容，停止后保留', async () => {
    const listeners = new Map<string, (event: MessageEvent<string>) => void>();
    vi.stubGlobal(
      'EventSource',
      class {
        addEventListener = (name: string, handler: (event: MessageEvent<string>) => void) =>
          listeners.set(name, handler);
        close() {}
      },
    );
    vi.useFakeTimers({ shouldAdvanceTime: true });
    job = { ...answered, state: 'running', answer: null };
    const wrapper = await open();
    await wrapper.get('.assistant-history nav button').trigger('click');
    await flushPromises();
    await vi.advanceTimersByTimeAsync(1100);
    const push = (data: object) => listeners.get('text')!({ data: JSON.stringify(data) } as MessageEvent<string>);
    push({ id: 'another', text: '串台' });
    push({ id: job.id, text: '正在分析 **443**' });
    await flushPromises();
    expect(wrapper.get('.answer-text[data-streaming]').text()).toBe('正在分析 443');
    expect(wrapper.text()).not.toContain('串台');
    job = { ...answered, state: 'uncertain', cancel_requested: true };
    await click('停止');
    expect(wrapper.text()).toContain('已停止生成，以上为停止前的内容');
    vi.useRealTimers();
  });
});
