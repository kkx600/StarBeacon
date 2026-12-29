import { beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { defineComponent, h } from 'vue';
import { AutoComplete, Checkbox, InputNumber, message, RadioGroup, Select, Switch } from 'ant-design-vue';
import { registerAnt } from '../packages/shared/src/ant';
import { useModels } from '../platform/src/features/models/useModels';
import {
  checkTones,
  defaultProvider,
  type ModelProvider,
  type ModelChange,
  type ModelCheck,
} from '../platform/src/features/models/models';
import ProviderForm from '../platform/src/features/models/ProviderForm.vue';
import CheckDetail from '../platform/src/features/models/CheckDetail.vue';
import ModelRoutes from '../platform/src/features/models/ModelRoutes.vue';
import { modelPresets, presetFor, tokenSize } from '../platform/src/features/models/presets';
import ModelsWorkspace from '../platform/src/features/models/ModelsWorkspace.vue';
import { button, click, closedMessage, deferred } from './fixtures';
const { request } = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('../platform/src/session', () => ({ session: { api: { request } } }));
const global = { plugins: [registerAnt] };
const provider: ModelProvider = {
  id: 'model_owned',
  revision: 2,
  name: '内部生成服务',
  kind: 'openai_responses',
  base_url: 'https://models.example.invalid/v1',
  model: 'owned-model',
  enabled: true,
  allow_external: false,
  max_output_tokens: 2048,
  timeout_seconds: 30,
  daily_requests: 100,
  has_key: true,
  updated_at: '2026-10-02T00:00:00Z',
  check: null,
};
const check: ModelCheck = {
  id: 'check_owned',
  provider_revision: 2,
  state: 'succeeded',
  result: {
    state: 'succeeded',
    code: 'completed',
    returned_model: 'owned-model',
    usage: { input_tokens: 0, output_tokens: 4, total_tokens: 4 },
    duration_ms: 130,
  },
  created_at: provider.updated_at,
  finished_at: provider.updated_at,
};
beforeEach(() => {
  request.mockReset();
  request.mockImplementation((path: string) =>
    Promise.resolve(
      path.endsWith('/test') ? check : path === '/models/providers' ? { items: [provider], available: true } : provider,
    ),
  );
  vi.spyOn(message, 'success').mockImplementation(closedMessage);
});
function host() {
  let state!: ReturnType<typeof useModels>;
  const wrapper = mount(
    defineComponent({
      setup() {
        state = useModels();
        return () => h('div');
      },
    }),
  );
  return { state, wrapper };
}
async function field(selector: string, value: string) {
  const element = document.body.querySelector<HTMLInputElement>(selector);
  expect(element, selector).not.toBeNull();
  element!.value = value;
  element!.dispatchEvent(new Event('input', { bubbles: true }));
  await flushPromises();
}
async function menu(name: string) {
  await click('更多');
  await vi.waitFor(() => expect(document.body.querySelector('.ant-dropdown-menu-item')).not.toBeNull());
  [...document.body.querySelectorAll<HTMLElement>('.ant-dropdown-menu-item')]
    .find(item => item.textContent?.trim() === name)!
    .click();
  await flushPromises();
}
async function fillProvider() {
  await field('#provider-url', 'https://models.example.invalid/v1');
  await field('#provider-model', 'owned-model');
}
const toggle = (wrapper: ReturnType<typeof mount>, name: string) =>
  wrapper.findAllComponents(Switch).find(item => item.attributes('aria-label') === name)!;

describe('模型列表、凭据和验证请求', () => {
  it('读取真实列表状态，刷新取消旧查询并隔离迟到响应', async () => {
    const first = deferred<unknown>();
    request.mockReturnValueOnce(first.promise);
    const { state, wrapper } = host();
    const signal = request.mock.lastCall?.[1].signal as AbortSignal;
    state.refresh();
    await flushPromises();
    expect(signal.aborted).toBe(true);
    expect(state.items.value).toEqual([provider]);
    first.resolve({ items: [], available: false });
    await flushPromises();
    expect(state.available.value).toBe(true);
    expect(state.items.value).toHaveLength(1);
    request.mockRejectedValueOnce(new Error('模型服务不可用'));
    state.refresh();
    await flushPromises();
    expect(state.error.value).toBe('模型服务不可用');
    request.mockRejectedValueOnce('offline');
    state.refresh();
    await flushPromises();
    expect(state.error.value).toBe('模型配置读取失败');
    wrapper.unmount();
    expect(await state.save({} as ModelChange)).toBeUndefined();
  });
  it('回执未知保留幂等键，终态和配置修订改变后使用新的键', async () => {
    const { state } = host();
    await flushPromises();
    request.mockRejectedValueOnce(new Error('连接中断'));
    expect(await state.test(provider)).toBeUndefined();
    const key = request.mock.lastCall?.[1].headers['Idempotency-Key'];
    request.mockResolvedValueOnce({ ...check, state: 'running' });
    expect((await state.test(provider))?.state).toBe('running');
    await flushPromises();
    const posts = () => request.mock.calls.filter(call => call[1]?.method === 'POST');
    expect(posts().at(-1)?.[1].headers['Idempotency-Key']).toBe(key);
    await state.test(provider);
    await flushPromises();
    expect(posts().at(-1)?.[1].headers['Idempotency-Key']).toBe(key);
    await state.test(provider);
    await flushPromises();
    expect(posts().at(-1)?.[1].headers['Idempotency-Key']).not.toBe(key);
    request.mockRejectedValueOnce('offline');
    await state.test(provider);
    expect(state.actionError.value).toBe('模型操作失败');
    const prior = posts().at(-1)?.[1].headers['Idempotency-Key'];
    await state.test({ ...provider, revision: 3 });
    expect(posts().at(-1)?.[1].body).toEqual({ expected_revision: 3 });
    expect(posts().at(-1)?.[1].headers['Idempotency-Key']).not.toBe(prior);
    state.clearActionError();
    expect(state.actionError.value).toBe('');
  });
  it('阻止重复写入，离开页面取消请求且不报告迟到成功', async () => {
    const { state, wrapper } = host();
    await flushPromises();
    const mutation = deferred<ModelProvider>();
    request.mockReturnValueOnce(mutation.promise);
    const saving = state.save({} as ModelChange);
    expect(await state.save({} as ModelChange)).toBeUndefined();
    const signal = request.mock.lastCall?.[1].signal as AbortSignal;
    wrapper.unmount();
    expect(signal.aborted).toBe(true);
    mutation.resolve(provider);
    expect(await saving).toBeUndefined();
    expect(state.busy.value).toBe(false);
    expect(state.actionError.value).toBe('');
  });
});

describe('各类任务的默认模型', () => {
  it('优先用指定的模型，没有指定时取第一个有凭据的，报告不自动选用', () => {
    const second = { ...provider, id: 'model_second' },
      keyless = { ...provider, id: 'model_keyless', has_key: false },
      list = [keyless, provider, second],
      route = (purpose: 'chat' | 'report', provider_id: string) => [
        { purpose, provider_id, provider_revision: 1, revision: 1, updated_at: provider.updated_at },
      ];
    expect(defaultProvider(route('chat', second.id), 'chat', list)?.id).toBe(second.id);
    expect(defaultProvider(route('chat', keyless.id), 'chat', list)?.id).toBe(provider.id);
    expect(defaultProvider([], 'plugin_generation', list)?.id).toBe(provider.id);
    expect(defaultProvider([], 'report', list)).toBeUndefined();
    expect(defaultProvider(route('report', second.id), 'report', list)?.id).toBe(second.id);
  });
});

describe('模型配置表单', () => {
  const open = (record: ModelProvider | null) =>
    mount(ProviderForm, { props: { record, pending: false, error: '' }, global, attachTo: document.body });
  it('地址和模型必填，名称自动生成，凭据不回显', async () => {
    const wrapper = open(null);
    await flushPromises();
    await click('保存');
    await vi.waitFor(() => expect(document.body.textContent).toContain('请输入完整的 API 地址'));
    await field('#provider-url', 'https://models.example.invalid/v1');
    await click('保存');
    await vi.waitFor(() => expect(document.body.textContent).toContain('请选择或填写模型'));
    expect(wrapper.emitted('save')).toBeUndefined();
    await fillProvider();
    await field('#provider-key', 'owned-key');
    await click('保存');
    await vi.waitFor(() => expect(wrapper.emitted('save')).toHaveLength(1));
    const change = wrapper.emitted('save')![0]![0] as ModelChange;
    expect(change.id).toMatch(/^model_[a-f0-9]{32}$/);
    expect(change).toMatchObject({
      expected_revision: 0,
      replace_key: true,
      config: {
        name: '模型 owned-model',
        api_key: 'owned-key',
        allow_external: false,
        skip_tls_verify: true,
        context_tokens: 131072,
      },
    });
    expect(change.config).not.toHaveProperty('web_search');
    await wrapper.setProps({ error: '修订冲突' });
    expect(document.body.textContent).toContain('修订冲突');
    await click('保存');
    await vi.waitFor(() => expect(wrapper.emitted('save')).toHaveLength(2));
    expect((wrapper.emitted('save')![1]![0] as ModelChange).id).toBe(change.id);
    await wrapper.setProps({ pending: true });
    expect(button('取消').disabled).toBe(true);
    await wrapper.setProps({ pending: false });
    await click('取消');
    expect(wrapper.emitted('close')).toHaveLength(1);
  });
  it('选择服务商后带出协议、地址和请求写法，切换协议时去掉不适用的选择', async () => {
    const wrapper = open(null);
    await flushPromises();
    for (const item of modelPresets.filter(row => row.base_url)) {
      document.body
        .querySelectorAll<HTMLButtonElement>('.provider-presets button')
        [modelPresets.indexOf(item)]!.click();
      await flushPromises();
      expect(document.body.querySelector<HTMLInputElement>('#provider-url')!.value).toBe(item.base_url);
      expect(wrapper.findComponent(RadioGroup).props('value')).toBe(item.kind);
      await field('#provider-model', 'owned-model');
      await click('保存');
      await vi.waitFor(() => expect(wrapper.emitted('save')?.at(-1)).toBeDefined());
      const { config } = wrapper.emitted('save')!.at(-1)![0] as ModelChange;
      expect(config).toMatchObject({ kind: item.kind, base_url: item.base_url, allow_external: true });
      expect(config.web_search).toBe(item.capabilities.web_search);
      expect(config.structured_output).toBe(item.capabilities.structured_output);
      expect(config.legacy_token_field).toBe(item.capabilities.legacy_token_field);
      expect(presetFor(item.base_url, true).key).toBe(item.key);
    }
    // DeepSeek 只支持 JSON 对象，换成 Claude 协议后恢复严格结构，联网改用接口自带工具。
    [...document.body.querySelectorAll<HTMLButtonElement>('.provider-presets button')]
      .find(item => item.textContent?.includes('DeepSeek'))!
      .click();
    await flushPromises();
    await wrapper.findComponent(RadioGroup).setValue('anthropic_messages', 'value');
    await toggle(wrapper, '图片识别').setValue(true, 'checked');
    await toggle(wrapper, '默认联网').setValue(true, 'checked');
    await field('#provider-model', 'owned-claude');
    await click('保存');
    const claude = (wrapper.emitted('save')!.at(-1)![0] as ModelChange).config;
    expect(claude).toMatchObject({
      kind: 'anthropic_messages',
      web_search: 'builtin',
      search_by_default: true,
      vision: true,
    });
    expect(claude).not.toHaveProperty('structured_output');
    expect(claude).not.toHaveProperty('legacy_token_field');
    await toggle(wrapper, '联网搜索').vm.$emit('update:checked', false);
    await flushPromises();
    await click('保存');
    expect((wrapper.emitted('save')!.at(-1)![0] as ModelChange).config).not.toHaveProperty('search_by_default');
    expect(presetFor('https://10.0.0.8/v1', false).key).toBe('private');
    expect(presetFor('错误地址', true).key).toBe('other');
    expect([32768, 1_000_000, 200000, 500].map(tokenSize)).toEqual(['32K', '1M', '200K', '500']);
  });
  it('读取模型列表后选择模型会更新上下文和图片能力，失败时可手动填写', async () => {
    const wrapper = open(provider);
    await flushPromises();
    request.mockResolvedValueOnce({
      items: [
        { id: 'owned-vision', name: '识图模型', context_tokens: 262144, max_output_tokens: 1024, vision: true },
        { id: 'owned-text' },
      ],
    });
    await click('获取列表');
    await vi.waitFor(() => expect(document.body.textContent).toContain('已读取 2 个模型'));
    expect(request).toHaveBeenLastCalledWith(
      '/models/catalog',
      expect.objectContaining({
        body: {
          provider_id: provider.id,
          kind: 'openai_responses',
          base_url: provider.base_url,
          api_key: '',
          allow_external: false,
          skip_tls_verify: false,
        },
      }),
    );
    const input = wrapper.findComponent(AutoComplete);
    expect(input.props('options')).toEqual([
      { value: 'owned-vision', label: '识图模型 · 256K' },
      { value: 'owned-text', label: 'owned-text' },
    ]);
    input.vm.$emit('update:value', 'owned-vision');
    input.vm.$emit('select', 'owned-vision');
    await flushPromises();
    await click('保存');
    await vi.waitFor(() => expect(wrapper.emitted('save')).toHaveLength(1));
    expect(wrapper.emitted('save')![0]![0]).toMatchObject({
      config: { model: 'owned-vision', context_tokens: 262144, max_output_tokens: 1024, vision: true },
    });
    request.mockRejectedValueOnce(new Error('这个接口没有提供模型列表，请手动填写模型名称'));
    await click('获取列表');
    await vi.waitFor(() => expect(document.body.textContent).toContain('没有提供模型列表'));
  });
  it('无效地址、缺少限额和输出占满上下文时阻止提交', async () => {
    const wrapper = open(null);
    await fillProvider();
    for (const target of [
      'bad-address',
      'ftp://models.example.invalid/v1',
      'https://key@models.example.invalid/v1',
      'https://models.example.invalid/v1?key=secret',
    ]) {
      await field('#provider-url', target);
      await click('保存');
      await vi.waitFor(() => expect(document.body.textContent).toMatch(/请输入完整|以 https:\/\/ 或 http:\/\/ 开头/));
      expect(wrapper.emitted('save')).toBeUndefined();
    }
    await field('#provider-url', provider.base_url);
    const context = wrapper.findAllComponents(InputNumber)[0]!;
    await context.setValue(null, 'value');
    await click('保存');
    await vi.waitFor(() => expect(document.body.textContent).toContain('请填写上下文、输出上限'));
    await context.setValue(9000, 'value');
    await click('保存');
    await vi.waitFor(() => expect(document.body.textContent).toContain('给输入留出空间'));
    [...document.body.querySelectorAll<HTMLButtonElement>('.provider-context button')]
      .find(item => item.textContent?.trim() === '64K')!
      .click();
    await toggle(wrapper, '允许连接公网').setValue(true, 'checked');
    await click('保存');
    await vi.waitFor(() => expect(wrapper.emitted('save')).toHaveLength(1));
    expect(wrapper.emitted('save')![0]![0]).toMatchObject({
      config: { allow_external: true, context_tokens: 65536 },
    });
  });
  it('内网可以使用 http，公网服务商必须使用 https，证书验证可单独开启', async () => {
    const wrapper = open(null);
    await flushPromises();
    await fillProvider();
    await field('#provider-url', 'http://api.openai.com/v1');
    expect(document.body.textContent).toContain('在网络中不加密');
    expect(document.body.querySelector('[aria-label="验证证书"]')).toBeNull();
    await click('保存');
    await vi.waitFor(() => expect(document.body.textContent).toContain('OpenAI 是公网服务，需要使用 https://'));
    await field('#provider-url', 'http://10.0.0.8:11434/v1');
    await click('保存');
    await vi.waitFor(() => expect(wrapper.emitted('save')).toHaveLength(1));
    expect(wrapper.emitted('save')![0]![0]).toMatchObject({ config: { base_url: 'http://10.0.0.8:11434/v1' } });
    await field('#provider-url', 'https://10.0.0.8/v1');
    expect(document.body.textContent).toContain('识别不出冒充的服务');
    await toggle(wrapper, '验证证书').setValue(true, 'checked');
    await click('保存');
    await vi.waitFor(() => expect(wrapper.emitted('save')).toHaveLength(2));
    expect(wrapper.emitted('save')![1]![0]).toMatchObject({ config: { skip_tls_verify: false } });
  });
  it('编辑保留凭据，改变目标时明确要求重新填写', async () => {
    const wrapper = open(provider);
    await flushPromises();
    expect(document.body.querySelector('#provider-key')).toBeNull();
    expect(document.body.textContent).toContain('已保存，不回显');
    await click('保存');
    await vi.waitFor(() => expect(wrapper.emitted('save')).toHaveLength(1));
    expect(wrapper.emitted('save')![0]![0]).toMatchObject({
      id: provider.id,
      expected_revision: 2,
      replace_key: false,
      config: { api_key: '', skip_tls_verify: false, context_tokens: 32768, max_output_tokens: 2048 },
    });
    await field('#provider-url', 'https://other.example.invalid/v1');
    await click('保存');
    await vi.waitFor(() => expect(document.body.textContent).toContain('请重新填写 API Key'));
    await click('清除');
    expect(document.body.textContent).toContain('保存后清除');
    await click('保存');
    await vi.waitFor(() => expect(wrapper.emitted('save')).toHaveLength(2));
    expect(wrapper.emitted('save')![1]![0]).toMatchObject({
      replace_key: true,
      config: { api_key: '', base_url: 'https://other.example.invalid/v1' },
    });
    await click('重新填写');
    expect(document.body.querySelector('#provider-key')).not.toBeNull();
  });
});

describe('模型验证详情与工作区', () => {
  it('用当前路由修订保存默认模型，确认材料后提交领域样本', async () => {
    const decision: ModelProvider = { ...provider, id: 'model_decision', kind: 'jev' };
    request.mockResolvedValueOnce({
      items: [provider, decision],
      available: true,
      routes: [{ purpose: 'triage', provider_id: decision.id, provider_revision: 2, revision: 4 }],
    });
    const wrapper = mount(ModelsWorkspace, { global, attachTo: document.body });
    await flushPromises();
    const selects = wrapper.findComponent(ModelRoutes).findAllComponents(Select);
    expect(selects).toHaveLength(6);
    expect(selects[0]!.props('value')).toBe(decision.id);
    // 分类接口只能用于研判。
    expect(selects[1]!.props('options')).toEqual([{ value: provider.id, label: provider.name }]);
    await selects[0]!.setValue(provider.id, 'value');
    await vi.waitFor(() =>
      expect(request).toHaveBeenCalledWith(
        '/models/routes',
        expect.objectContaining({
          method: 'POST',
          body: { purpose: 'triage', provider_id: provider.id, expected_revision: 4 },
        }),
      ),
    );
    await vi.waitFor(() => expect(message.success).toHaveBeenCalledWith('告警研判使用的模型已更新'));
    await menu('能力验证与结果');
    await click('领域评测');
    await field('#model-probe-sample', 'sample_owned');
    await field('#model-probe-content', '登记设备的正常巡检。');
    const detail = wrapper.findComponent(CheckDetail);
    await detail.findComponent(Select).setValue('routine', 'value');
    expect(button('提交评测').disabled).toBe(true);
    await detail.findComponent(Checkbox).setValue(true, 'checked');
    await click('提交评测');
    await vi.waitFor(() =>
      expect(request).toHaveBeenCalledWith(
        `/models/providers/${provider.id}/test`,
        expect.objectContaining({
          method: 'POST',
          body: {
            expected_revision: 2,
            purpose: 'domain',
            evaluation: {
              sample_id: 'sample_owned',
              observation: '登记设备的正常巡检。',
              expected: 'routine',
              allow_context: true,
            },
          },
        }),
      ),
    );
  });
  it('缺失用量保持未知，历史验证不代表当前配置通过', async () => {
    const wrapper = mount(CheckDetail, { props: { record: { ...provider, check } }, global, attachTo: document.body });
    await flushPromises();
    expect(document.body.textContent).toContain('0 / 4 / 4');
    expect(document.body.textContent).toContain('130 ms');
    expect(document.body.textContent).toContain('无数据');
    await wrapper.setProps({
      record: {
        ...provider,
        check: {
          ...check,
          provider_revision: 1,
          result: { state: 'uncertain', code: 'unknown', usage: null, duration_ms: null },
        },
      },
    });
    expect(document.body.textContent).toContain('当前配置待验证');
    expect(
      document.querySelector('.ant-descriptions-row:last-child .ant-descriptions-item-content')?.textContent?.trim(),
    ).toBe('无数据');
    expect(document.body.textContent).not.toContain('0 ms');
    expect(document.body.textContent).toContain('未提供处理说明');
    await wrapper.setProps({
      record: { ...provider, check: { ...check, result: { ...check.result, duration_ms: 0 } } },
    });
    expect(document.body.textContent).toContain('0 ms');
    await wrapper.setProps({
      record: { ...provider, check: { ...check, state: 'unknown', result: { ...check.result, http_status: 200 } } },
    });
    expect(document.body.textContent).toContain('其他处理状态');
    expect(document.body.textContent).toContain('200');
    (document.body.querySelector('.ant-modal-close') as HTMLButtonElement).click();
    await flushPromises();
    expect(wrapper.emitted('close')).toHaveLength(1);
    await wrapper.setProps({ record: provider });
    expect(document.body.textContent).toContain('待验证');
    await wrapper.setProps({ record: null });
    expect(document.body.textContent).not.toContain(provider.name);
    expect(checkTones).toEqual({
      succeeded: 'success',
      running: 'info',
      failed: 'danger',
      uncertain: 'warning',
      incomplete: 'warning',
      refused: 'warning',
    });
  });
  it('卡片显示能力与测试结果，贯通配置、测试和移除', async () => {
    request.mockResolvedValueOnce({
      items: [
        { ...provider, check, vision: true, web_search: 'builtin', search_by_default: true, context_tokens: 200000 },
      ],
      available: true,
      routes: [{ purpose: 'chat', provider_id: provider.id, provider_revision: 2, revision: 1 }],
    });
    const wrapper = mount(ModelsWorkspace, { global, attachTo: document.body });
    await flushPromises();
    const card = wrapper.get('.model-card').text();
    for (const text of ['已验证', '上下文 200K', '图片识别', '默认联网', '智能对话', '连接正常，用时 130 毫秒'])
      expect(card).toContain(text);
    await click('编辑');
    await click('保存');
    await vi.waitFor(() => expect(message.success).toHaveBeenCalledWith('模型配置已保存'));
    await click('测试连接');
    await click('开始测试');
    await vi.waitFor(() => expect(message.success).toHaveBeenCalledWith('模型连接已验证'));
    await menu('能力验证与结果');
    await click('联网搜索').catch(() => undefined);
    (document.body.querySelector('.ant-modal-close') as HTMLButtonElement).click();
    await flushPromises();
    await menu('删除');
    await vi.waitFor(() => expect(document.body.textContent).toContain(`删除 ${provider.name}？`));
    [...document.body.querySelectorAll<HTMLButtonElement>('.ant-modal-confirm-btns button')].at(-1)!.click();
    await vi.waitFor(() =>
      expect(request).toHaveBeenCalledWith(
        `/models/providers/${provider.id}?revision=2`,
        expect.objectContaining({ method: 'DELETE' }),
      ),
    );
    request.mockResolvedValueOnce({
      items: [
        { ...provider, enabled: false, check: { ...check, provider_revision: 1 } },
        {
          ...provider,
          id: 'model_failed',
          check: { ...check, state: 'failed', result: { ...check.result, code: 'provider_rejected' } },
        },
      ],
      available: true,
    });
    await click('刷新');
    const cards = wrapper.findAll('.model-card');
    expect(cards[0]!.text()).toContain('停用');
    expect(cards[0]!.text()).toContain('需要重新测试');
    expect(cards[1]!.text()).toContain('提供方拒绝请求');
    expect(button('测试连接').disabled).toBe(true);
  });
  it('未启用、空状态和读取／保存／测试异常保留可恢复入口', async () => {
    request.mockResolvedValueOnce({ items: [], available: false });
    const wrapper = mount(ModelsWorkspace, { global, attachTo: document.body });
    await flushPromises();
    expect(wrapper.text()).toContain('模型凭据服务未启用');
    expect(wrapper.text()).toContain('还没有模型');
    expect(button('添加模型').disabled).toBe(true);
    request.mockRejectedValueOnce(new Error('模型服务超时'));
    await click('刷新');
    expect(wrapper.text()).toContain('模型服务超时');
    await click('重试');
    await click('编辑');
    request.mockRejectedValueOnce(new Error('模型修订冲突'));
    await click('保存');
    await vi.waitFor(() => expect(document.body.textContent).toContain('模型修订冲突'));
    expect(document.body.querySelector<HTMLInputElement>('#provider-name')?.value).toBe(provider.name);
    await click('取消');
    request.mockRejectedValueOnce(new Error('验证额度不足'));
    await click('测试连接');
    await click('开始测试');
    expect(wrapper.text()).toContain('验证额度不足');
  });
});
