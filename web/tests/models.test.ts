import { beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { defineComponent, h } from 'vue';
import { Checkbox, Select, InputNumber, Switch, message } from 'ant-design-vue';
import { registerAnt } from '../packages/shared/src/ant';
import { useModels } from '../platform/src/features/models/useModels';
import {
  checkTones,
  type ModelProvider,
  type ModelChange,
  type ModelCheck,
} from '../platform/src/features/models/models';
import ProviderForm from '../platform/src/features/models/ProviderForm.vue';
import CheckDetail from '../platform/src/features/models/CheckDetail.vue';
import ModelRoutesDialog from '../platform/src/features/models/ModelRoutesDialog.vue';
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
async function fillProvider() {
  await field('input[id$="name"]', '企业生成服务');
  await field('input[placeholder="https://models.example.com/v1"]', 'https://models.example.invalid/v1');
  await field('input[placeholder="填写提供方实际支持的模型标识"]', 'owned-model');
}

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

describe('模型配置表单', () => {
  it('名称、协议地址与模型标识必填，草稿保留且凭据不回显', async () => {
    const wrapper = mount(ProviderForm, {
      props: { record: null, pending: false, error: '' },
      global,
      attachTo: document.body,
    });
    await flushPromises();
    await click('保存配置');
    await vi.waitFor(() => expect(document.body.textContent).toContain('请输入提供方名称'));
    expect(wrapper.emitted('save')).toBeUndefined();
    await fillProvider();
    await field('input[placeholder="私有服务不要求认证时可留空"]', 'owned-key');
    await click('保存配置');
    await vi.waitFor(() => expect(wrapper.emitted('save')).toHaveLength(1));
    const change = wrapper.emitted('save')![0]![0] as ModelChange;
    expect(change.id).toMatch(/^model_[a-f0-9]{32}$/);
    expect(change).toMatchObject({
      expected_revision: 0,
      replace_key: true,
      config: {
        api_key: 'owned-key',
        allow_external: false,
        max_output_tokens: 2048,
        timeout_seconds: 30,
        daily_requests: 100,
      },
    });
    await wrapper.setProps({ error: '修订冲突' });
    expect(document.body.textContent).toContain('修订冲突');
    await click('保存配置');
    await vi.waitFor(() => expect(wrapper.emitted('save')).toHaveLength(2));
    expect((wrapper.emitted('save')![1]![0] as ModelChange).id).toBe(change.id);
    await wrapper.setProps({ pending: true });
    expect(button('取消').disabled).toBe(true);
    await wrapper.setProps({ pending: false });
    await click('取消');
    expect(wrapper.emitted('close')).toHaveLength(1);
  });
  it('无效地址和缺少预算阻止提交，公网连接需明确开启', async () => {
    const wrapper = mount(ProviderForm, {
      props: { record: null, pending: false, error: '' },
      global,
      attachTo: document.body,
    });
    await fillProvider();
    for (const target of [
      'bad-address',
      'http://models.example.invalid/v1',
      'https://key@models.example.invalid/v1',
      'https://models.example.invalid/v1?key=secret',
    ]) {
      await field('input[placeholder="https://models.example.com/v1"]', target);
      await click('保存配置');
      await vi.waitFor(() => expect(document.body.textContent).toMatch(/请输入完整|需使用 HTTPS/));
      expect(wrapper.emitted('save')).toBeUndefined();
    }
    await field('input[placeholder="https://models.example.com/v1"]', provider.base_url);
    await wrapper.findAllComponents(InputNumber)[0]!.setValue(null, 'value');
    await click('保存配置');
    await vi.waitFor(() => expect(document.body.textContent).toContain('请填写输出、超时和每日请求上限'));
    await wrapper.findAllComponents(InputNumber)[0]!.setValue(1024, 'value');
    await wrapper.findAllComponents(Switch)[1]!.setValue(true, 'checked');
    await wrapper.findComponent(Select).setValue('openai_chat', 'value');
    await click('保存配置');
    await vi.waitFor(() => expect(wrapper.emitted('save')).toHaveLength(1));
    expect(wrapper.emitted('save')![0]![0]).toMatchObject({
      config: { kind: 'openai_chat', allow_external: true, max_output_tokens: 1024 },
    });
  });
  it('编辑保留凭据，改变目标时明确要求替换或清除', async () => {
    const wrapper = mount(ProviderForm, {
      props: { record: provider, pending: false, error: '' },
      global,
      attachTo: document.body,
    });
    await flushPromises();
    expect(document.body.querySelector('input[placeholder="私有服务不要求认证时可留空"]')).toBeNull();
    await click('保存配置');
    await vi.waitFor(() => expect(wrapper.emitted('save')).toHaveLength(1));
    expect(wrapper.emitted('save')![0]![0]).toMatchObject({
      id: provider.id,
      expected_revision: 2,
      replace_key: false,
      config: { api_key: '' },
    });
    await field('input[placeholder="https://models.example.com/v1"]', 'https://other.example.invalid/v1');
    await click('保存配置');
    await vi.waitFor(() => expect(document.body.textContent).toContain('请替换或清除原凭据'));
    await wrapper.findAllComponents(Select)[1]!.setValue('clear', 'value');
    await click('保存配置');
    await vi.waitFor(() => expect(wrapper.emitted('save')).toHaveLength(2));
    expect(wrapper.emitted('save')![1]![0]).toMatchObject({
      replace_key: true,
      config: { api_key: '', base_url: 'https://other.example.invalid/v1' },
    });
    await wrapper.setProps({ record: { ...provider, has_key: false } });
    await wrapper.findAllComponents(Select)[1]!.setValue('keep', 'value');
    expect(document.body.textContent).toContain('保持无凭据');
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
    await click('任务路由');
    const selects = wrapper.findComponent(ModelRoutesDialog).findAllComponents(Select);
    expect(selects[1]!.props('value')).toBe(decision.id);
    await selects[1]!.setValue(provider.id, 'value');
    await click('保存路由');
    await vi.waitFor(() =>
      expect(request).toHaveBeenCalledWith(
        '/models/routes',
        expect.objectContaining({
          method: 'POST',
          body: { purpose: 'triage', provider_id: provider.id, expected_revision: 4 },
        }),
      ),
    );
    await click('取消');
    await click('结果');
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
  it('单一表格贯通配置、验证与结果，并展示历史修订与停用状态', async () => {
    request.mockResolvedValueOnce({ items: [{ ...provider, check }], available: true });
    const wrapper = mount(ModelsWorkspace, { global, attachTo: document.body });
    await flushPromises();
    expect(wrapper.findAll('.ant-table')).toHaveLength(1);
    expect(wrapper.text()).toContain('已验证');
    await click('配置');
    await click('保存配置');
    await vi.waitFor(() => expect(message.success).toHaveBeenCalledWith('模型配置已保存'));
    await click('连接验证');
    await click('开始验证');
    await vi.waitFor(() => expect(message.success).toHaveBeenCalledWith('模型连接已验证'));
    document.querySelector<HTMLButtonElement>('.ant-modal [aria-label="模型连接验证的说明"]')!.click();
    await vi.waitFor(() => expect(document.body.textContent).toContain('安全研判评测另行执行'));
    (document.body.querySelector('.ant-modal-close') as HTMLButtonElement).click();
    await flushPromises();
    await click('结果');
    (document.body.querySelector('.ant-modal-close') as HTMLButtonElement).click();
    await flushPromises();
    await click('创建提供方');
    await click('取消');
    request.mockResolvedValueOnce({
      items: [{ ...provider, enabled: false, allow_external: true, check: { ...check, provider_revision: 1 } }],
      available: true,
    });
    await click('刷新');
    expect(wrapper.text()).toContain('停用');
    expect(wrapper.text()).toContain('待验证');
    expect(button('连接验证').disabled).toBe(true);
  });
  it('未启用、空状态和读取／保存／验证异常保留可恢复入口', async () => {
    request.mockResolvedValueOnce({ items: [], available: false });
    const wrapper = mount(ModelsWorkspace, { global, attachTo: document.body });
    await flushPromises();
    expect(wrapper.text()).toContain('模型凭据服务未启用');
    expect(wrapper.text()).toContain('暂无模型提供方');
    expect(button('创建提供方').disabled).toBe(true);
    request.mockRejectedValueOnce(new Error('模型服务超时'));
    await click('刷新');
    expect(wrapper.text()).toContain('模型服务超时');
    await click('重试');
    await click('配置');
    request.mockRejectedValueOnce(new Error('模型修订冲突'));
    await click('保存配置');
    await vi.waitFor(() => expect(document.body.textContent).toContain('模型修订冲突'));
    expect(document.body.querySelector<HTMLInputElement>('input[id$="name"]')?.value).toBe(provider.name);
    await click('取消');
    request.mockRejectedValueOnce(new Error('验证额度不足'));
    await click('连接验证');
    await click('开始验证');
    expect(wrapper.text()).toContain('验证额度不足');
  });
});
