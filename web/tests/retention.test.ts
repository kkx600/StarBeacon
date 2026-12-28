import { beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { defineComponent, h } from 'vue';
import { Checkbox, InputNumber, Modal, Radio, message } from 'ant-design-vue';
import { ApiError } from '../packages/shared/src/api';
import { registerAnt } from '../packages/shared/src/ant';
import {
  scopeName,
  validPage,
  validPolicy,
  validPreview,
  type RetentionPage,
  type RetentionPreview,
} from '../platform/src/features/retention/retention';
import { useRetention } from '../platform/src/features/retention/useRetention';
import RetentionWorkspace from '../platform/src/features/retention/RetentionWorkspace.vue';
import { button, click, closedMessage, deferred } from './fixtures';
const { request } = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('../platform/src/session', () => ({ session: { api: { request } } }));
const ids = [
  'alerts',
  'pcap',
  'network',
  'operations',
  'logins',
  'notifications',
  'reports',
  'files',
  'asset_history',
  'models',
  'incidents',
  'security_logs',
];
const page: RetentionPage = {
  default_days: 180,
  items: ids.map(category => ({ category, days: 180, revision: 1, updated_at: '2026-10-03T00:00:00Z' })),
  catalog: ids.map(id => ({
    id,
    name: id === 'alerts' ? '告警数据' : id === 'pcap' ? 'PCAP 数据' : id === 'security_logs' ? '安全日志' : id,
    scope: id === 'files' ? 'pending_pipeline' : id === 'security_logs' ? 'new_indices' : 'new_records',
    boundary: '首次创建时固化保留期。',
  })),
};
const candidate = { category: 'alerts', days: 210, expected_revision: 1, apply_mode: 'future' as const };
const preview: RetentionPreview = {
  id: 'retprev_owned',
  candidate,
  current_days: 180,
  scope: 'new_indices',
  boundary: '既有分区不重算。',
  existing_unmodified: true,
  expires_at: '2026-10-03T00:05:00Z',
};
const saved = { ...page.items[0]!, days: 210, revision: 2 };
beforeEach(() => {
  request.mockReset();
  request.mockImplementation((path: string) =>
    Promise.resolve(path === '/retention-policies' ? page : path === '/retention-policies/preview' ? preview : saved),
  );
  vi.spyOn(message, 'success').mockImplementation(closedMessage);
});
function host() {
  let state!: ReturnType<typeof useRetention>;
  const wrapper = mount(
    defineComponent({
      setup() {
        state = useRetention();
        return () => h('div');
      },
    }),
  );
  return { state, wrapper };
}

describe('分类留存策略与交互', () => {
  it('类别目录与默认期限以服务端为准，拒绝策略与目录重复或错配', () => {
    const withoutLogs = { ...page, items: page.items.slice(0, -1), catalog: page.catalog.slice(0, -1) };
    expect(validPage(withoutLogs)).toBe(true);
    expect(validPage({ ...page, items: withoutLogs.items })).toBe(false);
    const added = {
      default_days: 90,
      items: [...page.items, { ...page.items[0]!, category: 'mail_logs' }],
      catalog: [...page.catalog, { id: 'mail_logs', name: '邮件日志', scope: 'new_mailboxes', boundary: '按月归档。' }],
      extra: true,
    };
    expect(validPage(added)).toBe(true);
    expect(scopeName('new_mailboxes')).toBe('未提供');
    expect(scopeName('toString')).toBe('未提供');
    expect(scopeName('new_records')).toBe('新建业务记录');
    expect(validPage({ ...page, items: [...withoutLogs.items, page.items[0]] })).toBe(false);
    expect(validPage({ ...page, catalog: [...withoutLogs.catalog, page.catalog[0]] })).toBe(false);
    expect(validPage({ ...page, catalog: [...page.catalog].reverse() })).toBe(true);
    expect(validPolicy({ ...saved, category: 'security_logs' })).toBe(true);
    expect(validPolicy({ ...saved, category: 'bad/id' })).toBe(false);
  });
  it('缺失类别、无效期限和不匹配预览不能被采用', () => {
    expect(validPage(page)).toBe(true);
    expect(validPolicy(saved)).toBe(true);
    expect(validPreview(preview, candidate)).toBe(true);
    for (const invalid of [
      null,
      {},
      { ...page, default_days: 0 },
      { ...page, items: [] },
      { ...page, items: page.items.map((p, i) => (i === 0 ? { ...p, days: 0 } : p)) },
      { ...page, catalog: page.catalog.map(c => ({ ...c, scope: null })) },
    ])
      expect(validPage(invalid)).toBe(false);
    for (const invalid of [
      { ...saved, revision: 0 },
      { ...saved, updated_at: 'invalid' },
      { ...saved, days: 3651 },
    ])
      expect(validPolicy(invalid)).toBe(false);
    for (const invalid of [
      null,
      {},
      { ...preview, id: 'bad/id' },
      { ...preview, candidate: { ...candidate, days: 365 } },
      { ...preview, existing_unmodified: false },
      { ...preview, scope: 'constructor' },
    ])
      expect(validPreview(invalid, candidate)).toBe(false);
  });
  it('刷新与预览遵守当前选择，迟到结果不覆盖有效数据', async () => {
    const first = deferred<RetentionPage>();
    request.mockReturnValueOnce(first.promise);
    const { state } = host();
    await state.refresh();
    first.resolve({ ...page, default_days: 0 });
    await flushPromises();
    expect(state.data.value).toEqual(page);
    request.mockResolvedValueOnce({});
    await state.refresh();
    expect(state.error.value).toContain('未能完整返回');
    expect(state.data.value).toEqual(page);
    request.mockRejectedValueOnce('offline');
    await state.refresh();
    expect(state.error.value).toBe('留存策略读取失败');
    const old = deferred<RetentionPreview>();
    request.mockReturnValueOnce(old.promise);
    const pending = state.inspect(candidate);
    state.invalidate();
    old.resolve(preview);
    await pending;
    expect(state.preview.value).toBeNull();
    request.mockResolvedValueOnce({});
    await state.inspect(candidate);
    expect(state.actionError.value).toContain('未能完整返回');
    request.mockRejectedValueOnce('offline');
    await state.inspect(candidate);
    expect(state.actionError.value).toBe('影响预览读取失败');
  });
  it('未知提交沿用精确幂等输入，确定拒绝要求重新预览', async () => {
    const { state } = host();
    await flushPromises();
    expect(await state.save()).toBeUndefined();
    await state.inspect(candidate);
    request.mockRejectedValueOnce(new ApiError(0, 'network', '连接中断'));
    await state.save();
    expect(state.unconfirmed.value).toBe(true);
    const original = request.mock.calls.find(c => c[1]?.method === 'PUT');
    state.invalidate();
    expect(state.preview.value).not.toBeNull();
    await state.inspect({ ...candidate, days: 365 });
    expect(request.mock.calls.filter(c => c[0] === '/retention-policies/preview')).toHaveLength(1);
    expect(await state.save()).toEqual(saved);
    expect(request.mock.calls.filter(c => c[1]?.method === 'PUT')[1]?.[1]).toMatchObject({
      headers: { 'Idempotency-Key': original?.[1].headers['Idempotency-Key'] },
      body: { preview_id: preview.id, candidate },
    });
    expect(state.unconfirmed.value).toBe(false);
    await state.inspect(candidate);
    request.mockRejectedValueOnce(new ApiError(409, 'conflict', '修订冲突'));
    await state.save();
    expect(state.preview.value).toBeNull();
    expect(state.unconfirmed.value).toBe(false);
    request.mockResolvedValueOnce(preview);
    await state.inspect(candidate);
    request.mockResolvedValueOnce({ ...saved, revision: 9 });
    await state.save();
    expect(state.unconfirmed.value).toBe(true);
  });
  it('超时结果保留确认入口，离开后不回写或继续请求', async () => {
    vi.useFakeTimers();
    const { state, wrapper } = host();
    await flushPromises();
    await state.inspect(candidate);
    request.mockImplementationOnce(
      (_path: string, options: { signal: AbortSignal }) =>
        new Promise((_resolve, reject) =>
          options.signal.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError'))),
        ),
    );
    const save = state.save();
    expect(await state.save()).toBeUndefined();
    await vi.advanceTimersByTimeAsync(30000);
    await save;
    expect(state.unconfirmed.value).toBe(true);
    expect(state.actionError.value).toContain('确认原提交');
    const pending = deferred<typeof saved>();
    request.mockReturnValueOnce(pending.promise);
    const retry = state.save();
    wrapper.unmount();
    pending.resolve(saved);
    expect(await retry).toBeUndefined();
    expect(await state.refresh()).toBeUndefined();
    expect(await state.inspect(candidate)).toBeUndefined();
    expect(await state.save()).toBeUndefined();
  });
  it('单表页通过预览和确认发布，展示真实存储边界', async () => {
    const initial = deferred<RetentionPage>();
    request.mockReturnValueOnce(initial.promise);
    const wrapper = mount(RetentionWorkspace, { global: { plugins: [registerAnt] }, attachTo: document.body });
    expect(wrapper.text()).toContain('正在读取数据');
    expect(wrapper.find('.ant-table').exists()).toBe(false);
    initial.resolve(page);
    await flushPromises();
    expect(document.body.querySelectorAll('.ant-table')).toHaveLength(1);
    expect(wrapper.findAll('tbody tr[data-row-key]')).toHaveLength(12);
    expect(wrapper.text()).toContain('安全日志');
    expect(wrapper.text()).toContain('新建索引');
    expect(wrapper.text()).toContain('相应存储流程未提供');
    await click('配置');
    expect(button('发布策略').disabled).toBe(true);
    wrapper.getComponent(InputNumber).vm.$emit('update:value', 210);
    wrapper.getComponent(InputNumber).vm.$emit('change', 210);
    await flushPromises();
    await click('计算影响预览');
    expect(document.body.textContent).toContain('既有分区不重算');
    expect(button('发布策略').disabled).toBe(true);
    wrapper.getComponent(Checkbox).vm.$emit('update:checked', true);
    await flushPromises();
    request
      .mockResolvedValueOnce(saved)
      .mockResolvedValueOnce({ ...page, items: page.items.map(p => (p.category === 'alerts' ? saved : p)) });
    await click('发布策略');
    expect(wrapper.getComponent(Modal).props('open')).toBe(false);
    expect(message.success).toHaveBeenCalledWith('留存策略已发布');
    expect(wrapper.text()).toContain('210 天');
  });
  it('同时调整已有数据时说明将删除的数量，并显示执行情况', async () => {
    const existing = { ...candidate, days: 60, apply_mode: 'existing' as const };
    const impact = { records: 1200, expiring_records: 30, expiring_events: 4500 };
    const answer = { ...preview, candidate: existing, existing_unmodified: false, impact };
    expect(validPreview(answer, existing)).toBe(true);
    expect(validPreview({ ...answer, impact: undefined }, existing)).toBe(false);
    expect(validPreview({ ...answer, existing_unmodified: true }, existing)).toBe(false);
    const recompute = {
      days: 60,
      state: 'running' as const,
      applied_at: '2026-10-03T00:00:00Z',
      records: 0,
      events: 0,
    };
    expect(validPolicy({ ...saved, recompute })).toBe(true);
    expect(validPolicy({ ...saved, recompute: { ...recompute, state: 'unknown' } })).toBe(false);
    const wrapper = mount(RetentionWorkspace, { global: { plugins: [registerAnt] }, attachTo: document.body });
    await flushPromises();
    expect(wrapper.text()).toContain('保持写入时的期限');
    await click('配置');
    wrapper.getComponent(InputNumber).vm.$emit('update:value', 60);
    wrapper.getComponent(Radio.Group).vm.$emit('update:value', 'existing');
    wrapper.getComponent(Radio.Group).vm.$emit('change');
    await flushPromises();
    request.mockResolvedValueOnce(answer);
    await click('计算影响预览');
    expect(request.mock.calls.at(-1)![1].body).toEqual(existing);
    expect(document.body.textContent).toContain('重新计算 1,200 条业务记录');
    expect(document.body.textContent).toContain('将删除 30 条业务记录和 4,500 条事件，无法恢复');
    expect(document.body.textContent).toContain('已确认删除超期数据');
    wrapper.getComponent(Checkbox).vm.$emit('update:checked', true);
    await flushPromises();
    const running = { ...saved, days: 60, recompute };
    request
      .mockResolvedValueOnce(running)
      .mockResolvedValueOnce({ ...page, items: page.items.map(p => (p.category === 'alerts' ? running : p)) });
    await click('发布策略');
    expect(message.success).toHaveBeenCalledWith('留存策略已发布，正在调整已有数据');
    expect(wrapper.text()).toContain('正在调整为 60 天');
    wrapper.unmount();
  });
  it('关闭未知结果弹窗后可确认原提交，冲突刷新保留用户草稿', async () => {
    const wrapper = mount(RetentionWorkspace, { global: { plugins: [registerAnt] }, attachTo: document.body });
    await flushPromises();
    await click('配置');
    wrapper.getComponent(InputNumber).vm.$emit('update:value', 210);
    await click('计算影响预览');
    wrapper.getComponent(Checkbox).vm.$emit('update:checked', true);
    await flushPromises();
    request.mockRejectedValueOnce('offline');
    await click('发布策略');
    expect(button('确认原提交').disabled).toBe(false);
    expect(wrapper.getComponent(InputNumber).props('disabled')).toBe(true);
    await click('关闭');
    expect(wrapper.getComponent(Modal).props('open')).toBe(false);
    await click('确认原提交');
    expect(wrapper.getComponent(Modal).props('open')).toBe(true);
    request.mockRejectedValueOnce(new ApiError(409, 'conflict', '策略已改变')).mockResolvedValueOnce({
      ...page,
      items: page.items.map(p => (p.category === 'alerts' ? { ...p, revision: 2, days: 200 } : p)),
    });
    await click('确认原提交');
    expect(document.body.textContent).toContain('当前策略：200 天');
    expect(wrapper.getComponent(InputNumber).props('value')).toBe(210);
    expect(button('发布策略').disabled).toBe(true);
    await click('关闭');
    await click('配置');
    await click('关闭');
  });
});
