import { beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { Select } from 'ant-design-vue';
import { createMemoryHistory, createRouter } from 'vue-router';
import { registerAnt } from '../packages/shared/src/ant';
import RulePublicationsDialog from '../platform/src/features/rules/RulePublicationsDialog.vue';
import RuleExceptionsDialog from '../platform/src/features/rules/RuleExceptionsDialog.vue';
import { button, click, rulePackage, sample } from './fixtures';

const { request } = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('../platform/src/session', () => ({ session: { api: { request } } }));

const expires = () => new Date(Date.now() + 3600000).toISOString();
const publication = {
  id: 'release_fixture',
  package_id: rulePackage.id,
  package_revision: rulePackage.revision,
  created_by: 'admin_fixture',
  positive_sample_id: 'positive',
  negative_sample_id: 'negative',
  created_at: '2026-12-02T00:00:00Z',
  targets: 2,
};

beforeEach(() => request.mockReset());

describe('规则一次同步全部采集器', () => {
  it('分开显示回退、待处理和升级等待，过期观测只作最近核实记录', async () => {
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/', component: {} },
        { path: '/sensors/tasks', component: {} },
      ],
    });
    await router.push('/');
    const version = { package_id: 'rules_a', revision: 7, sha256: 'c'.repeat(64), applied_at: publication.created_at };
    const probe = {
      name: '办公区',
      registration_id: 'registration_a',
      network_domain: '办公',
      sha256: 'a'.repeat(64),
      state: 'blocked',
      tasks: ['check_a', 'pos_a', 'neg_a', 'apply_a'],
      last_verified: version,
      current: true,
    };
    const rows = [
      { ...probe, sensor_id: 'first', code: 'rule_rollback_confirmed' },
      { ...probe, sensor_id: 'second', current: false, code: 'rule_rollback_expired' },
      { ...probe, sensor_id: 'third', state: 'pending', code: 'upgrade_required', tasks: ['', '', '', ''] },
    ];
    const release = { ...publication, targets: rows.length };
    request.mockResolvedValueOnce({ items: [release], next_cursor: '' });
    request.mockResolvedValueOnce({ release, items: rows, next_cursor: '' });
    const wrapper = mount(RulePublicationsDialog, {
      attachTo: document.body,
      global: { plugins: [registerAnt, router] },
    });
    await flushPromises();
    await click('查看');
    const row = (id: string) => document.querySelector(`tr[data-row-key="${id}"]`);
    expect(row('first')?.textContent).toContain('已回退');
    expect(row('first')?.textContent).toContain('rules_a · 修订 7');
    expect(row('second')?.textContent).toContain('待处理');
    expect(row('second')?.textContent).toContain('原包例外已到期');
    expect(row('second')?.textContent).toContain('版本待核实');
    expect(row('second')?.querySelector('[title^="最近核实"]')?.getAttribute('title')).toContain(version.sha256);
    expect(row('third')?.textContent).toContain('升级后自动核对当前发布');
    request.mockResolvedValueOnce({ release, items: [{ ...rows[0], last_verified: undefined }], next_cursor: '' });
    await click('刷新');
    expect(document.body.textContent).toContain('采集器同步详情返回异常');
    wrapper.unmount();
  });

  it('提交固定规则修订与一组样本，核对原提交后显示逐台实际状态', async () => {
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/', component: {} },
        { path: '/sensors/tasks', component: {} },
      ],
    });
    await router.push('/');
    request.mockResolvedValueOnce({
      items: [
        { ...sample, id: 'positive', expires_at: expires() },
        { ...sample, id: 'negative', expires_at: expires() },
      ],
    });
    const wrapper = mount(RulePublicationsDialog, {
      props: { rulePackage },
      attachTo: document.body,
      global: { plugins: [registerAnt, router] },
    });
    await flushPromises();
    expect(button('同步全部采集器')?.disabled).toBe(true);
    const [positive, negative] = wrapper.findAllComponents(Select);
    positive!.vm.$emit('update:value', 'positive');
    negative!.vm.$emit('update:value', 'negative');
    await flushPromises();
    request.mockRejectedValueOnce(new Error('连接中断，结果待核实'));
    await click('同步全部采集器');
    expect(document.body.textContent).toContain('结果待核实');
    const first = request.mock.lastCall!;
    expect(first[0]).toBe('/rule-releases');
    expect(first[1].body).toEqual({
      package_id: rulePackage.id,
      package_revision: rulePackage.revision,
      positive_sample_id: 'positive',
      negative_sample_id: 'negative',
    });
    request.mockResolvedValueOnce(publication).mockResolvedValueOnce({
      release: publication,
      next_cursor: '',
      items: [
        {
          sensor_id: 'probe_a',
          name: '办公区',
          registration_id: 'reg_a',
          network_domain: '办公',
          sha256: 'a'.repeat(64),
          state: 'validating',
          code: '',
          tasks: ['check_a', '', '', ''],
        },
        {
          sensor_id: 'probe_b',
          name: '远端',
          registration_id: 'reg_b',
          network_domain: '远端',
          sha256: 'b'.repeat(64),
          state: 'pending',
          code: 'sensor_offline',
          tasks: ['', '', '', ''],
        },
      ],
    });
    await click('核对原提交');
    expect(request.mock.calls.at(-2)?.[1].headers).toEqual(first[1].headers);
    expect(document.body.textContent).toContain('装载检查');
    expect(document.body.textContent).toContain('恢复后继续核对');
    expect(document.body.querySelector('a[href="/sensors/tasks?task=check_a"]')?.textContent).toContain('查看任务');
    expect(document.body.textContent).not.toContain('已完成');
    wrapper.unmount();
  });

  it('保留已有组织范围，提交时由服务端重新解析地址', async () => {
    const entry = {
      sid: 90,
      kind: 'suppress',
      track: 'by_src',
      reason: '组织夹具',
      expires_at: expires(),
      scope: { kind: 'organization', id: 'org_a', networks: { 办公: ['192.0.2.15/32'] } },
    };
    const draft = {
      revision: 4,
      policy: { author: 'admin_fixture', registered_at: expires(), entries: [entry] },
      compiled: '',
      domains: [
        {
          network_domain: '办公',
          range_count: 1,
          compiled: 'suppress gen_id 1, sig_id 90, track by_src, ip 192.0.2.15/32',
        },
      ],
    };
    request.mockResolvedValueOnce(draft).mockResolvedValueOnce({ ...draft, revision: 5 });
    const wrapper = mount(RuleExceptionsDialog, {
      props: { rulePackage },
      attachTo: document.body,
      global: { plugins: [registerAnt] },
    });
    await flushPromises();
    expect(document.body.textContent).toContain('组织 · org_a');
    expect(document.body.textContent).toContain('192.0.2.15/32');
    await click('编辑');
    await click('应用');
    await click('保存候选修订');
    expect(request.mock.lastCall?.[1].body.entries[0].scope).toEqual({ kind: 'organization', id: 'org_a' });
    wrapper.unmount();
  });
});
