import { flushPromises, mount } from '@vue/test-utils';
import { describe, expect, it, vi } from 'vitest';
import { Modal, Select } from 'ant-design-vue';
import GroupAssetGrants from '../platform/src/features/settings/GroupAssetGrants.vue';
import { registerAnt } from '../packages/shared/src/ant';

const { request } = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('../platform/src/session', () => ({ session: { api: { request } } }));
const path = '/governance/group-asset-grants';
describe('系统设置中的集团授权', () => {
  it('按明确期限签发，对同一修订撤销并显示最新状态', async () => {
    request.mockReset().mockResolvedValueOnce({ items: [] });
    const wrapper = mount(GroupAssetGrants, { attachTo: document.body, global: { plugins: [registerAnt] } });
    try {
      await flushPromises();
      expect(wrapper.text()).toContain('暂无集团授权');
      const help = wrapper.get('button[aria-label="集团授权的说明"]');
      expect(help.attributes('aria-expanded')).toBe('false');
      await help.trigger('click');
      await vi.waitFor(() =>
        expect(document.getElementById(help.attributes('aria-controls') ?? '')?.textContent).toContain(
          '到期前续期，旧报告保留原先的数量',
        ),
      );
      await help.trigger('keydown', { key: 'Escape' });
      await wrapper
        .findAll('button')
        .find(b => b.text() === '新增授权')!
        .trigger('click');
      const dialog = wrapper.getComponent(Modal);
      const inputs = [...document.querySelectorAll<HTMLInputElement>('.grant-form input')];
      expect(inputs).toHaveLength(2);
      inputs[0].value = 'group_hq';
      inputs[0].dispatchEvent(new Event('input', { bubbles: true }));
      const date = new Date();
      date.setFullYear(date.getFullYear() + 1);
      const local = date.getFullYear() + '-12-01T15:20';
      inputs[1].value = local;
      inputs[1].dispatchEvent(new Event('input', { bubbles: true }));
      await flushPromises();
      const row = {
        recipient_id: 'group_hq',
        name: '集团总部',
        state: 'active',
        revision: 1,
        expires_at: new Date(local).toISOString(),
      };
      request.mockResolvedValueOnce(row);
      dialog.vm.$emit('ok');
      await flushPromises();
      expect(request).toHaveBeenLastCalledWith(
        path,
        expect.objectContaining({
          method: 'POST',
          body: { recipient_id: 'group_hq', expected_revision: 0, action: 'grant', expires_at: row.expires_at },
        }),
      );
      expect(wrapper.text()).toContain('已生效');
      await wrapper
        .findAll('button')
        .find(b => b.text().replace(/\s/g, '') === '撤销')!
        .trigger('click');
      request.mockResolvedValueOnce({ ...row, state: 'revoked', revision: 2 });
      dialog.vm.$emit('ok');
      await flushPromises();
      expect(request).toHaveBeenLastCalledWith(
        path,
        expect.objectContaining({ body: { recipient_id: 'group_hq', expected_revision: 1, action: 'revoke' } }),
      );
      expect(wrapper.text()).toContain('已撤销');
    } finally {
      wrapper.unmount();
    }
  });
  it('读取失败时显示故障，重试后能区分已过期授权', async () => {
    request
      .mockReset()
      .mockRejectedValueOnce(new Error('暂时无法读取授权'))
      .mockResolvedValueOnce({
        items: [
          { recipient_id: 'group_hq', name: '总部', expires_at: '2026-01-01T00:00:00Z', revision: 1, state: 'expired' },
        ],
      });
    const wrapper = mount(GroupAssetGrants, { global: { plugins: [registerAnt] } });
    try {
      await flushPromises();
      expect(wrapper.text()).toContain('暂时无法读取授权');
      expect(wrapper.text()).not.toContain('暂无集团授权');
      await wrapper
        .findAll('button')
        .find(b => b.text().replace(/\s/g, '') === '刷新')!
        .trigger('click');
      await flushPromises();
      expect(wrapper.text()).toContain('已过期');
    } finally {
      wrapper.unmount();
    }
  });
  it.each([
    ['risk', '/governance/group-risk-grants'],
    ['impact', '/governance/group-asset-impact-grants'],
    ['operations', '/governance/group-operations-grants'],
  ])('共享指标 %s 列出起点并只撤销该项委托', async (metric, riskPath) => {
    const entry = {
      recipient_id: 'group_hq',
      name: '总部',
      state: 'active',
      revision: 2,
      expires_at: '2027-01-01T00:00:00Z',
      effective_from: '2026-12-08T00:00:00Z',
    };
    request.mockReset().mockImplementation(async (url: string, options: { method?: string }) => {
      if (url === path) return { items: [] };
      expect(url).toBe(riskPath);
      return options.method === 'POST' ? { ...entry, state: 'revoked', revision: 3 } : { items: [entry] };
    });
    const w = mount(GroupAssetGrants, { global: { plugins: [registerAnt] } });
    try {
      await flushPromises();
      expect(w.get('label[for="group-grant-metric"]').text()).toBe('共享指标');
      expect(w.get('#group-grant-metric').attributes('role')).toBe('combobox');
      w.getComponent(Select).vm.$emit('update:value', metric);
      await flushPromises();
      expect(w.text()).toContain('共享起点');
      expect(w.text()).toContain('总部');
      await w
        .findAll('button')
        .find(b => b.text().replace(/\s/g, '') === '撤销')!
        .trigger('click');
      w.getComponent(Modal).vm.$emit('ok');
      await flushPromises();
      expect(request).toHaveBeenLastCalledWith(
        riskPath,
        expect.objectContaining({
          method: 'POST',
          body: { recipient_id: 'group_hq', action: 'revoke', expected_revision: 2 },
        }),
      );
      expect(w.text()).toContain('已撤销');
      w.getComponent(Select).vm.$emit('update:value', 'assets');
      await flushPromises();
      expect(w.text()).toContain('暂无集团授权');
      expect(w.text()).not.toContain('共享起点');
    } finally {
      w.unmount();
    }
  });
});
