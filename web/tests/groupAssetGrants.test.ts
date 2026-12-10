import { flushPromises, mount } from '@vue/test-utils';
import { describe, expect, it, vi } from 'vitest';
import { Modal } from 'ant-design-vue';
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
});
