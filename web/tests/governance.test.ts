import { flushPromises, mount } from '@vue/test-utils';
import { Checkbox, Modal } from 'ant-design-vue';
import { createMemoryHistory, createRouter } from 'vue-router';
import type { ShallowRef } from 'vue';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { registerAnt } from '../packages/shared/src/ant';
import { platformScreens } from '../packages/shared/src/navigation';
import type { Principal } from '../packages/shared/src/types';
import { session } from '../platform/src/session';
import { allowedPlatformPage, navigationForRole, platformHome, screenMeta } from '../platform/src/navigation';
import RolesWorkspace from '../platform/src/features/governance/RolesWorkspace.vue';
import ServicesWorkspace from '../platform/src/features/governance/ServicesWorkspace.vue';
import AuditArchives from '../platform/src/features/operations/AuditArchives.vue';
import LoginView from '../platform/src/views/LoginView.vue';
import { click, principal } from './fixtures';

const { request, downloadAuditArchive, login } = vi.hoisted(() => ({
  request: vi.fn(),
  downloadAuditArchive: vi.fn(),
  login: vi.fn(),
}));
vi.mock('../platform/src/session', async () => {
  const { shallowRef } = await import('vue');
  return {
    session: {
      api: { request, downloadAuditArchive },
      current: shallowRef(null),
      pending: shallowRef(false),
      error: shallowRef(''),
      login,
    },
  };
});

const memberSession = session.current as ShallowRef<Principal | null>;
const auditor: Principal = {
  ...principal,
  role: 'viewer',
  governance_role: 'auditor',
  federated: true,
  access: { permissions: ['audits.read', 'reports.read'] },
};
const global = { plugins: [registerAnt] };

beforeEach(() => {
  memberSession.value = principal;
  request.mockReset();
  downloadAuditArchive.mockReset();
  login.mockReset();
});

async function setText(selector: string, value: string) {
  const input = document.querySelector<HTMLInputElement>(selector)!;
  expect(input).toBeTruthy();
  input.value = value;
  input.dispatchEvent(new Event('input', { bubbles: true }));
  await flushPromises();
}

describe('认证与授权', () => {
  it('审计员和资产组用户的导航及默认入口符合服务端授权', () => {
    const scoped: Principal = {
      ...auditor,
      governance_role: 'role_owned',
      access: { permissions: ['observations.read'], asset_group_id: 'assets_owned' },
    };
    const paths = (user: Principal) =>
      navigationForRole(false, false, false, user).flatMap(group => group.children.map(item => item.path));
    const allows = (user: Principal, path: string) => {
      const screen = platformScreens.find(item => item.path === path)!;
      return allowedPlatformPage(user, { path, query: {}, meta: screenMeta(screen) });
    };
    expect(paths(auditor).sort()).toEqual(['/reports/records', '/system/audit/operations']);
    expect(platformHome(auditor)).toBe('/system/audit/operations');
    expect(allows(auditor, '/system/operations/health')).toBe(false);
    expect(allows(auditor, '/reports/plans')).toBe(false);
    expect(paths(scoped).sort()).toEqual([
      '/alerts/list',
      '/alerts/search',
      '/inventory/list',
      '/overview/dashboard',
      '/traffic/events',
    ]);
    expect(platformHome(scoped)).toBe('/inventory/list');
    expect(allows(scoped, '/inventory/groups')).toBe(false);
    expect(allows(scoped, '/reports/records')).toBe(false);
    const reportReader = {
      ...scoped,
      access: { ...scoped.access!, permissions: ['observations.read', 'reports.read'] },
    };
    expect(allows(reportReader, '/reports/records')).toBe(true);
    expect(allows(reportReader, '/reports/plans')).toBe(false);
    expect(allows(scoped, '/traffic/applications')).toBe(false);
    const observer: Principal = { ...auditor, access: { permissions: ['observations.read'] } };
    expect(allows(observer, '/traffic/archives')).toBe(false);
    expect(allows(observer, '/inventory/membership')).toBe(true);
  });

  it('创建自定义角色时一次选中全部策略功能并提交一个权限值', async () => {
    const blank = { roles: [], members: [] };
    request.mockImplementation(async (_path, options) => (options?.method === 'POST' ? { id: 'role_owned' } : blank));
    const wrapper = mount(RolesWorkspace, { global, attachTo: document.body });
    try {
      await click('创建角色');
      await setText('#role-name', '策略值班员');
      const checkboxes = wrapper.getComponent(Checkbox.Group);
      expect(checkboxes.text().match(/使用全部策略功能/g)).toHaveLength(1);
      checkboxes.vm.$emit('update:value', ['policies.manage']);
      wrapper.getComponent(Modal).vm.$emit('ok');
      await vi.waitFor(() =>
        expect(request).toHaveBeenCalledWith(
          '/governance/roles',
          expect.objectContaining({
            method: 'POST',
            body: expect.objectContaining({
              name: '策略值班员',
              expected_revision: 0,
              permissions: ['policies.manage'],
              enabled: true,
            }),
          }),
        ),
      );
    } finally {
      wrapper.unmount();
    }
  });

  it('统一登录仅提交租户和站内回跳，入口仍可处理本地密码', async () => {
    request.mockImplementation(async (path: string) => {
      if (path === '/auth/oidc/status') return { enabled: true };
      throw new Error('统一身份暂不可用');
    });
    const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/login', component: LoginView }] });
    await router.push('/login?redirect=/system/audit/operations');
    const wrapper = mount(LoginView, { global: { plugins: [registerAnt, router] }, attachTo: document.body });
    try {
      await vi.waitFor(() => expect(wrapper.get('#oidc-tenant')).toBeTruthy());
      await wrapper.get('#oidc-tenant').setValue('team_lab');
      await wrapper
        .get('#oidc-tenant')
        .element.closest('form')!
        .dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await vi.waitFor(() => expect(wrapper.text()).toContain('统一身份暂不可用'));
      expect(request).toHaveBeenCalledWith(
        '/auth/oidc/start',
        expect.objectContaining({
          method: 'POST',
          body: { tenant_id: 'team_lab', return_to: '/system/audit/operations' },
        }),
      );
      expect(wrapper.find('input[autocomplete=current-password]').exists()).toBe(true);
    } finally {
      wrapper.unmount();
    }
  });

  it('轮换按修订提交，凭据只显示在单次回执，切换账号后清除', async () => {
    const service = {
      id: 'service_owned',
      name: '内部检索',
      kind: 'api',
      scopes: ['alerts.read'],
      revision: 7,
      expires_at: '2099-12-02T08:00:00Z',
    };
    const token = 'fixture-secret-only-in-receipt';
    request.mockImplementation(async (_path, options) =>
      options?.method === 'POST' ? { service: { ...service, revision: 8 }, token } : { items: [service] },
    );
    const wrapper = mount(ServicesWorkspace, { global, attachTo: document.body });
    try {
      await click('轮换');
      wrapper.getComponent(Modal).vm.$emit('ok');
      await vi.waitFor(() =>
        expect(document.querySelector<HTMLInputElement>('input[aria-label=新服务凭据]')?.value).toBe(token),
      );
      expect(request).toHaveBeenCalledWith(
        '/governance/services/service_owned',
        expect.objectContaining({
          method: 'POST',
          body: { action: 'rotate', expected_revision: 7, days: 30 },
        }),
      );
      memberSession.value = { ...principal, id: 'u_next' };
      await vi.waitFor(() => expect(document.querySelector('input[aria-label=新服务凭据]')).toBeNull());
      expect(wrapper.text()).not.toContain(token);
    } finally {
      wrapper.unmount();
    }
  });

  it('审计员可以下载归档，界面不提供生成或保全操作', async () => {
    memberSession.value = auditor;
    request.mockResolvedValue({
      available: true,
      next_cursor: '',
      items: [
        {
          id: 'audit_owned',
          category: 'operations',
          record_count: 8,
          created_at: '2026-12-02T05:00:00Z',
          expires_at: '2027-03-01T00:00:00Z',
          held: true,
          hold_revision: 1,
        },
      ],
    });
    downloadAuditArchive.mockRejectedValue(new Error('归档校验失败'));
    const wrapper = mount(AuditArchives, { global, attachTo: document.body });
    try {
      await click('下载');
      expect(downloadAuditArchive).toHaveBeenCalledWith('audit_owned', expect.any(AbortSignal));
      await vi.waitFor(() => expect(document.body.textContent).toContain('归档校验失败'));
      const buttons = Array.from(document.querySelectorAll('button')).map(button => button.textContent);
      expect(buttons).not.toContain('生成归档');
      expect(buttons).not.toContain('解除保全');
    } finally {
      wrapper.unmount();
    }
  });
});
