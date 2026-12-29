import { beforeAll, beforeEach, describe, it, expect, vi } from 'vitest';
import { mount, flushPromises } from '@vue/test-utils';
import { defineComponent, h } from 'vue';
import { createRouter, createMemoryHistory, RouterView } from 'vue-router';
import { Menu, Select } from 'ant-design-vue';
import { registerAnt } from '../packages/shared/src/ant';
import NavigationMenu from '../packages/shared/src/components/NavigationMenu.vue';
import WorkspaceTabs from '../packages/shared/src/components/WorkspaceTabs.vue';
import UnavailableView from '../platform/src/views/UnavailableView.vue';
import {
  navigationGroups,
  navigationWorkspaces,
  platformScreens,
  workspacePath,
} from '../packages/shared/src/navigation';
import { decisionAutomationSettings, navigationForRole, platformRoutes } from '../platform/src/navigation';
import { useWorkspaceView } from '../packages/shared/src/utils/useWorkspaceView';
const { request } = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('../platform/src/session', async () => {
  const { shallowRef } = await import('vue');
  return {
    session: {
      api: { request },
      current: shallowRef({
        id: 'admin_example',
        tenant_id: 'tenant_example',
        role: 'admin',
        csrf_token: 'csrf_example',
      }),
    },
  };
});
beforeEach(() =>
  request.mockReset().mockResolvedValue({
    items: [],
    next_cursor: '',
    available: false,
    execution_available: false,
    model_execution_available: false,
    enabled: false,
    tools: [],
  }),
);
const global = { plugins: [registerAnt] };
async function routerFor(path: string) {
  const router = createRouter({ history: createMemoryHistory(), routes: platformRoutes() });
  await router.push(path);
  await router.isReady();
  return router;
}

describe('业务导航与路由契约', () => {
  // 页签只显示导航清单登记过的视图。组件里写了页签却没有登记时，用户无法进入该功能。
  it('各工作区声明的页签都登记在导航清单中', () => {
    const files = import.meta.glob<string>('../platform/src/features/**/*Workspace.vue', {
      query: '?raw',
      import: 'default',
      eager: true,
    });
    const known = new Set(platformScreens.map(screen => screen.view));
    let checked = 0;
    for (const [file, source] of Object.entries(files)) {
      if (!/<WorkspaceTabs(?![^>]*\bnested\b)[^>]*:items="views"/.test(source)) continue;
      const declared = /const views = computed\(\(\) => \[([\s\S]*?)\n\]\);/.exec(source)?.[1] ?? '';
      for (const [, key] of declared.matchAll(/key: '([^']+)'/g)) {
        checked++;
        expect(known.has(key!), `${file} 的页签 ${key} 没有登记`).toBe(true);
      }
    }
    expect(checked).toBeGreaterThan(5);
  });

  beforeAll(async () => {
    // 先加载真实路由组件，避免模块冷编译耗时占用交互用例的期限。
    await Promise.all([
      import('../platform/src/views/RulesView.vue'),
      import('../platform/src/views/CorrelationView.vue'),
      ...Object.values(import.meta.glob('../platform/src/features/{rules,correlation}/*.vue')).map(load => load()),
    ]);
  });
  it('从检测规则入口可进入关联目录和回测，并能返回规则包，专属选择不泄漏到其他页面', async () => {
    const router = await routerFor('/detection/rules/packages?start=2026-10-19#scope');
    const wrapper = mount(RouterView, { global: { plugins: [registerAnt, router] } });
    async function tab(label: string, path: string) {
      let target;
      await vi.waitFor(() => {
        target = wrapper.findAll('[role=tab]').find(item => item.text() === label);
        expect(target, `工作区应提供 ${label} 入口`).toBeDefined();
      });
      await target!.trigger('click');
      await vi.waitFor(() => expect(router.currentRoute.value.path).toBe(path));
    }
    try {
      await tab('关联规则', '/detection/correlation/rules');
      expect(router.currentRoute.value.fullPath).toBe('/detection/correlation/rules?start=2026-10-19#scope');
      await router.replace({
        path: '/detection/correlation/backtest',
        query: { ...router.currentRoute.value.query, rule_id: 'corr_test', revision: '1' },
        hash: '#scope',
      });
      await tab('规则包', '/detection/rules/packages');
      expect(router.currentRoute.value.fullPath).toBe('/detection/rules/packages?start=2026-10-19#scope');
    } finally {
      wrapper.unmount();
    }
  });
  it.each([
    '/inventory/list',
    '/inventory/groups',
    '/inventory/networks',
    '/inventory/discovery',
    '/ai/assistant',
    '/ai/ai-ops',
    '/response/policies',
    '/response/evaluations',
    '/response/plugins',
    '/response/gateway-blocks',
    '/response/playbooks',
    '/response/playbook-runs',
    '/ai/mcp',
    '/reports/plans',
  ])('实际路由 %s 的页面标题与导航名称一致', async path => {
    const router = await routerFor(path),
      screen = platformScreens.find(item => item.path === path)!;
    const wrapper = mount(RouterView, { global: { plugins: [registerAnt, router] } });
    try {
      await flushPromises();
      expect(wrapper.get('h1').text()).toBe(screen.title);
    } finally {
      wrapper.unmount();
    }
  });
  it('十二个业务分组与四十三个原型工作区都有稳定入口，深层页面确实由父子路由匹配', async () => {
    expect(navigationGroups).toHaveLength(12);
    expect(navigationWorkspaces).toHaveLength(43);
    const router = await routerFor('/system/settings/users');
    expect(router.currentRoute.value.matched.map(record => record.path)).toEqual([
      '/system',
      '/system/settings',
      '/system/settings/users',
    ]);
    expect(router.currentRoute.value.meta).toMatchObject({ navGroup: 'system', navWorkspace: 'settings', admin: true });
    for (const screen of platformScreens) {
      const target = router.resolve(screen.path);
      expect(target.matched.at(-1)?.components?.default).toBeTruthy();
      expect(target.meta.title).toBe(screen.title);
      expect(target.meta.workspaceView).toBe(screen.view);
    }
    for (const workspace of navigationWorkspaces)
      expect(router.resolve(workspacePath(workspace)).matched.length).toBeGreaterThan(0);
    for (const path of ['/system', '/system/settings', '/detection', '/detection/rules']) {
      await router.push(path);
      expect(router.currentRoute.value.matched.at(-1)?.components?.default).toBeTruthy();
    }
  });
  it.each([
    ['/overview', '/overview/dashboard'],
    ['/alerts', '/alerts/list'],
    ['/incidents', '/incidents/investigation'],
    ['/inventory', '/inventory/list'],
    ['/traffic', '/traffic/events'],
    ['/traffic/capture', '/traffic/capture/quality'],
    ['/detection', '/detection/rules/packages'],
    ['/detection/rules', '/detection/rules/packages'],
    ['/detection/correlation', '/detection/correlation/rules'],
    ['/response', '/response/policies'],
    ['/notifications', '/notifications/channels'],
    ['/ai', '/ai/models'],
    ['/reports', '/reports/records'],
    ['/sensors', '/sensors/list'],
    ['/system', '/system/settings'],
    ['/system/operations', '/system/operations/health'],
    ['/system/governance', '/system/governance/retention'],
    ['/system/audit', '/system/audit/operations'],
    ['/system/identity', '/system/identity/authentication'],
    ['/system/settings/versions', '/system/settings/versions/platform'],
    ['/system/data-sources', '/system/data-sources/sources'],
  ])('目录父级 %s 进入默认页面 %s，并保留检索窗口及定位标记', async (input, expected) => {
    const router = await routerFor(input + '?start=2026-10-19T00:00:00Z&end=2026-10-20T00:00:00Z#evidence');
    expect(router.currentRoute.value.fullPath).toBe(
      expected + '?start=2026-10-19T00:00:00Z&end=2026-10-20T00:00:00Z#evidence',
    );
  });
  it('两个角色的侧栏只包含可访问的工程工作区，并进入各自的首个可用视图', () => {
    const viewer = navigationForRole(false);
    const admin = navigationForRole(true);
    expect(admin.flatMap(group => group.children)).toHaveLength(35);
    expect(admin.find(group => group.key === 'sensors')?.children.map(item => item.label)).toEqual(['探针管理']);
    expect(admin.flatMap(group => group.children)).toContainEqual({
      key: 'pipeline-latency',
      label: '处理性能',
      path: '/traffic/pipeline-latency',
    });
    for (const [groups, screens] of [
      [viewer, platformScreens.filter(screen => !screen.admin)],
      [admin, platformScreens],
    ] as const) {
      const items = groups.flatMap(group => group.children);
      expect(new Set(items.map(item => item.key))).toEqual(new Set(screens.map(screen => screen.workspace)));
      for (const item of items) expect(item.path).toBe(screens.find(screen => screen.workspace === item.key)?.path);
    }
    expect(admin.find(group => group.key === 'system')?.children.map(item => item.label)).toContain('平台运维');
    expect(admin.flatMap(group => group.children).find(item => item.key === 'intelligence')?.path).toBe(
      '/detection/intelligence/sources',
    );
    expect(viewer.flatMap(group => group.children).some(item => item.key === 'intelligence')).toBe(false);
    expect(viewer.flatMap(group => group.children)).toContainEqual({
      key: 'applications',
      label: '应用与行为',
      path: '/traffic/applications',
    });
  });
  it('决策策略授权开放策略、编排和自动处置设置入口', () => {
    const ordinary = new Set(navigationForRole(false).flatMap(group => group.children.map(item => item.key)));
    const delegated = navigationForRole(false, true)
      .flatMap(group => group.children)
      .filter(item => !ordinary.has(item.key));
    expect(delegated.map(item => item.path).sort()).toEqual([
      '/ai/ai-ops',
      '/response/playbooks',
      '/response/policies',
    ]);
    const router = createRouter({ history: createMemoryHistory(), routes: platformRoutes() });
    for (const path of ['/response/playbooks', '/response/playbook-runs']) {
      expect(router.resolve(path).meta).toMatchObject({ admin: true, decisionPolicy: true });
    }
    expect(router.resolve('/response/gateway-blocks').meta).toMatchObject({
      admin: true,
      decisionPolicy: false,
    });
    expect(decisionAutomationSettings({ path: '/system/settings', query: { section: 'automation' } })).toBe(true);
    expect(
      decisionAutomationSettings({ path: '/system/settings', query: { section: ['automation', 'emergency'] } }),
    ).toBe(false);
    expect(decisionAutomationSettings({ path: '/system/settings/users', query: { section: 'automation' } })).toBe(
      false,
    );
  });
  it('事件调查授权开放调查和响应效能入口，同时保留系统设置的管理员边界', () => {
    const ordinary = new Set(navigationForRole(false).flatMap(group => group.children.map(item => item.key)));
    const granted = navigationForRole(false, false, true)
      .flatMap(group => group.children)
      .filter(item => !ordinary.has(item.key));
    expect(granted.map(item => item.path).sort()).toEqual(['/incidents/investigation', '/overview/response-metrics']);
    const router = createRouter({ history: createMemoryHistory(), routes: platformRoutes() });
    expect(router.resolve('/incidents/investigation').meta).toMatchObject({ admin: true, incidentAccess: true });
    expect(router.resolve('/overview/response-metrics').meta).toMatchObject({ admin: true, incidentAccess: true });
    expect(router.resolve('/system/settings?section=incident-workflow').meta).toMatchObject({
      admin: true,
      incidentAccess: false,
    });
  });
  it('页签沿规范路径切换，保留业务条件并支持返回；没有规范路径的视图不改变地址', async () => {
    const router = await routerFor('/system/audit/operations?start=2026-10-19#detail');
    const Probe = defineComponent({
      setup() {
        const { view, change } = useWorkspaceView(['health', 'operations', 'logins', 'missing']);
        return { view, change };
      },
      template:
        '<button id="missing" @click="change(\'missing\')">{{view}}</button><button id="logins" @click="change(\'logins\')">登录日志</button>',
    });
    const wrapper = mount(Probe, { global: { plugins: [router] } });
    expect(wrapper.get('#missing').text()).toBe('operations');
    await wrapper.get('#missing').trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.fullPath).toBe('/system/audit/operations?start=2026-10-19#detail');
    await wrapper.get('#logins').trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.fullPath).toBe('/system/audit/logins?start=2026-10-19#detail');
    router.back();
    await vi.waitFor(() => expect(router.currentRoute.value.path).toBe('/system/audit/operations'));
    wrapper.unmount();
  });
  it('模型页不再混入决策与 MCP，原生发布模式页签保持可操作', async () => {
    const router = await routerFor('/ai/models');
    const wrapper = mount(WorkspaceTabs, {
      props: {
        active: 'providers',
        label: '功能',
        items: [
          { key: 'providers', label: '模型配置' },
          { key: 'policies', label: '决策策略' },
          { key: 'mcp', label: 'MCP 服务' },
        ],
      },
      global: { plugins: [registerAnt, router] },
    });
    expect(wrapper.find('nav').exists()).toBe(false);
    await router.push('/detection/rules/sync');
    await wrapper.setProps({
      active: 'plans',
      items: [
        { key: 'plans', label: '单探针计划' },
        { key: 'rollouts', label: '分批发布' },
      ],
    });
    expect(wrapper.text()).toContain('分批发布');
    wrapper.unmount();
  });
  it('展开祖先分组、切换与折叠不会丢失当前选中工作区', async () => {
    const items = [
      { key: 'group:system', label: '系统管理', children: [{ key: 'workspace:settings', label: '系统设置' }] },
      { key: 'other', label: '其他', icon: () => h('span') },
    ];
    const wrapper = mount(NavigationMenu, { props: { items, current: 'workspace:settings' }, global });
    expect(wrapper.getComponent(Menu).props('openKeys')).toEqual(['group:system']);
    await wrapper.setProps({ collapsed: true });
    expect(wrapper.getComponent(Menu).props('openKeys')).toEqual([]);
    await wrapper.setProps({ collapsed: false });
    expect(wrapper.getComponent(Menu).props('selectedKeys')).toEqual(['workspace:settings']);
    wrapper.getComponent(Menu).vm.$emit('click', { key: 'workspace:settings' });
    expect(wrapper.emitted('navigate')).toEqual([['workspace:settings']]);
    await wrapper.setProps({ current: 'missing' });
    expect(wrapper.getComponent(Menu).props('openKeys')).toEqual([]);
    wrapper.unmount();
  });
  it('系统设置从分类进入真实用户管理及功能目录，隐藏尚未交付的设置分类', async () => {
    const otherSettings = request.getMockImplementation();
    request.mockImplementation((path, options) =>
      String(path).startsWith('/decision-automation/emergency?')
        ? Promise.resolve({ emergency: null, items: [], next_cursor: '' })
        : otherSettings?.(path, options),
    );
    const router = await routerFor('/system/settings');
    const wrapper = mount(RouterView, { global: { plugins: [registerAnt, router] } });
    await flushPromises();
    const categories = wrapper.get('nav[aria-label="设置分类"]');
    expect(categories.findAll('a').map(link => link.text())).toEqual([
      '用户管理',
      '版本管理',
      '自动处置',
      '应急控制',
      '事件调查',
      '连接阻断',
      '全流量存储',
      '探针健康',
      '流量计量',
      '集团授权',
      '功能目录',
    ]);
    expect(categories.get('[aria-current="page"]').text()).toBe('用户管理');
    expect(wrapper.get('section[aria-label="用户管理"] h2').text()).toBe('用户管理');
    expect(request.mock.calls.some(([path]) => String(path).startsWith('/users?'))).toBe(true);
    await categories.get('a[href="/system/settings?section=emergency"]').trigger('click');
    await vi.waitFor(() => expect(wrapper.get('section h2').text()).toBe('应急控制'));
    expect(categories.get('[aria-current="page"]').text()).toBe('应急控制');
    expect(request).toHaveBeenCalledWith(
      expect.stringMatching(/^\/decision-automation\/emergency\?limit=\d+$/),
      expect.anything(),
    );
    await categories.get('a[href="/system/settings?section=metering-domains"]').trigger('click');
    await vi.waitFor(() => expect(wrapper.get('section h2').text()).toBe('计量域'));
    expect(request).toHaveBeenCalledWith('/traffic/metering-domains', expect.anything());
    await categories.get('a[href="/system/settings?section=features"]').trigger('click');
    await vi.waitFor(() => expect(wrapper.get('section[aria-label="功能目录"] h2').text()).toBe('功能目录'));
    expect(wrapper.findAll('.ant-table-wrapper')).toHaveLength(1);
    expect(wrapper.text()).toContain('当前版本未提供');
    const disabled = wrapper.findAll('button').filter(button => button.attributes('disabled') !== undefined);
    expect(disabled.length).toBeGreaterThan(0);
    await wrapper.get('input').setValue('不存在的设置');
    expect(wrapper.text()).toContain('没有匹配的功能');
    await wrapper.get('input').setValue('');
    wrapper.getComponent(Select).vm.$emit('update:value', 'all');
    await flushPromises();
    expect(wrapper.text()).toContain('检测规则');
    const rows = wrapper.findAll('tr[data-row-key]');
    expect(rows).toHaveLength(42);
    const unavailable = rows.filter(row => row.text().includes('当前版本未提供'));
    expect(unavailable).toHaveLength(8);
    expect(unavailable.every(row => row.get('button').attributes('disabled') !== undefined)).toBe(true);
    expect(rows.find(row => row.attributes('data-row-key') === 'ai-ops')?.text()).not.toContain('当前版本未提供');
    expect(rows.find(row => row.attributes('data-row-key') === 'playbooks')?.text()).not.toContain('当前版本未提供');
    expect(rows.find(row => row.attributes('data-row-key') === 'response-metrics')?.text()).not.toContain(
      '当前版本未提供',
    );
    expect(rows.find(row => row.attributes('data-row-key') === 'intelligence')?.text()).toContain('威胁情报');
    expect(rows.find(row => row.attributes('data-row-key') === 'intelligence')?.text()).not.toContain('当前版本未提供');
    const identity = rows.find(row => row.attributes('data-row-key') === 'users')!;
    expect(identity.text()).toContain('认证与授权');
    expect(identity.get('button').attributes('disabled')).toBeUndefined();
    await categories.get('a[href="/system/settings/users"]').trigger('click');
    await vi.waitFor(() => expect(router.currentRoute.value.path).toBe('/system/settings/users'));
    await vi.waitFor(() => expect(wrapper.get('section[aria-label="用户管理"] h2').text()).toBe('用户管理'));
    wrapper.unmount();
  });
  it('尚未提供的目录清楚说明范围，系统设置与总览返回目标有效', async () => {
    const router = await routerFor('/system/tenants');
    const wrapper = mount(UnavailableView, { global: { plugins: [registerAnt, router] } });
    expect(wrapper.get('h1').text()).toBe('租户管理');
    expect(wrapper.text()).toContain('当前版本未提供此功能');
    async function follow(label: string, path: string) {
      let stop = () => {};
      const arrived = new Promise<void>(resolve => {
        stop = router.afterEach(to => {
          if (to.path === path) resolve();
        });
      });
      try {
        await wrapper
          .findAll('button')
          .find(button => button.text() === label)!
          .trigger('click');
        await arrived;
        expect(router.currentRoute.value.path).toBe(path);
      } finally {
        stop();
      }
    }
    try {
      await follow('查看系统设置', '/system/settings');
      await follow('返回态势总览', '/overview/dashboard');
    } finally {
      wrapper.unmount();
    }
  });
  it('AI 值守的规范地址加载处置台并链接自动处置设置', async () => {
    const router = await routerFor('/ai/ai-ops');
    const wrapper = mount(RouterView, { global: { plugins: [registerAnt, router] } });
    try {
      await flushPromises();
      expect(router.currentRoute.value.meta.admin).toBe(true);
      expect(wrapper.get('h1').text()).toBe('AI 值守');
      expect(wrapper.get('a[href="/system/settings?section=automation"]').text()).toBe('自动处置设置');
    } finally {
      wrapper.unmount();
    }
  });
});
