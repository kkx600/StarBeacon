import { afterEach, beforeEach, describe, expect, it, vi, beforeAll } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { h, nextTick, type App as VueApp, type ShallowRef } from 'vue';
import { Menu } from 'ant-design-vue';
import { registerAnt } from '../packages/shared/src/ant';
import { palette, appTheme, applyPalette } from '../packages/shared/src/theme';
import { formatBytes, formatBitRate, formatQuantity, compareQuantity } from '../packages/shared/src/utils/format';
import { safeReturnPath } from '../packages/shared/src/utils/history';
import { formatTime, formatPercent, formatHealthErrors, type Principal } from '../packages/shared/src/types';
import AppShell from '../packages/shared/src/components/AppShell.vue';
import { principal, click, chooseAccountAction } from './fixtures';
const { request, restore, login, logout } = vi.hoisted(() => ({
  request: vi.fn(),
  restore: vi.fn(),
  login: vi.fn(),
  logout: vi.fn(),
}));
vi.mock('../platform/src/session', async () => ({
  session: {
    api: { request },
    current: (await import('vue')).shallowRef(null),
    pending: (await import('vue')).shallowRef(false),
    error: (await import('vue')).shallowRef(''),
    restore,
    login,
    logout,
  },
}));
vi.mock('../collector/src/session', async () => ({
  session: {
    api: { request },
    current: (await import('vue')).shallowRef(null),
    pending: (await import('vue')).shallowRef(false),
    error: (await import('vue')).shallowRef(''),
    restore,
    login,
    logout,
  },
}));
const idleWork = { waiting: 0, running: 0, succeeded: 0, failed: 0, uncertain: 0, oldest_waiting_at: null };
type EntryHost = HTMLDivElement & { __vue_app__?: VueApp };
let disposeEntry: (() => Promise<void>) | undefined;

async function mountBrowserEntry(signal: AbortSignal, load: () => Promise<unknown>) {
  signal.throwIfAborted();
  const host: EntryHost = document.createElement('div');
  host.id = 'app';
  document.body.append(host);
  const ready = load();
  // 真实入口直接调用 createApp。即使用例在导入期间超时，也要等它挂载后卸载。
  disposeEntry = async () => {
    try {
      await ready;
    } finally {
      host.__vue_app__?.unmount();
    }
  };
  await ready;
  await flushPromises();
  signal.throwIfAborted();
  return host;
}

afterEach(async () => {
  const dispose = disposeEntry;
  disposeEntry = undefined;
  await dispose?.();
});
beforeEach(() => {
  request.mockReset();
  restore.mockReset();
  restore.mockResolvedValue(undefined);
  login.mockReset();
  login.mockResolvedValue(false);
  logout.mockReset();
  logout.mockResolvedValue(undefined);
  request.mockImplementation(async (path: string) => {
    if (path === '/platform/business-health')
      return { enabled_models: 0, models: idleWork, notifications: idleWork, connector_ready: 0, connector_issue: 0 };
    return path === '/alerts/search'
      ? { items: [], total: 0, page: 1, page_size: 20 }
      : path === '/health'
        ? { errors: [], cpu_percent: null, memory_percent: null, disk_percent: null, wal_pending: 0 }
        : path === '/capture-config'
          ? { interfaces: [], status: 'not_applied' }
          : path === '/platform/health'
            ? { services: {}, runtime: { errors: [], heap_bytes: '0', goroutines: 1 } }
            : { items: [], next_cursor: '', available: true };
  });
  window.history.replaceState({}, '', '/login');
});

describe('显示和安全回跳', () => {
  it('整数字符串、不同数量级和缺测采用有界格式且排序保留精度', () => {
    for (const value of [null, undefined, '', -1, -1n, NaN, Infinity, 'invalid'])
      expect(formatBytes(value)).toBe('无数据');
    expect(formatBytes('18446744073709551615')).toBe('18.45 EB');
    expect(formatBytes(1024, true)).toBe('1 KiB');
    expect(formatBytes('999999')).toBe('1 MB');
    expect(formatBytes(999999)).toBe('1 MB');
    expect(formatBytes(0n)).toBe('0 B');
    expect(formatBytes(10n ** 40n)).toContain('>1000000');
    expect(formatBitRate(10 ** 35)).toContain('>1000000');
    expect(formatBitRate(1000000)).toBe('1 Mbit/s');
    expect(formatQuantity(null)).toBe('未提供');
    expect(formatQuantity(1000)).toBe('1 KB');
    expect(formatQuantity(1024n)).toBe('1.02 KB');
    expect(formatQuantity(' 1200000 ')).toBe('1.2 MB');
    expect(formatQuantity('unknown')).toBe('unknown');
    expect(formatQuantity('1.5 KiB')).toBe('1.5 KiB');
    expect(formatQuantity('2 Mbit/s')).toBe('2 Mbit/s');
    expect(formatQuantity('9 B')).toBe('9 B');
    expect(compareQuantity('18446744073709551615', '18446744073709551614')).toBe(1);
    expect(compareQuantity('1 KiB', '1.024 KB')).toBe(0);
    expect(compareQuantity('1 Mbit/s', '2 Mbit/s')).toBe(-1);
    expect(compareQuantity(null, undefined)).toBe(0);
    expect(compareQuantity('a2', 'a10')).toBeLessThan(0);
    expect(compareQuantity('1 B', '1 bit/s')).not.toBeNaN();
    expect(formatTime(null)).toBe('无数据');
    expect(formatPercent(null)).toBe('无数据');
    expect(formatPercent(10)).toBe('10.0%');
    expect(formatHealthErrors([])).toBe('无已报告异常');
    expect(formatHealthErrors(['cpu_unavailable', 'future'])).toContain('未识别的观测异常');
    expect(formatHealthErrors(['task_history_cleanup_unavailable'])).toBe(
      '任务历史清理未完成，请核对本地存储；原记录继续保留',
    );
  });
  it('回跳拒绝外部、控制字符、编码绕过和登录循环，保留站内查询与定位', () => {
    for (const value of [
      null,
      [],
      42,
      'https://example.test',
      '//evil.test',
      '/\\evil',
      '/%5cevil',
      '/%00bad',
      '/%2f%2fevil',
      '/%GG',
      '/login',
      '/login/other',
    ])
      expect(safeReturnPath(value, '/sensors/list')).toBe('/sensors/list');
    expect(safeReturnPath('/alerts/list?severity=high#detail', '/sensors/list')).toBe(
      '/alerts/list?severity=high#detail',
    );
  });
  it('浅色配色覆盖根节点与弹窗，背景与边界保持正式主题值', () => {
    applyPalette();
    expect(document.documentElement.style.getPropertyValue('--workspace')).toBe('#eef2f8');
    expect(document.documentElement.style.getPropertyValue('--syntax-variable')).toBe(palette.syntaxVariable);
    expect(appTheme.token.colorBgContainer).toBe('#ffffff');
    expect(appTheme.components.Table.colorFillAlter).toBe('#f2f6fc');
  });
});

describe('导航壳层', () => {
  it('桌面折叠、导航和退出均可操作', async () => {
    const wrapper = mount(AppShell, {
      props: {
        title: '采集器管理',
        username: 'admin',
        current: '/network',
        items: [{ key: '/network', label: '网络与采集', icon: () => h('span', 'N') }],
      },
      slots: { default: '工作区内容' },
      global: { plugins: [registerAnt] },
      attachTo: document.body,
    });
    expect(wrapper.text()).toContain('工作区内容');
    await wrapper.get('[aria-label=收起导航]').trigger('click');
    expect(wrapper.find('[aria-label=展开导航]').exists()).toBe(true);
    await wrapper.get('[aria-label=展开导航]').trigger('click');
    await chooseAccountAction('退出登录');
    expect(wrapper.emitted('logout')).toHaveLength(1);
    wrapper.getComponent(Menu).vm.$emit('click', { key: '/network' });
    await flushPromises();
    expect(wrapper.emitted('navigate')).toEqual([['/network']]);
  });

  it('窗口变窄时收起侧栏，手动展开后选择页面或点击空白处即收回', async () => {
    let resized = (_event: { matches: boolean }) => {};
    const original = window.matchMedia;
    window.matchMedia = query =>
      ({
        ...original(query),
        addEventListener: (_name: string, listener: typeof resized) => (resized = listener),
      }) as unknown as MediaQueryList;
    const wrapper = mount(AppShell, {
      props: {
        title: '态势感知系统',
        username: 'admin',
        current: '/child',
        items: [{ key: 'group', label: '分组', children: [{ key: '/child', label: '页面' }] }],
      },
      global: { plugins: [registerAnt] },
      attachTo: document.body,
    });
    expect(wrapper.find('[aria-label=收起导航]').exists()).toBe(true);
    resized({ matches: true });
    await flushPromises();
    expect(wrapper.find('.shell-scrim').exists()).toBe(false);
    await wrapper.get('[aria-label=展开导航]').trigger('click');
    await flushPromises();
    expect(wrapper.get('.main-menu').text()).toContain('页面');
    await wrapper.get('.shell-scrim').trigger('click');
    expect(wrapper.find('[aria-label=展开导航]').exists()).toBe(true);
    await wrapper.get('[aria-label=展开导航]').trigger('click');
    wrapper.getComponent(Menu).vm.$emit('click', { key: '/child' });
    await flushPromises();
    expect(wrapper.emitted('navigate')).toEqual([['/child']]);
    expect(wrapper.find('[aria-label=展开导航]').exists()).toBe(true);
    resized({ matches: false });
    await flushPromises();
    expect(wrapper.find('[aria-label=收起导航]').exists()).toBe(true);
    window.matchMedia = original;
  });

  it('保留五个工作区及各自最后访问的页面，并显示入口专用插槽', async () => {
    const workspace = (id: number, subpage = '/list') => ({
      key: String(id),
      label: `工作区 ${id}`,
      path: `/${id}${subpage}`,
    });
    const wrapper = mount(AppShell, {
      props: {
        title: '态势感知系统',
        username: '安全运营管理员',
        current: '1',
        items: [],
        activeWorkspace: workspace(1),
        initialWorkspaces: [workspace(0)],
        showAssistant: true,
      },
      slots: {
        'header-before-actions': '<button>原型状态</button>',
        'workspace-actions': '<button>页面目录</button>',
        footer: '合成数据仅用于界面评审',
      },
      global: { plugins: [registerAnt] },
      attachTo: document.body,
    });
    expect(wrapper.get('.workspace-tabs [aria-current="page"]').text()).toBe('工作区 1');
    expect(wrapper.get('.topbar-actions').text()).toContain('原型状态');
    expect(wrapper.get('.app-footer').text()).toBe('合成数据仅用于界面评审');
    for (const id of [2, 3, 2, 4, 5, 6]) await wrapper.setProps({ activeWorkspace: workspace(id, '/details') });
    const tabs = wrapper.get('.workspace-tabs');
    expect(tabs.findAll('button').map(button => button.text())).toEqual([
      '工作区 2',
      '工作区 3',
      '工作区 4',
      '工作区 5',
      '工作区 6',
      '页面目录',
    ]);
    expect(tabs.get('[aria-current="page"]').text()).toBe('工作区 6');
    await tabs.get('button').trigger('click');
    expect(wrapper.emitted('navigate')).toEqual([['/2/details']]);
    await wrapper.get('.copilot-entry').trigger('click');
    expect(wrapper.emitted('assistant')).toHaveLength(1);
  });
});

describe('应用入口、路由和登录', () => {
  // 页面按需加载。首次编译全部页面的耗时取决于主机负载，放在准备阶段，不计入各用例的时限。
  beforeAll(async () => {
    const { router } = await import('../platform/src/router');
    await import('../platform/src/App.vue');
    await Promise.all(
      router
        .getRoutes()
        .flatMap(route =>
          Object.values(route.components ?? {}).map(component =>
            typeof component === 'function' ? (component as () => Promise<unknown>)() : undefined,
          ),
        ),
    );
  });
  it('平台实际路由拒绝未登录和越权访问，并保留站内回跳地址', async () => {
    const { session } = await import('../platform/src/session'),
      user = session.current as ShallowRef<Principal | null>,
      { router } = await import('../platform/src/router');
    user.value = null;
    await router.push('/sensors/tasks?task=task_1');
    expect(router.currentRoute.value.path).toBe('/login');
    expect(router.currentRoute.value.query.redirect).toBe('/sensors/tasks?task=task_1');
    restore.mockRejectedValueOnce(new Error('session unavailable'));
    await router.push('/alerts/list');
    expect(router.currentRoute.value.path).toBe('/login');
    user.value = { ...principal, role: 'viewer' };
    await router.push('/system/operations/health');
    expect(router.currentRoute.value.path).toBe('/sensors/list');
  });
  it.each([
    ['/alerts/list', '告警列表'],
    ['/traffic/events', '协议流量'],
    ['/detection/rules/packages', '规则包'],
    ['/inventory/list', '资产列表'],
    ['/system/operations/health', '平台运行状态'],
    ['/overview/dashboard', '态势总览'],
    ['/overview/screen', '态势大屏'],
    ['/notifications/channels', '通知渠道'],
    ['/notifications/raw-archives', '原始日志归档'],
    ['/system/settings/versions/platform', '平台升级'],
    ['/system/settings/versions/rules', '规则升级'],
    ['/ai/models', '模型配置'],
    ['/ai/assistant', '智能助手'],
    ['/reports/records', '报告记录'],
    ['/system/governance/retention', '数据留存'],
    ['/incidents/investigation', '事件调查'],
    ['/system/settings/users', '用户管理'],
    ['/unknown', '页面不存在'],
  ])('平台地址 %s 可直接打开并展示 %s', async (path, title) => {
    const { session } = await import('../platform/src/session'),
      { router } = await import('../platform/src/router'),
      { default: App } = await import('../platform/src/App.vue');
    const user = session.current as ShallowRef<Principal | null>;
    user.value = principal;
    await router.push(path);
    const wrapper = mount(App, { global: { plugins: [registerAnt, router] }, attachTo: document.body });
    await flushPromises();
    expect(wrapper.text()).toContain(title);
    wrapper.unmount();
  });
  it('平台登录拒绝外部回跳，失效会话和退出结果驱动导航', async () => {
    const { session } = await import('../platform/src/session'),
      user = session.current as ShallowRef<Principal | null>,
      { router } = await import('../platform/src/router'),
      { default: App } = await import('../platform/src/App.vue');
    user.value = null;
    await router.push('/login?redirect=https://evil.test');
    const wrapper = mount(App, { global: { plugins: [registerAnt, router] }, attachTo: document.body });
    await flushPromises();
    const form = wrapper.findComponent({ name: 'LoginForm' });
    form.vm.$emit('submit', 'admin', 'password');
    await flushPromises();
    expect(router.currentRoute.value.path).toBe('/login');
    login.mockImplementationOnce(async () => {
      user.value = principal;
      return true;
    });
    form.vm.$emit('submit', 'admin', 'password');
    await flushPromises();
    expect(router.currentRoute.value.path).toBe('/sensors/list');
    user.value = null;
    await flushPromises();
    expect(router.currentRoute.value.path).toBe('/login');
    user.value = principal;
    await router.push('/sensors');
    await flushPromises();
    logout.mockRejectedValueOnce(new Error('退出受阻'));
    await chooseAccountAction('退出登录');
    expect(router.currentRoute.value.path).toBe('/sensors/list');
    await chooseAccountAction('退出登录');
    expect(router.currentRoute.value.path).toBe('/login');
    wrapper.unmount();
  });
  it('平台浏览器入口挂载登录页并可卸载应用', async ({ signal }) => {
    const { session } = await import('../platform/src/session'),
      { router } = await import('../platform/src/router');
    const user = session.current as ShallowRef<Principal | null>;
    user.value = null;
    await router.push('/login');
    const host = await mountBrowserEntry(signal, () => import('../platform/src/main'));
    expect(host.textContent).toContain('使用管理员分配的账号登录');
    expect(host.__vue_app__).toBeDefined();
    host.__vue_app__!.unmount();
    expect(host.childElementCount).toBe(0);
  });
  it('当前管理员权限撤回后，离开系统设置并清除管理员导航', async () => {
    const { session } = await import('../platform/src/session'),
      { router } = await import('../platform/src/router'),
      { default: App } = await import('../platform/src/App.vue');
    const user = session.current as ShallowRef<Principal | null>;
    user.value = principal;
    for (const oldPath of ['/system/accounts', '/system/accounts/users']) {
      await router.push(oldPath + '?source=bookmark#users');
      expect(router.currentRoute.value.fullPath).toBe('/system/settings/users?source=bookmark#users');
    }
    const wrapper = mount(App, { global: { plugins: [registerAnt, router] }, attachTo: document.body });
    await flushPromises();
    expect(wrapper.get('h1').text()).toBe('系统设置');
    user.value = { ...principal, role: 'viewer' };
    await vi.waitFor(() => expect(router.currentRoute.value.path).toBe('/sensors/list'));
    expect(wrapper.find('nav[aria-label="设置分类"]').exists()).toBe(false);
    for (const adminPath of [
      '/system/settings',
      '/system/settings/users',
      '/system/settings?section=features',
      '/system/accounts/users',
    ]) {
      await router.push(adminPath);
      expect(router.currentRoute.value.path).toBe('/sensors/list');
    }
    wrapper.unmount();
  });
  it('单工作区保持直接导航，顶栏依次保留访问过的工作区', async () => {
    const { session } = await import('../platform/src/session'),
      { router } = await import('../platform/src/router'),
      { default: App } = await import('../platform/src/App.vue');
    const user = session.current as ShallowRef<Principal | null>;
    user.value = principal;
    await router.push('/overview/dashboard');
    const wrapper = mount(App, { global: { plugins: [registerAnt, router] }, attachTo: document.body });
    await flushPromises();
    const direct = wrapper.findAll('.ant-layout-sider .ant-menu-root > .ant-menu-item').map(item => item.text());
    expect(direct).toEqual(['事件调查', '通知管理', '安全报告', '探针管理']);
    expect(wrapper.get('.ant-layout-sider .ant-menu-root').text()).toContain('AI 值守');
    const visited = () => wrapper.findAll('.app-header .workspace-tabs button').map(item => item.text());
    expect(visited()).toEqual(['态势总览']);
    await router.push('/reports/records');
    await flushPromises();
    expect(visited()).toEqual(['态势总览', '安全报告']);
    // 有功能页签时，页头停靠在页签行，标题只有一处。
    expect(wrapper.get('.view-tabs-dock h1').text()).toBe('报告记录');
    expect(wrapper.findAll('h1')).toHaveLength(1);
    // 旧的版本发布地址进入系统设置中的规则升级。
    await router.push('/sensors/releases');
    await flushPromises();
    expect(router.currentRoute.value.path).toBe('/system/settings/versions/rules');
    expect(visited()).toEqual(['态势总览', '安全报告', '系统设置']);
    expect(wrapper.get('.app-header [aria-current="page"]').text()).toBe('系统设置');
    expect(wrapper.find('.view-tabs-dock').exists()).toBe(false);
    expect(wrapper.get('h1').text()).toBe('系统设置');
    wrapper.unmount();
  });
  it('采集器实际路由保护本地管理，默认状态及登录回跳进入规范页面', async ({ signal, onTestFinished }) => {
    const { session } = await import('../collector/src/session'),
      user = session.current as ShallowRef<Principal | null>,
      { router } = await import('../collector/src/router');
    user.value = null;
    await router.push('/network/capture');
    expect(router.currentRoute.value.path).toBe('/login');
    expect(router.currentRoute.value.query.redirect).toBe('/network/capture');
    restore.mockRejectedValueOnce(new Error('session unavailable'));
    await router.push('/rules/tasks');
    expect(router.currentRoute.value.path).toBe('/login');
    user.value = principal;
    await router.push('/');
    expect(router.currentRoute.value.path).toBe('/overview/status');
    const { default: App } = await import('../collector/src/App.vue');
    const wrapper = mount(App, { global: { plugins: [registerAnt, router] }, attachTo: document.body });
    await flushPromises();
    expect(wrapper.get('h1').text()).toBe('运行状态');
    await router.push('/unknown');
    await flushPromises();
    expect(wrapper.text()).toContain('页面不存在');
    await router.push('/login?redirect=%2Fnetwork%2Fcapture%3Fsource%3Dmirror');
    await flushPromises();
    const form = wrapper.findComponent({ name: 'LoginForm' });
    form.vm.$emit('submit', 'admin', 'password');
    await flushPromises();
    expect(router.currentRoute.value.path).toBe('/login');
    login.mockResolvedValueOnce(true);
    form.vm.$emit('submit', 'admin', 'password');
    await flushPromises();
    expect(router.currentRoute.value.fullPath).toBe('/network/capture?source=mirror');
    user.value = null;
    await nextTick();
    expect(wrapper.findComponent(AppShell).exists()).toBe(false);
    await flushPromises();
    expect(router.currentRoute.value.path).toBe('/login');
    user.value = principal;
    await router.push('/network');
    await flushPromises();
    logout.mockRejectedValueOnce('offline');
    await chooseAccountAction('退出登录');
    expect(router.currentRoute.value.path).toBe('/network/interfaces');
    await chooseAccountAction('退出登录');
    expect(router.currentRoute.value.path).toBe('/login');
    wrapper.unmount();
    const host = await mountBrowserEntry(signal, () => import('../collector/src/main'));
    expect(host.textContent).toContain('登录采集器');
    expect(host.__vue_app__).toBeDefined();
    onTestFinished(() => {
      expect(host.__vue_app__).toBeUndefined();
      expect(host.isConnected).toBe(false);
      expect(router.currentRoute.value.matched).toHaveLength(0);
    });
  });
});
