import { flushPromises, mount, type VueWrapper } from '@vue/test-utils';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { shallowRef } from 'vue';
import { createMemoryHistory, createRouter, RouterView } from 'vue-router';
import { ApiClient, ApiError } from '../packages/shared/src/api';
import { registerAnt } from '../packages/shared/src/ant';
import PackageUpload from '../packages/shared/src/components/PackageUpload.vue';
import UpgradePanel from '../packages/shared/src/components/UpgradePanel.vue';
import type { UpgradeOperation, UpgradePackage, UpgradeView } from '../packages/shared/src/upgrades';
import CollectorUpgrade from '../platform/src/features/versions/CollectorUpgrade.vue';
import BuiltinRules from '../platform/src/features/versions/BuiltinRules.vue';
import VersionSettings from '../platform/src/features/versions/VersionSettings.vue';
import { principal } from './fixtures';

const { request, upload, confirm } = vi.hoisted(() => ({ request: vi.fn(), upload: vi.fn(), confirm: vi.fn() }));
const user = shallowRef(principal);
vi.mock('../platform/src/session', () => ({
  session: {
    api: { request, upload },
    get current() {
      return user;
    },
  },
}));
vi.mock('../packages/shared/src/composables/useFeedback', () => ({
  useConfirm: () => ({ confirm }),
  useFeedback: () => ({ success: vi.fn(), error: vi.fn() }),
}));
vi.mock('vue-router', async original => ({ ...(await original<object>()), onBeforeRouteLeave: vi.fn() }));

const release = (version: string) => ({ label: version, version, commit: 'a'.repeat(40), database_schema: 119 });
const operation = (phase: string, extra: Partial<UpgradeOperation> = {}): UpgradeOperation => ({
  id: 'req_1',
  kind: 'upgrade',
  phase,
  from: release('v1.0.0'),
  to: release('v1.1.0'),
  actor: 'admin',
  started: '2026-12-28T01:00:00Z',
  ...extra,
});
const pack: UpgradePackage = {
  product: 'platform',
  kind: 'update',
  version: 'v1.1.0',
  commit: 'b'.repeat(40),
  arch: 'amd64',
  built_at: '2026-12-28T00:00:00Z',
  base_version: 'v1.0.0',
  size: 7_000_000,
  changed: 12,
  database_schema: 120,
};
const view = (extra: Partial<UpgradeView> = {}): UpgradeView => ({
  version: 'v1.0.0',
  commit: 'a'.repeat(40),
  enabled: true,
  mode: 'docker',
  current: release('v1.0.0'),
  previous: null,
  pending: false,
  active: null,
  package: null,
  history: [],
  ...extra,
});
let wrapper: VueWrapper;
// 组件库会在两个汉字的按钮中间加空格。
const button = (label: string) =>
  wrapper.findAll('button').find(item => item.text().replace(/\s/g, '').includes(label.replace(/\s/g, '')));
async function accept() {
  await confirm.mock.calls.at(-1)![0].onOk();
  await flushPromises();
}

beforeEach(() => {
  vi.useFakeTimers();
  request.mockReset();
  upload.mockReset();
  confirm.mockReset();
});
afterEach(() => {
  wrapper?.unmount();
  vi.useRealTimers();
});

describe('平台升级', () => {
  const open = async () => {
    wrapper = mount(UpgradePanel, {
      props: { api: { request, upload }, path: '/upgrade/platform', product: '平台' },
      global: { plugins: [registerAnt] },
    });
    await flushPromises();
  };

  it('上传后显示目标版本和数据库变化，服务重启期间继续等待，完成后提示刷新', async () => {
    let current: UpgradeView | Error = view();
    request.mockImplementation(async (path: string, options?: { method?: string }) => {
      if (options?.method === 'POST') return { id: 'req_1', version: 'v1.1.0' };
      if (current instanceof Error) throw current;
      return current;
    });
    upload.mockResolvedValue(pack);
    await open();
    const input = wrapper.get('input[type="file"]');
    Object.defineProperty(input.element, 'files', { value: [new File(['x'], 'update.zip')] });
    await input.trigger('change');
    await flushPromises();
    expect(upload.mock.calls[0]![0]).toBe('/upgrade/platform/package');
    expect(wrapper.text()).toContain('增量包，只能用于 v1.0.0');
    expect(wrapper.text()).toContain('需要调整（119 → 120）');

    await button('升级到 v1.1.0')!.trigger('click');
    expect(confirm.mock.calls[0]![0].content).toContain('自动备份业务数据库');
    current = view({ active: operation('backup'), package: pack });
    await accept();
    expect(request).toHaveBeenCalledWith('/upgrade/platform/apply', { method: 'POST', body: { version: 'v1.1.0' } });
    expect(wrapper.get('.ant-steps-item-active').text()).toContain('备份数据库');
    expect(button('升级到')).toBeUndefined();

    current = new ApiError(502, 'bad_gateway', '网关错误');
    await vi.advanceTimersByTimeAsync(2000);
    expect(wrapper.get('[role="status"]').text()).toContain('正在重启');
    current = view({
      version: 'v1.1.0',
      current: release('v1.1.0'),
      previous: release('v1.0.0'),
      history: [operation('done', { finished: '2026-12-28T01:02:00Z' })],
    });
    await vi.advanceTimersByTimeAsync(2000);
    expect(wrapper.text()).toContain('平台已经是 v1.1.0');
    expect(button('刷新页面')).toBeDefined();
    expect(button('回退到 v1.0.0')).toBeDefined();
    const calls = request.mock.calls.length;
    await vi.advanceTimersByTimeAsync(10_000);
    expect(request.mock.calls.length).toBe(calls);
  });

  it('失败还原时说明原因，提交被拒绝时不进入等待', async () => {
    request.mockResolvedValueOnce(view({ package: pack }));
    await open();
    await button('升级到 v1.1.0')!.trigger('click');
    request
      .mockRejectedValueOnce(new ApiError(409, 'upgrade_target_changed', '目标版本已经变化，请刷新后重新确认'))
      .mockResolvedValueOnce(view({ package: pack }));
    await accept();
    expect(wrapper.text()).toContain('目标版本已经变化');
    expect(wrapper.find('.ant-steps').exists()).toBe(false);

    await button('升级到 v1.1.0')!.trigger('click');
    request
      .mockResolvedValueOnce({ id: 'req_2', version: 'v1.1.0' })
      .mockResolvedValue(view({ package: pack, history: [operation('restored', { message: '新版本没有正常运行' })] }));
    await accept();
    expect(wrapper.get('.ant-alert-error').text()).toContain('新版本没有正常运行');
    expect(wrapper.text()).toContain('失败，已还原');
  });

  it('不能在页面升级时说明原因，自动还原失败时要求人工处理', async () => {
    request.mockResolvedValue(view({ enabled: false, reason: '本机没有保存发布公钥', previous: release('v0.9.0') }));
    await open();
    expect(wrapper.text()).toContain('本机没有保存发布公钥');
    expect(wrapper.find('input[type="file"]').exists()).toBe(false);
    expect(button('回退到')).toBeUndefined();
    wrapper.unmount();
    request.mockResolvedValue(view({ active: operation('stuck', { message: '启动原版本失败' }) }));
    await open();
    expect(wrapper.text()).toContain('需要人工处理');
    expect(wrapper.text()).toContain('启动原版本失败');
    const calls = request.mock.calls.length;
    await vi.advanceTimersByTimeAsync(10_000);
    expect(request.mock.calls.length).toBe(calls);
  });

  it('读取失败或内容不完整时可以重试', async () => {
    request.mockResolvedValueOnce({ version: 'v1.0.0' });
    await open();
    expect(wrapper.text()).toContain('版本信息没有完整返回');
    request.mockResolvedValue(view());
    await button('重试')!.trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('当前版本');
  });
});

describe('版本管理', () => {
  it.each([
    ['platform', '平台升级', '/upgrade/platform'],
    ['collectors', '探针升级', '/upgrade/collectors'],
    ['rules', '规则升级', '/sensors?'],
  ])('%s 页签可以手动刷新', async (path, title, endpoint) => {
    request.mockImplementation(async (target: string) =>
      target === '/upgrade/platform'
        ? view()
        : target === '/upgrade/collectors'
          ? { enabled: true, package: null }
          : { items: [] },
    );
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        {
          path: '/:name',
          component: VersionSettings,
          meta: {
            workspaceView: { platform: 'platform-upgrade', collectors: 'sensor-upgrade', rules: 'rule-upgrade' }[path],
          },
        },
        { path: '/detection/rules/:name', component: { render: () => null } },
      ],
    });
    await router.push('/' + path);
    wrapper = mount(RouterView, { global: { plugins: [registerAnt, router] } });
    await flushPromises();
    expect(wrapper.get('[role="tab"][aria-selected="true"]').text()).toBe(title);
    const reads = () => request.mock.calls.filter(([target]) => String(target).startsWith(endpoint)).length;
    const before = reads();
    await button('刷新')!.trigger('click');
    await flushPromises();
    expect(reads()).toBe(before + 1);
  });
});

describe('平台内置规则', () => {
  const installed = {
    package_id: 'builtin_rules',
    revision: 4,
    name: '平台内置规则',
    version: '2026.12.29',
    rules: 53275,
    released_at: '2026-12-29T00:00:00Z',
    installed_at: '2026-12-29T01:00:00Z',
    notice: '来源与许可说明',
  };
  const choose = async (name: string) => {
    const input = wrapper!.get('input[type="file"]');
    Object.defineProperty(input.element, 'files', { value: [new File(['x'], name)], configurable: true });
    await input.trigger('change');
    await flushPromises();
  };
  it('显示版本和数量，上传新版本后可以直接发布', async () => {
    let state: unknown = { installed: null };
    request.mockImplementation(async (path: string, options?: { method?: string }) => {
      if (path === '/rule-packages') return { items: [{ id: 'builtin_rules', name: '平台内置规则', revision: 4 }] };
      if (options?.method === 'POST') state = { installed };
      return state;
    });
    wrapper = mount(BuiltinRules, { global: { plugins: [registerAnt] }, attachTo: document.body });
    await flushPromises();
    expect(wrapper.text()).toContain('还没有内置规则');
    await choose('rules.txt');
    expect(wrapper.text()).toContain('请选择发布者提供的 .sbrules');
    await choose('builtin.sbrules');
    expect(request).toHaveBeenCalledWith(
      '/builtin-rules',
      expect.objectContaining({ method: 'POST', file: expect.any(File) }),
    );
    expect(wrapper.text()).toContain('53,275 条');
    expect(wrapper.text()).toContain('来源与许可说明');
    await button('发布到探针')!.trigger('click');
    await flushPromises();
    expect(wrapper.emitted('publish')![0]![0]).toMatchObject({ id: 'builtin_rules', revision: 4 });
  });
  it('不能核对来源时说明原因并禁用上传，读取失败时显示错误', async () => {
    request.mockResolvedValue({ installed: null, reason: '本机没有保存发布公钥，不能核对内置规则的来源' });
    wrapper = mount(BuiltinRules, { global: { plugins: [registerAnt] }, attachTo: document.body });
    await flushPromises();
    expect(wrapper.text()).toContain('本机没有保存发布公钥');
    expect(button('上传新版本')!.attributes('disabled')).toBeDefined();
    wrapper.unmount();
    request.mockRejectedValue(new Error('服务暂不可用'));
    wrapper = mount(BuiltinRules, { global: { plugins: [registerAnt] }, attachTo: document.body });
    await flushPromises();
    expect(wrapper.text()).toContain('服务暂不可用');
  });
});

describe('升级包上传', () => {
  it('只接受大小合适的 ZIP，签名不受信任时显示服务端说明', async () => {
    wrapper = mount(PackageUpload, {
      props: { api: { upload }, path: '/package', product: '平台' },
      global: { plugins: [registerAnt] },
    });
    const drop = async (file: File) => {
      await wrapper.get('.package-drop').trigger('drop', { dataTransfer: { files: [file] } });
      await flushPromises();
    };
    await drop(new File(['x'], 'notes.txt'));
    expect(wrapper.text()).toContain('请选择发布页提供的 ZIP 文件');
    const large = new File(['x'], 'large.zip');
    Object.defineProperty(large, 'size', { value: 600 * 1024 * 1024 });
    await drop(large);
    expect(wrapper.text()).toContain('超过 512 MB');
    expect(upload).not.toHaveBeenCalled();
    upload.mockRejectedValueOnce(new ApiError(422, 'upgrade_package_rejected', '升级包的签名不受信任，请确认来源'));
    await drop(new File(['x'], 'a.zip'));
    expect(wrapper.text()).toContain('签名不受信任');
    upload.mockResolvedValueOnce({ version: 'v1' });
    await drop(new File(['x'], 'a.zip'));
    expect(wrapper.text()).toContain('没有完整返回');
    expect(wrapper.emitted('uploaded')).toBeUndefined();
  });

  it('上传请求带有凭据并报告进度，失败和取消分别处理', async () => {
    class FakeRequest {
      static last: FakeRequest;
      headers: Record<string, string> = {};
      upload: { onprogress?: (event: unknown) => void } = {};
      status = 0;
      response: unknown = null;
      responseType = '';
      onload?: () => void;
      onerror?: () => void;
      onabort?: () => void;
      onloadend?: () => void;
      method = '';
      url = '';
      constructor() {
        FakeRequest.last = this;
      }
      open(method: string, url: string) {
        this.method = method;
        this.url = url;
      }
      setRequestHeader(name: string, value: string) {
        this.headers[name] = value;
      }
      send = vi.fn();
      abort() {
        this.onabort?.();
        this.onloadend?.();
      }
      finish(status: number, response: unknown) {
        this.status = status;
        this.response = response;
        this.onload?.();
        this.onloadend?.();
      }
    }
    vi.stubGlobal('XMLHttpRequest', FakeRequest);
    const api = new ApiClient('/api/v1');
    api.setCSRF('token');
    const unauthorized = vi.fn();
    api.onUnauthorized = unauthorized;
    const progress: number[] = [];
    const file = new File(['x'], 'a.zip');
    const accepted = api.upload('/package', file, value => progress.push(value));
    FakeRequest.last.upload.onprogress!({ lengthComputable: true, loaded: 1, total: 3 });
    FakeRequest.last.finish(200, { ok: true });
    await expect(accepted).resolves.toEqual({ ok: true });
    expect(progress).toEqual([33]);
    expect(FakeRequest.last).toMatchObject({
      method: 'PUT',
      url: '/api/v1/package',
      headers: { 'X-CSRF-Token': 'token' },
    });
    const large = api.upload('/package', file, () => {});
    FakeRequest.last.finish(413, null);
    await expect(large).rejects.toMatchObject({ status: 413, message: '文件超过上传上限' });
    const expired = api.upload('/package', file, () => {});
    FakeRequest.last.finish(401, { code: 'session_expired', message: '会话已失效' });
    await expect(expired).rejects.toMatchObject({ code: 'session_expired' });
    expect(unauthorized).toHaveBeenCalledOnce();
    const offline = api.upload('/package', file, () => {});
    FakeRequest.last.onerror!();
    await expect(offline).rejects.toMatchObject({ code: 'network_unavailable' });
    const cancel = new AbortController();
    const cancelled = api.upload('/package', file, () => {}, cancel.signal);
    cancel.abort();
    await expect(cancelled).rejects.toMatchObject({ name: 'AbortError' });
    await expect(api.upload('/package', file, () => {}, cancel.signal)).rejects.toMatchObject({ name: 'AbortError' });
    vi.unstubAllGlobals();
  });
});

describe('探针升级', () => {
  const sensor = (id: string, extra: object = {}) => ({
    id,
    name: '探针 ' + id,
    registration_id: 'registration_' + id,
    active: true,
    created_at: '2026-12-01T00:00:00Z',
    last_seen: '2026-12-28T00:00:00Z',
    status: 'online',
    console: true,
    health: { version: 'v1.0.0', observed_at: '2026-12-28T00:00:00Z' },
    ...extra,
  });
  const target = { ...pack, product: 'collector' as const };
  const states: Record<string, (UpgradeView | ApiError)[]> = {};
  const applied: string[] = [];
  const fleet = [
    sensor('a'),
    sensor('b'),
    sensor('c'),
    sensor('d', { console: false }),
    sensor('e', { health: { version: 'v1.1.0' } }),
    sensor('f', { health: { version: 'v0.9.0' } }),
  ];
  beforeEach(async () => {
    applied.length = 0;
    for (const id of ['a', 'b', 'c']) states[id] = [];
    request.mockImplementation(async (path: string, options?: { method?: string }) => {
      if (path === '/upgrade/collectors') return { enabled: true, package: target };
      if (path.startsWith('/sensors?')) return { items: fleet };
      const tracked = path.match(/^\/sensors\/(\w)\/console\/upgrade$/);
      if (tracked) {
        const next = states[tracked[1]!]!.shift()!;
        if (next instanceof ApiError) throw next;
        return next;
      }
      if (options?.method === 'POST') {
        applied.push(path.split('/').at(-1)!);
        return { sensor_id: 'a', version: 'v1.1.0' };
      }
      return {};
    });
    wrapper = mount(CollectorUpgrade, { global: { plugins: [registerAnt] } });
    await flushPromises();
  });
  const row = (name: string) => wrapper.findAll('tbody tr').find(item => item.text().includes('探针 ' + name))!;
  async function selectAll() {
    await wrapper.get('thead input[type="checkbox"]').setValue(true);
    await flushPromises();
  }

  it('说明不能升级的原因，逐台升级并在重启期间等待', async () => {
    expect(row('d').text()).toContain('没有建立管理通道');
    expect(row('e').text()).toContain('已是目标版本');
    expect(row('f').text()).toContain('增量包只能用于 v1.0.0');
    await selectAll();
    expect(button('升级所选')!.text()).toContain('3');
    await button('升级所选')!.trigger('click');
    const done = view({ version: 'v1.1.0', history: [operation('done')] });
    states.a = [view({ active: operation('starting') }), new ApiError(503, 'console_disconnected', '断开'), done];
    states.b = [done];
    states.c = [done];
    await accept();
    expect(applied).toEqual(['a']);
    await vi.advanceTimersByTimeAsync(3000);
    expect(row('a').text()).toContain('启动新版本');
    await vi.advanceTimersByTimeAsync(3000);
    expect(row('a').text()).toContain('等待重新连接');
    expect(row('b').text()).toContain('等待');
    await vi.advanceTimersByTimeAsync(3000);
    expect(row('a').text()).toContain('已升级到 v1.1.0');
    expect(applied).toEqual(['a', 'b']);
    await vi.advanceTimersByTimeAsync(6000);
    expect(applied).toEqual(['a', 'b', 'c']);
  });

  it('一台失败后停止，不影响其余采集器', async () => {
    await selectAll();
    await button('升级所选')!.trigger('click');
    states.a = [view({ history: [operation('restored', { message: '启动服务失败' })] })];
    await accept();
    await vi.advanceTimersByTimeAsync(3000);
    expect(row('a').text()).toContain('启动服务失败');
    expect(row('b').text()).toContain('前一台没有成功，已停止');
    expect(applied).toEqual(['a']);
  });
});
