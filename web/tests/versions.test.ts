import { DOMWrapper, flushPromises, mount, type VueWrapper } from '@vue/test-utils';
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

  it('数据库由其他团队备份时可以跳过自动备份，下次操作重新选择', async () => {
    request.mockResolvedValue(view({ previous: release('v0.9.0') }));
    await open();
    await button('回退到 v0.9.0')!.trigger('click');
    const dialog = mount({ render: confirm.mock.calls[0]![0].content });
    await dialog.get('input[type="checkbox"]').setValue(true);
    await accept();
    expect(request).toHaveBeenCalledWith('/upgrade/platform/rollback', {
      method: 'POST',
      body: { version: 'v0.9.0', skip_backup: true },
    });
    dialog.unmount();
    wrapper.unmount();
    request.mockClear();
    await open();
    await button('回退到 v0.9.0')!.trigger('click');
    await accept();
    expect(request).toHaveBeenCalledWith('/upgrade/platform/rollback', { method: 'POST', body: { version: 'v0.9.0' } });
  });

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
    const dialog = mount({ render: confirm.mock.calls[0]![0].content });
    expect(dialog.text()).toContain('自动备份业务数据库');
    dialog.unmount();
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

  it('采集器可以升级和回退检测引擎，记录中显示引擎版本', async () => {
    const history = [
      operation('done', { id: 'req_engine', kind: 'engine', engine_from: '8.0.7', engine_to: '8.0.10' }),
    ];
    request.mockResolvedValue(view());
    wrapper = mount(UpgradePanel, {
      props: { api: { request, upload }, path: '/upgrade', product: '采集器' },
      global: { plugins: [registerAnt] },
    });
    await flushPromises();
    expect(button('回退到')).toBeUndefined();
    await button('升级检测引擎')!.trigger('click');
    request
      .mockResolvedValueOnce({ id: 'req_engine', version: 'latest' })
      .mockResolvedValue(view({ engine: { version: '8.0.10', previous: '8.0.7' }, history }));
    await accept();
    expect(request).toHaveBeenCalledWith('/upgrade/engine', { method: 'POST', body: { version: 'latest' } });
    expect(wrapper.text()).toContain('检测引擎已经是 8.0.10');
    expect(wrapper.text()).toContain('8.0.7 → 8.0.10');
    await button('回退到 8.0.7')!.trigger('click');
    await accept();
    expect(request).toHaveBeenCalledWith('/upgrade/engine-rollback', { method: 'POST', body: { version: '8.0.7' } });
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
  const fleet = [
    sensor('a'),
    sensor('b'),
    sensor('d', { console: false }),
    sensor('e', { health: { version: 'v1.1.0' } }),
    sensor('f', { health: { version: 'v0.9.0' } }),
  ];
  const step = (ordinal: number, id: string, state: string, extra: object = {}) => ({
    ordinal,
    batch: ordinal,
    sensor_id: id,
    sensor_name: '探针 ' + id,
    registration_id: 'registration_' + id,
    state,
    code: '',
    message: '',
    from_version: 'v1.0.0',
    to_version: 'v1.1.0',
    started_at: null,
    upgraded_at: null,
    finished_at: null,
    ...extra,
  });
  const body = () => new DOMWrapper(document.body);
  let rollouts: Record<string, any>[] = [];
  let submitted: Record<string, any>[] = [];
  beforeEach(async () => {
    rollouts = [];
    submitted = [];
    request.mockImplementation(async (path: string, options?: { method?: string; body?: any }) => {
      if (path === '/upgrade/collectors') return { enabled: true, package: target };
      if (path.startsWith('/sensors?')) return { items: fleet };
      if (path === '/upgrade-rollouts' && options?.method === 'POST') {
        submitted.push(options.body);
        if (submitted.length === 1) throw new ApiError(409, 'upgrade_target_unavailable', '探针 b：正在另一项升级中');
        const { id, spec } = options.body;
        rollouts = [
          {
            id,
            spec,
            creator_name: 'admin',
            state: 'running',
            code: '',
            current_batch: 0,
            created_at: '2026-12-28T01:00:00Z',
            deadline: '2026-12-28T02:00:00Z',
            observation_started_at: null,
            finished_at: null,
            stop_reason: '',
            targets: spec.sensors.map((name: string, index: number) =>
              step(index, name, index ? 'queued' : 'running', index ? {} : { message: 'starting' }),
            ),
          },
        ];
        return rollouts[0];
      }
      if (path.startsWith('/upgrade-rollouts?')) return { items: [...rollouts], next_cursor: '' };
      if (path.endsWith('/stop')) {
        rollouts[0] = {
          ...rollouts[0],
          state: 'stopping',
          code: 'operator_stopped',
          stop_reason: options!.body.reason,
        };
        return rollouts[0];
      }
      if (path.startsWith('/upgrade-rollouts/')) return rollouts[0];
      throw new Error(path);
    });
    wrapper = mount(CollectorUpgrade, { attachTo: document.body, global: { plugins: [registerAnt] } });
    await flushPromises();
  });
  const row = (name: string) => wrapper.findAll('tbody tr').find(item => item.text().includes('探针 ' + name))!;
  async function press(label: string) {
    const compact = (text: string) => text.replace(/\s/g, '');
    await body()
      .findAll('button')
      .find(item => compact(item.text()) === compact(label))!
      .trigger('click');
    await flushPromises();
  }

  it('说明不能升级的原因，提交后由平台分批执行，离开页面不影响进度', async () => {
    expect(row('d').text()).toContain('没有建立管理通道');
    expect(row('e').text()).toContain('已是目标版本');
    expect(row('f').text()).toContain('增量包只能用于 v1.0.0');
    expect(wrapper.text()).toContain('还没有升级任务');
    await wrapper.get('thead input[type="checkbox"]').setValue(true);
    await flushPromises();
    expect(button('升级采集器')!.text()).toContain('2');
    expect(button('升级检测引擎')!.text()).toContain('4');
    await button('升级采集器')!.trigger('click');
    await flushPromises();
    expect(body().text()).toContain('目标版本 v1.1.0');
    await body().get('.ant-modal form').trigger('submit');
    await flushPromises();
    expect(body().text()).toContain('正在另一项升级中');
    await body().get('.ant-modal form').trigger('submit');
    await flushPromises();
    expect(submitted[1]).toEqual(submitted[0]);
    expect(submitted[1]!.spec).toEqual({
      name: '升级采集器到 v1.1.0',
      product: 'collector',
      version: 'v1.1.0',
      sensors: ['a', 'b'],
      auto_rollback: true,
      canary_count: 1,
      batch_size: 1,
      observation_seconds: 120,
      timeout_seconds: 3600,
    });
    expect(body().text()).toContain('0 / 2 台已完成');
    expect(body().text()).toContain('启动新版本');
    rollouts[0] = {
      ...rollouts[0],
      state: 'blocked',
      code: 'target_anomaly',
      finished_at: '2026-12-28T01:10:00Z',
      targets: [step(0, 'a', 'reverted', { code: 'engine_health_failed' }), step(1, 'b', 'stopped')],
    };
    const reads = () => request.mock.calls.filter(([path]) => String(path).startsWith('/sensors?')).length;
    const before = reads();
    await vi.advanceTimersByTimeAsync(4000);
    await flushPromises();
    expect(body().text()).toContain('检测引擎没有正常检测');
    expect(body().text()).toContain('后面的批次没有开始');
    expect(body().text()).not.toContain('停止后面的批次');
    expect(reads()).toBe(before + 1);
    const calls = request.mock.calls.length;
    await vi.advanceTimersByTimeAsync(20_000);
    expect(request.mock.calls.length).toBe(calls);
  });

  it('检测引擎不填写版本，执行中可以说明原因后停止', async () => {
    submitted.push({});
    await wrapper.get('thead input[type="checkbox"]').setValue(true);
    await flushPromises();
    await button('升级检测引擎')!.trigger('click');
    await flushPromises();
    expect(body().text()).toContain('自己的软件源');
    await body().get('.ant-modal form').trigger('submit');
    await flushPromises();
    expect(submitted[1]!.spec).toMatchObject({ product: 'engine', sensors: ['a', 'b', 'e', 'f'], batch_size: 3 });
    expect(submitted[1]!.spec.version).toBeUndefined();
    await body().get('input[aria-label="停止原因"]').setValue('改到维护窗口');
    await body().get('.rollout-stop').trigger('submit');
    await flushPromises();
    expect(body().text()).toContain('正在停止');
    expect(body().text()).toContain('原因：改到维护窗口');
    await body().get('.ant-modal-close').trigger('click');
    await flushPromises();
    await press('查看');
    expect(body().text()).toContain('0 / 4 台已完成');
  });
});
