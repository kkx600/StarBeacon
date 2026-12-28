import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { DOMWrapper, flushPromises, mount, type VueWrapper } from '@vue/test-utils';
import { Select } from 'ant-design-vue';
import { registerAnt } from '../packages/shared/src/ant';
import { ApiError } from '../packages/shared/src/api';
import ManagedDevices from '../platform/src/features/devices/ManagedDevices.vue';
import {
  lines,
  standbys,
  validManagedDevice,
  type ManagedDevice,
} from '../platform/src/features/devices/managedDevices';
import { sensor } from './fixtures';

const { request, confirm, success } = vi.hoisted(() => ({ request: vi.fn(), confirm: vi.fn(), success: vi.fn() }));
vi.mock('../platform/src/session', () => ({ session: { api: { request }, current: { value: null } } }));
vi.mock('../packages/shared/src/composables/useFeedback', () => ({
  useConfirm: () => ({ confirm }),
  useFeedback: () => ({ success, error: vi.fn() }),
}));

const device = (extra: Partial<ManagedDevice> = {}): ManagedDevice => ({
  id: 'firewall_edge',
  revision: 3,
  name: '边界防火墙',
  device: {
    id: 'firewall_edge',
    device_id: 'device_edge',
    device_version: 'starbeacon-http/1',
    origin: 'https://198.51.100.5:8443',
    ca: '-----BEGIN CERTIFICATE-----',
    allowed_targets: ['10.20.0.0/16'],
    protected_targets: ['10.20.0.0/24'],
    max_ttl_seconds: 1800,
  },
  secret_names: ['token'],
  executors: [
    { sensor_id: 'sensor_a', sensor_name: '主采集器', state: 'offline', error: '', active: false },
    { sensor_id: 'sensor_b', sensor_name: '备用采集器', state: 'ready', error: '', active: true },
  ],
  active_sensor: 'sensor_b',
  active_since: '2026-12-29T01:00:00Z',
  switch_reason: '原执行采集器离线',
  updated_at: '2026-12-28T01:00:00Z',
  ...extra,
});
const body = () => new DOMWrapper(document.body);
async function press(label: string) {
  const compact = (text: string) => text.replace(/\s/g, '');
  await body()
    .findAll('button')
    .find(item => compact(item.text()) === compact(label))!
    .trigger('click');
  await flushPromises();
}
let items: ManagedDevice[] = [];
let calls: { path: string; method?: string; body?: any }[] = [];
let failure: ApiError | undefined;
let wrapper: VueWrapper;
beforeEach(async () => {
  vi.useFakeTimers();
  items = [device()];
  calls = [];
  failure = undefined;
  request.mockReset();
  confirm.mockReset();
  request.mockImplementation(async (path: string, options: { method?: string; body?: any } = {}) => {
    calls.push({ path, method: options.method, body: options.body });
    if (path === '/sensors')
      return {
        items: ['sensor_a', 'sensor_b'].map(id => ({
          ...sensor,
          id,
          name: id === 'sensor_a' ? '主采集器' : '备用采集器',
        })),
        next_cursor: '',
      };
    if (options.method && failure) throw failure;
    if (path === '/response-devices' && options.method === 'POST') return (items = [device({ revision: 4 })])[0];
    if (path === '/response-devices') return { items };
    if (path.endsWith('/switch')) return (items = [device({ active_sensor: 'sensor_a' })])[0];
    return undefined;
  });
  wrapper = mount(ManagedDevices, { attachTo: document.body, global: { plugins: [registerAnt] } });
  await flushPromises();
});
afterEach(() => {
  wrapper.unmount();
  vi.useRealTimers();
});

describe('平台配置的联动设备', () => {
  it('显示执行采集器状态和换台原因，没有就绪时自动刷新', async () => {
    expect(wrapper.text()).toContain('备用采集器');
    expect(wrapper.text()).toContain('正在执行');
    expect(wrapper.text()).toContain('换台：原执行采集器离线');
    const reads = () => calls.filter(item => item.path === '/response-devices' && !item.method).length;
    await vi.advanceTimersByTimeAsync(20_000);
    expect(reads()).toBe(1);
    items = [
      device({
        executors: [
          { sensor_id: 'sensor_a', sensor_name: '主采集器', state: 'pending', error: '设备编号重复', active: true },
        ],
      }),
    ];
    await (wrapper.vm as unknown as { refresh: () => Promise<void> }).refresh();
    await flushPromises();
    expect(wrapper.text()).toContain('等待同步');
    expect(wrapper.text()).toContain('设备编号重复');
    const before = reads();
    await vi.advanceTimersByTimeAsync(5000);
    expect(reads()).toBe(before + 1);
    items = [{ ...device(), executors: [{ sensor_id: '/' }] } as unknown as ManagedDevice];
    await vi.advanceTimersByTimeAsync(5000);
    await flushPromises();
    expect(wrapper.text()).toContain('等待同步');
  });

  it('修改时不显示已保存的凭据，留空表示不变', async () => {
    await press('修改');
    const secret = body().get('input[aria-label="凭据 token"]');
    expect((secret.element as HTMLInputElement).value).toBe('');
    expect(secret.attributes('placeholder')).toContain('留空表示不变');
    await body().get('.device-form').trigger('submit');
    await flushPromises();
    const saved = calls.find(item => item.method === 'POST')!.body;
    expect(saved).toEqual({
      expected_revision: 3,
      name: '边界防火墙',
      device: device().device,
      secrets: { token: '' },
      executors: ['sensor_a', 'sensor_b'],
    });
    expect(body().find('.device-form').exists()).toBe(false);
  });

  it('添加插件设备时提交绑定配置，服务端说明问题后保留输入', async () => {
    await press('添加设备');
    const text = async (placeholder: string, value: string) =>
      body()
        .findAll('input,textarea')
        .find(item => item.attributes('placeholder')?.includes(placeholder))!
        .setValue(value);
    await text('例如 边界防火墙', '终端防护');
    await text('firewall_edge', 'edr_main');
    await text('设备自己报告的编号', 'device_edr');
    await text('10.20.0.0/16', '10.30.0.0/16\n\n10.31.0.0/16 ');
    await body().get('input[aria-label="凭据 token"]').setValue('controlled-token-value');
    const choose = (label: string, value: unknown) =>
      wrapper
        .findAllComponents(Select)
        .find(item => item.attributes('aria-label') === label)!
        .vm.$emit('update:value', value);
    choose('接入方式', 'plugin');
    choose('执行采集器', ['sensor_b']);
    await flushPromises();
    await text('已发布的插件编号', 'plugin_edr');
    const script = body()
      .findAll('textarea')
      .find(item => item.attributes('placeholder')?.includes('script'))!;
    await script.setValue('{');
    await body().get('.device-form').trigger('submit');
    await flushPromises();
    expect(body().text()).toContain('不是有效的 JSON');
    await script.setValue('{"routes":[]}');
    failure = new ApiError(400, 'invalid_response_device', '管理地址必须使用固定 IP，不能使用域名');
    await body().get('.device-form').trigger('submit');
    await flushPromises();
    expect(body().text()).toContain('管理地址必须使用固定 IP');
    const sent = calls.filter(item => item.method === 'POST').at(-1)!.body;
    expect(sent).toMatchObject({
      expected_revision: 0,
      secrets: { token: 'controlled-token-value' },
      executors: ['sensor_b'],
      device: {
        id: 'edr_main',
        allowed_targets: ['10.30.0.0/16', '10.31.0.0/16'],
        plugin: { id: 'plugin_edr', script: { routes: [] } },
      },
    });
    await press('取消');
    expect(body().find('.device-form').exists()).toBe(false);
  });

  it('换台和删除需要确认，被拒绝时说明原因', async () => {
    items = [
      device({
        executors: [
          { sensor_id: 'sensor_a', sensor_name: '主采集器', state: 'ready', error: '', active: false },
          { sensor_id: 'sensor_b', sensor_name: '备用采集器', state: 'ready', error: '', active: true },
        ],
      }),
    ];
    await (wrapper.vm as unknown as { refresh: () => Promise<void> }).refresh();
    await flushPromises();
    await press('换台');
    await vi.waitFor(() => expect(body().find('.ant-dropdown-menu-item').exists()).toBe(true));
    await body().get('.ant-dropdown-menu-item').trigger('click');
    await confirm.mock.calls.at(-1)![0].onOk();
    expect(calls.find(item => item.path.endsWith('/switch'))).toMatchObject({ body: { sensor_id: 'sensor_a' } });
    await press('删除');
    failure = new ApiError(409, 'response_device_busy', '设备还有生效中的处置，请先解除或等待到期');
    await confirm.mock.calls.at(-1)![0].onOk();
    await flushPromises();
    expect(calls.some(item => item.method === 'DELETE' && item.path.endsWith('?revision=3'))).toBe(true);
    expect(wrapper.text()).toContain('请先解除或等待到期');
  });

  it('核对返回内容', () => {
    expect(validManagedDevice(device())).toBe(true);
    expect(standbys(device()).length).toBe(0);
    expect(lines(' a \n\n b')).toEqual(['a', 'b']);
    for (const bad of [
      null,
      { ...device(), id: 'other' },
      { ...device(), secret_names: [1] },
      { ...device(), active_since: '' },
      { ...device(), device: { ...device().device, plugin: { id: '/' } } },
    ])
      expect(validManagedDevice(bad)).toBe(false);
  });
});
