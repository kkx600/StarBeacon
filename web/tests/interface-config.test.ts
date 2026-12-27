import { flushPromises, mount } from '@vue/test-utils';
import { InputNumber, message } from 'ant-design-vue';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import InterfaceConfigDialog from '../collector/src/features/network/InterfaceConfigDialog.vue';
import InterfaceTable from '../collector/src/features/network/InterfaceTable.vue';
import { registerAnt } from '../packages/shared/src/ant';
import type { NetworkInterface } from '../packages/shared/src/types';
import { button, click, closedMessage } from './fixtures';

const { request } = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('../collector/src/session', () => ({ session: { api: { request } } }));
const global = { plugins: [registerAnt] };
const config = {
  name: 'ens192',
  capturing: true,
  state: {
    up: true,
    mtu: 1500,
    coalesce: false,
    receive_only: true,
    rx_ring: 1024,
    rx_ring_max: 4096,
    speed_mbps: 10000,
  },
};
const text = () => document.body.textContent ?? '';
let wrapper: ReturnType<typeof mount>;
async function open(value: object) {
  request.mockResolvedValueOnce(value);
  wrapper = mount(InterfaceConfigDialog, { props: { name: 'ens192' }, global, attachTo: document.body });
  await flushPromises();
}

describe('采集器网卡配置', () => {
  beforeEach(() => {
    request.mockReset();
    vi.spyOn(message, 'success').mockImplementation(closedMessage);
  });
  afterEach(() => wrapper.unmount());

  it('显示实际状态，应用后按读回结果关闭弹窗', async () => {
    await open(config);
    expect(request.mock.calls[0]![0]).toBe('/network/interfaces/ens192/config');
    expect(text()).toContain('1024 / 最大 4096');
    expect(text()).toContain('10 Gbit/s');
    expect(text()).toContain('采集随之中断数秒');
    expect(document.querySelector<HTMLButtonElement>('[aria-label="启用网卡"]')!.disabled).toBe(true);
    wrapper.findAllComponents(InputNumber)[1]!.vm.$emit('update:value', 4096);
    request.mockResolvedValueOnce({ ...config, outcome: { applied: true } });
    await click('应用');
    await flushPromises();
    expect(request.mock.lastCall).toEqual([
      '/network/interfaces/ens192/config',
      expect.objectContaining({
        method: 'PUT',
        body: { up: true, mtu: 1500, coalesce: false, receive_only: true, rx_ring: 4096 },
      }),
    ]);
    expect(wrapper.emitted('saved')).toHaveLength(1);
    expect(wrapper.emitted('close')).toHaveLength(1);
  });

  it('管理口只读并说明原因', async () => {
    await open({ ...config, capturing: false, protected: '该网卡承载默认路由' });
    expect(text()).toContain('该网卡承载默认路由');
    expect(document.querySelector('#interface-mtu')).toBeNull();
    expect(button('应用').disabled).toBe(true);
  });

  it('没有全部生效时保留弹窗并显示原因', async () => {
    await open(config);
    request.mockResolvedValueOnce({ ...config, outcome: { applied: false, message: '网卡拒绝了 MTU 9000' } });
    await click('应用');
    await flushPromises();
    expect(text()).toContain('网卡拒绝了 MTU 9000');
    expect(wrapper.emitted('close')).toBeUndefined();
    request.mockRejectedValueOnce(new Error('网卡配置服务未安装'));
    await click('应用');
    await flushPromises();
    expect(text()).toContain('网卡配置服务未安装');
  });

  it('网卡列表提供配置入口，回环接口除外', async () => {
    const nic = (name: string, loopback: boolean) =>
      ({ name, mac: '', mtu: 1500, up: true, loopback, addresses: [] }) as unknown as NetworkInterface;
    wrapper = mount(InterfaceTable, {
      props: { items: [nic('ens192', false), nic('lo', true)] },
      global,
      attachTo: document.body,
    });
    const actions = wrapper.findAll('button').filter(item => item.text().replace(/\s/g, '') === '配置');
    expect(actions).toHaveLength(1);
    await actions[0]!.trigger('click');
    expect(wrapper.emitted('configure')).toEqual([['ens192']]);
  });
});
