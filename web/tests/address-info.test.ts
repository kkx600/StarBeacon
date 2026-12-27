import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { ShallowRef } from 'vue';

vi.unmock('../platform/src/addressInfo');
const { request } = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('../platform/src/session', async () => {
  const { shallowRef } = await import('vue');
  return { session: { api: { request }, current: shallowRef({ id: 'user', tenant_id: 'tenant' }) } };
});
import IPAddress from '../platform/src/components/IPAddress.vue';
import { countryName, locationName } from '../platform/src/addressInfo';
import { session } from '../platform/src/session';

const answer = {
  items: [
    {
      address: '114.114.114.114',
      public: true,
      location: { code: 'CN', country: '中国', province: '江苏省', city: '南京市', isp: '电信' },
    },
    { address: '10.0.0.8', public: false, owner: { kind: 'assets', id: 'db', name: '数据库服务器' } },
    { address: '192.168.1.1', public: false },
  ],
};

describe('地址归属显示', () => {
  beforeEach(() => {
    request.mockReset().mockResolvedValue(answer);
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'] });
  });

  it('同一页面合并为一次查询，公网显示归属地，内网显示资产', async () => {
    const mounted = ['114.114.114.114', '10.0.0.8', '192.168.1.1', '114.114.114.114'].map(ip =>
      mount(IPAddress, { props: { ip, port: 443 } }),
    );
    vi.advanceTimersByTime(30);
    await flushPromises();
    expect(request).toHaveBeenCalledTimes(1);
    expect(request.mock.calls[0]![1].body.addresses).toEqual(['114.114.114.114', '10.0.0.8', '192.168.1.1']);
    expect(mounted.map(item => item.text())).toEqual([
      '114.114.114.114:443江苏省 南京市 · 电信',
      '10.0.0.8:443数据库服务器',
      '192.168.1.1:443内网',
      '114.114.114.114:443江苏省 南京市 · 电信',
    ]);
    mount(IPAddress, { props: { ip: '10.0.0.8' } });
    vi.advanceTimersByTime(30);
    expect(request).toHaveBeenCalledTimes(1);
    // 切换账号后重新查询，不沿用上一个账号看到的资产名称。
    (session.current as ShallowRef<unknown>).value = { id: 'other', tenant_id: 'tenant' };
    await flushPromises();
    expect(mounted[1]!.text()).toBe('10.0.0.8:443');
  });

  it('查询失败只显示地址，一分钟后可再次查询', async () => {
    request.mockRejectedValueOnce(new Error('暂不可用'));
    const wrapper = mount(IPAddress, { props: { ip: '2001:db8::1', port: 53 } });
    vi.advanceTimersByTime(30);
    await flushPromises();
    expect(wrapper.text()).toBe('[2001:db8::1]:53');
    await wrapper.setProps({ ip: null });
    expect(wrapper.text()).toBe('无数据');
    vi.advanceTimersByTime(61_000);
    await wrapper.setProps({ ip: '2001:db8::1' });
    vi.advanceTimersByTime(30);
    expect(request).toHaveBeenCalledTimes(2);
  });

  it('国家使用中文名称，直辖市不重复，缺失字段不补造', () => {
    expect(countryName('US', 'United States')).toBe('美国');
    expect(countryName('??', 'Unknown Land')).toBe('Unknown Land');
    expect(locationName({ code: 'CN', province: '重庆市', city: '重庆市', isp: '联通' })).toBe('重庆市 · 联通');
    expect(locationName({ code: 'US', country: 'United States', province: 'California' })).toBe('美国 California');
    expect(locationName(undefined)).toBe('');
  });
});
