import { mount } from '@vue/test-utils';
import { describe, expect, it } from 'vitest';
import ApplicationProtocol from '../packages/shared/src/components/ApplicationProtocol.vue';
import { protocolName, transportName, validApplicationState } from '../packages/shared/src/protocolNames';
import ProtocolDistribution from '../platform/src/features/traffic/ProtocolDistribution.vue';

describe('应用协议名称', () => {
  it('使用常用名称，网页端口上的 TLS 显示为 HTTPS，未识别值按缺测处理', () => {
    expect(['http', 'ssh', 'krb5', 'dcerpc', 'mdns'].map(value => protocolName(value))).toEqual([
      'HTTP',
      'SSH',
      'Kerberos',
      'DCE/RPC',
      'mDNS',
    ]);
    expect(protocolName('tls', 443)).toBe('HTTPS');
    expect(protocolName('tls', 993)).toBe('TLS');
    expect(['failed', 'unknown', '', undefined].map(value => protocolName(value))).toEqual(['', '', '', '']);
    expect(transportName('tcp')).toBe('TCP');
    expect(validApplicationState({ state: 'other' })).toBe(false);
  });

  it('没有应用协议时说明原因，并把端口推测标为“可能是”', () => {
    const idle = mount(ApplicationProtocol, { props: { state: { state: 'no_data', service: 'HTTP' } } });
    expect(idle.text()).toBe('无应用数据可能是 HTTP');
    expect(idle.attributes('title')).toContain('端口探活');
    expect(mount(ApplicationProtocol, { props: { protocol: 'ssh' } }).text()).toBe('SSH');
    expect(mount(ApplicationProtocol).text()).toBe('—');
  });

  it('分布按数量排序，超出部分合并，点击筛选并可再次点击取消', async () => {
    const items = Array.from({ length: 11 }, (_, i) => ({ protocol: `p${i}`, count: i + 1 }));
    const wrapper = mount(ProtocolDistribution, {
      props: { items: [{ protocol: '', count: 34 }, ...items], selected: 'p9' },
    });
    const buttons = wrapper.findAll('button');
    expect(buttons[0]!.text()).toBe('P1011 · 11.0%');
    expect(wrapper.text()).toContain('其他 3 · 3.0%');
    expect(wrapper.text()).toContain('无应用协议 34 · 34.0%');
    await buttons[0]!.trigger('click');
    await buttons[1]!.trigger('click');
    expect(wrapper.emitted('select')).toEqual([['p10'], ['']]);
  });
});
