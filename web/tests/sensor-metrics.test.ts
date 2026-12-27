import { flushPromises, mount } from '@vue/test-utils';
import { Select } from 'ant-design-vue';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import SensorMetrics from '../packages/shared/src/components/SensorMetrics.vue';
import ChartView from '../packages/shared/src/components/ChartView.vue';
import { interfaceTotal, validHostTrend, type HostSample } from '../packages/shared/src/hostMetrics';
import { registerAnt } from '../packages/shared/src/ant';
import InterfaceTable from '../collector/src/features/network/InterfaceTable.vue';
import SensorTable from '../platform/src/features/sensors/SensorTable.vue';
import type { NetworkInterface, Sensor } from '../packages/shared/src/types';

const global = { plugins: [registerAnt], stubs: { ChartView: true } };
const nic = (name: string, rx: number, drop = 0) => ({
  name,
  rx_bps: rx,
  tx_bps: 1000,
  rx_pps: rx / 8000,
  tx_pps: 1,
  rx_drop_pps: drop,
  rx_peak_bps: rx * 2,
});
const sample = (seconds: number, mirror = 200e6): HostSample => ({
  at: new Date(Date.UTC(2026, 11, 27, 10, 0, seconds)).toISOString(),
  seconds: 5,
  cpu_percent: 40,
  cores: 4,
  load1: 1.5,
  memory_used: 4e9,
  memory_total: 8e9,
  disk_used: 1e11,
  disk_total: 4e11,
  engine: { cpu_percent: 120, memory_bytes: 2e9 },
  interfaces: [nic('ens160', 1e6), nic('ens192', mirror, 3)],
});
const ranges = [
  { value: 'live', label: '最近 10 分钟', seconds: 600, refresh: 5 },
  { value: 'day', label: '最近 24 小时', seconds: 86400, refresh: 60 },
];
type Series = { name: string; data: [number, number | null][] };
const series = (wrapper: ReturnType<typeof mount>, index: number) =>
  (wrapper.findAllComponents(ChartView)[index]!.props('option') as { series: Series[] }).series;

describe('探针运行监控', () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval', 'Date'] });
    vi.setSystemTime(new Date('2026-12-27T10:00:30Z'));
  });
  afterEach(() => vi.useRealTimers());

  it('默认统计镜像口，中断时段断开曲线，并按间隔自动刷新', async () => {
    const load = vi.fn().mockResolvedValue({ step_seconds: 5, items: [sample(0), sample(5), sample(25, 80e6)] });
    const wrapper = mount(SensorMetrics, { props: { ranges, load, mirrors: ['ens192'] }, global });
    await flushPromises();
    expect(wrapper.text()).toContain('80 Mbit/s');
    expect(wrapper.text()).toContain('时段峰值 400 Mbit/s');
    expect(wrapper.text()).toContain('网卡丢弃 3 包/秒');
    expect(series(wrapper, 0)[0]!.data.map(point => point[1])).toEqual([200e6, 200e6, null, 80e6]);
    // 引擎占用按全部核心折算，与主机占用使用同一刻度。
    expect(series(wrapper, 2).map(line => line.data[0]![1])).toEqual([40, 30, null]);
    vi.advanceTimersByTime(5000);
    await flushPromises();
    expect(load).toHaveBeenCalledTimes(2);
    await wrapper.findAllComponents(Select)[0]!.vm.$emit('change', 'ens160');
    expect(wrapper.text()).toContain('1 Mbit/s');
    wrapper.unmount();
    vi.advanceTimersByTime(20000);
    expect(load).toHaveBeenCalledTimes(2);
  });

  it('刷新失败保留上次数据并说明，首次失败可重试，异常响应不展示', async () => {
    const load = vi.fn().mockRejectedValueOnce(new Error('采集器无响应'));
    const wrapper = mount(SensorMetrics, { props: { ranges, load, mirrors: [] }, global });
    await flushPromises();
    expect(wrapper.text()).toContain('采集器无响应');
    load.mockResolvedValueOnce({ step_seconds: 5, items: [sample(0)] });
    await wrapper.get('button').trigger('click');
    await flushPromises();
    // 没有生效的采集网卡时，从第一个网卡开始统计。
    expect(wrapper.text()).toContain('1 Mbit/s');
    load.mockResolvedValueOnce({ step_seconds: 0, items: [] });
    vi.advanceTimersByTime(5000);
    await flushPromises();
    expect(wrapper.text()).toContain('以下为上次取得的数据');
    expect(wrapper.text()).toContain('1 Mbit/s');
    wrapper.unmount();
  });

  it('多个镜像口合并统计，乱序或数值无效的响应被拒绝', () => {
    expect(interfaceTotal(sample(0), ['ens160', 'ens192'])).toMatchObject({ rx_bps: 201e6, rx_drop_pps: 3 });
    expect(interfaceTotal(sample(0), ['missing'])).toBeNull();
    expect(validHostTrend({ step_seconds: 5, items: [sample(5), sample(0)] })).toBe(false);
    expect(validHostTrend({ step_seconds: 5, items: [{ ...sample(0), cpu_percent: -1 }] })).toBe(false);
    expect(validHostTrend({ step_seconds: 5, items: [] })).toBe(true);
  });
});

describe('速率列', () => {
  it('网卡列表把镜像口排在最前，缺少速率时不显示零', () => {
    const base = { index: 1, mac: '', mtu: 1500, up: true, loopback: false, addresses: [] };
    const items: NetworkInterface[] = [
      { ...base, name: 'ens160', addresses: ['192.0.2.8/24'] },
      { ...base, name: 'ens192' },
      { ...base, name: 'ens224', carrier: false },
    ];
    const wrapper = mount(InterfaceTable, {
      props: { items, samples: [sample(0), sample(5, 80e6)], mirrors: ['ens192'] },
      global,
    });
    const rows = wrapper.findAll('tbody tr[data-row-key]').map(row => row.text());
    expect(rows[0]).toContain('镜像采集');
    expect(rows[0]).toContain('80 Mbit/s');
    expect(rows[0]).toContain('400 Mbit/s');
    expect(rows[1]).toContain('管理');
    expect(rows[2]).toContain('未接线');
    expect(rows[2]).toContain('—');
  });

  it('探针列表直接显示镜像流量与资源占用，离线后不沿用旧值', async () => {
    const sensor = {
      id: 'probe',
      name: '边界探针',
      registration_id: 'reg',
      active: true,
      created_at: '',
      last_seen: null,
      status: 'online',
      health_summary: { state: 'normal', drop_percent: 0.25 },
      health: {
        cpu_percent: 40.4,
        memory_percent: 51,
        disk_percent: 25,
        metrics: sample(0),
        capture: { interfaces: ['ens192'], status: 'running', applied_settings: { interfaces: ['ens192'] } },
      },
    } as unknown as Sensor;
    const wrapper = mount(SensorTable, { props: { items: [sensor], admin: false, saving: false }, global });
    for (const text of ['200 Mbit/s', '0.25%', '40%', '51%', '25%']) expect(wrapper.text()).toContain(text);
    await wrapper.setProps({ items: [{ ...sensor, status: 'offline' }] });
    expect(wrapper.text()).not.toContain('200 Mbit/s');
    expect(wrapper.text()).not.toContain('40%');
  });
});
