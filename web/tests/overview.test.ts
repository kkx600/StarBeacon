import { beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { h } from 'vue';
import { createMemoryHistory, createRouter } from 'vue-router';
import { registerAnt } from '../packages/shared/src/ant';
import { deferred, click } from './fixtures';
import {
  countText,
  percentage,
  validOverview,
  type GroupAssets,
  type Overview,
} from '../platform/src/features/overview/overview';
import GroupAssetSummary from '../platform/src/features/overview/GroupAssetSummary.vue';
import { useOverview } from '../platform/src/features/overview/useOverview';
import { useAlerts } from '../platform/src/features/alerts/useAlerts';
import OverviewWorkspace from '../platform/src/features/overview/OverviewWorkspace.vue';
import OverviewChart from '../platform/src/features/overview/OverviewChart.vue';
import { palette, screenChartPalette } from '../packages/shared/src/theme';
import { formatTime } from '../packages/shared/src/types';
const { request, setOption, resize, dispose, chartInit } = vi.hoisted(() => ({
  request: vi.fn(),
  setOption: vi.fn(),
  resize: vi.fn(),
  dispose: vi.fn(),
  chartInit: vi.fn(),
}));
vi.mock('../platform/src/session', () => ({
  session: { api: { request }, current: { value: { id: 'u_admin', tenant_id: 't_office', role: 'admin' } } },
}));
vi.mock('echarts/core', () => ({ init: chartInit, use: vi.fn() }));
export const overview: Overview = {
  window: { start: '2026-10-01T00:00:00.000Z', end: '2026-10-02T00:00:00.000Z' },
  observed_at: '2026-10-02T00:00:01Z',
  events: {
    total: '9007199254740993',
    interval: 'hour',
    trend: [{ key: '2026-10-01T00:00:00Z', count: '10' }],
    severity: {
      buckets: [
        { key: 'high', count: '10' },
        { key: 'medium', count: '2' },
        { key: 'low', count: '1' },
        { key: 'unknown', count: '1' },
      ],
      other: '0',
      error_upper_bound: '0',
    },
    protocols: { buckets: [{ key: 'http', count: '10' }], other: '2', error_upper_bound: '1' },
    rules: { buckets: [{ key: '1000001', count: '10' }], other: '0', error_upper_bound: '0' },
    sensors: { buckets: [{ key: 'sensor_office', count: '10' }], other: '0', error_upper_bound: '0' },
  },
  inventory: { assets: '10', groups: '2', networks: '3', sensors: '4', online: '2', offline: '1', disabled: '1' },
  limitations: ['告警不代表攻击成功。'],
};
beforeEach(() => {
  request.mockReset();
  request.mockResolvedValue(overview);
  chartInit.mockReset();
  chartInit.mockReturnValue({ setOption, resize, dispose });
  setOption.mockClear();
  resize.mockClear();
  dispose.mockClear();
});
function harness() {
  let state!: ReturnType<typeof useOverview>;
  const wrapper = mount({
    setup() {
      state = useOverview();
      return () => h('div');
    },
  });
  return { wrapper, state };
}

describe('态势数据范围与交互', () => {
  it('集团按子公司登记数对账，区分已授权零台与无授权', async () => {
    const summary: GroupAssets = {
      definition: 'delegated-registered-assets.v1',
      observed_at: overview.observed_at,
      total: '2',
      items: [
        { tenant_id: 'east', name: '东区子公司', assets: '1' },
        { tenant_id: 'west', name: '西区子公司', assets: '1' },
      ],
    };
    expect(validOverview({ ...overview, group_assets: summary })).toBe(true);
    expect(validOverview({ ...overview, group_assets: { ...summary, total: '1' } })).toBe(false);
    expect(
      validOverview({ ...overview, group_assets: { ...summary, items: [summary.items[0], summary.items[0]] } }),
    ).toBe(false);
    const wrapper = mount(GroupAssetSummary, { props: { summary }, global: { plugins: [registerAnt] } });
    try {
      expect(wrapper.get('summary').text()).toContain('2 台');
      expect(wrapper.text()).toContain('东区子公司');
      expect(wrapper.text()).toContain('西区子公司');
      await wrapper.setProps({
        summary: {
          ...summary,
          total: '9007199254740993',
          items: [{ tenant_id: 'east', name: '东区子公司', assets: '9007199254740993' }],
        },
      });
      expect(wrapper.get('summary').text()).toContain('9,007,199,254,740,993');
      await wrapper.setProps({
        summary: { ...summary, total: '0', items: [{ tenant_id: 'empty', name: '新公司', assets: '0' }] },
      });
      expect(wrapper.get('summary').text()).toContain('0 台');
      expect(wrapper.text()).toContain('新公司');
      await wrapper.setProps({ summary: { ...summary, total: '0', items: [] } });
      expect(wrapper.get('summary').text()).toContain('暂无有效授权');
      expect(wrapper.find('table').exists()).toBe(false);
    } finally {
      wrapper.unmount();
    }
  });
  it('计数保留精度、量级格式和未知值，百分比分母明确', () => {
    expect(countText('9007199254740993')).toBe('9007.19 万亿');
    expect(countText('0')).toBe('0');
    expect(countText('10000')).toBe('1.0 万');
    expect(countText('123450000')).toBe('1.23 亿');
    expect(countText('oops')).toBe('无数据');
    expect(percentage('1', '3')).toBe(33.33);
    expect(percentage('5', '0')).toBe(0);
    expect(percentage('invalid', '3')).toBe(0);
    expect(percentage('3', '2')).toBe(100);
  });
  it('刷新取消旧请求，旧错误和旧数据不能覆盖当前范围', async () => {
    const old = deferred<Overview>(),
      latest = deferred<Overview>();
    request.mockReturnValueOnce(old.promise).mockReturnValueOnce(latest.promise);
    const { state, wrapper } = harness();
    const signal = request.mock.calls[0]?.[1].signal as AbortSignal;
    state.hours.value = 168;
    const refresh = state.refresh();
    expect(signal.aborted).toBe(true);
    old.reject(new Error('上个时间窗超时'));
    await flushPromises();
    expect(state.error.value).toBe('');
    latest.resolve({ ...overview, events: { ...overview.events, total: '2' } });
    await refresh;
    expect(state.data.value?.events.total).toBe('2');
    expect(state.pending.value).toBe(false);
    wrapper.unmount();
  });
  it('失败显示异常并保留上次观测，页面销毁停止后续写入', async () => {
    const { state, wrapper } = harness();
    await flushPromises();
    request.mockRejectedValueOnce('统计未返回');
    await state.refresh();
    expect(state.error.value).toBe('态势统计未能完整返回');
    expect(state.data.value).not.toBeNull();
    request.mockRejectedValueOnce(new DOMException('aborted', 'AbortError'));
    await state.refresh();
    expect(state.error.value).toBe('');
    state.hours.value = 999;
    await state.refresh();
    expect(state.hours.value).toBe(24);
    const later = deferred<Overview>();
    request.mockReturnValueOnce(later.promise);
    const pending = state.refresh();
    wrapper.unmount();
    later.resolve({ ...overview, events: { ...overview.events, total: '999' } });
    await pending;
    expect(state.data.value?.events.total).not.toBe('999');
  });
  it('自动刷新只在可见页面执行，离开页面释放计时器', async () => {
    vi.useFakeTimers();
    const { state, wrapper } = harness();
    await flushPromises();
    await vi.advanceTimersByTimeAsync(30000);
    expect(request).toHaveBeenCalledTimes(1);
    state.automatic.value = true;
    vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('hidden');
    await vi.advanceTimersByTimeAsync(30000);
    expect(request).toHaveBeenCalledTimes(1);
    vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('visible');
    await vi.advanceTimersByTimeAsync(30000);
    expect(request).toHaveBeenCalledTimes(2);
    wrapper.unmount();
    await vi.advanceTimersByTimeAsync(60000);
    expect(request).toHaveBeenCalledTimes(2);
  });
  it('总览展示真实范围和限制，分布详情保留尾部与整数，告警跳转继承窗口', async () => {
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [{ path: '/:pathMatch(.*)*', component: { render: () => h('div') } }],
    });
    await router.push('/overview');
    const wrapper = mount(OverviewWorkspace, { global: { plugins: [registerAnt, router] }, attachTo: document.body });
    await flushPromises();
    expect(wrapper.text()).toContain('态势总览');
    expect(wrapper.text()).toContain('9007.19 万亿');
    expect(wrapper.text()).toContain('登记资产');
    expect(wrapper.text()).toContain('按小时');
    await vi.waitFor(() => expect(wrapper.findAllComponents(OverviewChart)).toHaveLength(3));
    const charts = wrapper.findAllComponents(OverviewChart);
    expect(charts[0]!.props('option')).toMatchObject({ yAxis: { minInterval: 1 }, series: [{ showSymbol: true }] });
    expect(charts[0]!.props('label')).toContain('9007199254740993');
    expect(charts[0]!.props('option')).toMatchObject({
      xAxis: { data: overview.events.trend.map(bucket => formatTime(bucket.key)) },
    });
    expect(charts[0]!.props('label')).toContain(formatTime(overview.window.start));
    expect(charts[1]!.props('option')).toMatchObject({ xAxis: { minInterval: 1 } });
    expect(charts[1]!.props('label')).toContain('http：10 条');
    const buttons = wrapper.findAll('button').filter(b => b.text().includes('查看分布'));
    await buttons[0]!.trigger('click');
    await flushPromises();
    expect(document.body.querySelector('.ant-modal')!.textContent).toMatch(/[高中低]危/);
    expect(document.body.querySelector('.ant-modal')!.textContent).not.toMatch(/high|medium|low/);
    await buttons[1]!.trigger('click');
    await flushPromises();
    expect(document.body.textContent).toContain('其他：2');
    expect(document.body.textContent).toContain('分布误差上界：1');
    await wrapper.find('.overview-metric').trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.query.start).toBe(overview.window.start);
    expect(router.currentRoute.value.query.end).toBe(overview.window.end);
    await click('态势大屏');
    expect(router.currentRoute.value.path).toBe('/overview/screen');
    request.mockRejectedValueOnce(new Error('服务不可用'));
    await click('刷新');
    expect(wrapper.text()).toContain('下方为上次成功观测的数据');
    await wrapper.findAll('.overview-metric')[1]!.trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.path).toBe('/inventory/list');
  });
  it('仅大屏使用投屏配色，切回总览时统计与图表标签不变', async () => {
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [{ path: '/:pathMatch(.*)*', component: { render: () => h('div') } }],
    });
    const wrapper = mount(OverviewWorkspace, {
      props: { screen: true },
      global: { plugins: [registerAnt, router] },
    });
    try {
      await vi.waitFor(() => expect(wrapper.findAllComponents(OverviewChart)).toHaveLength(3));
      const charts = wrapper.findAllComponents(OverviewChart);
      expect(wrapper.classes()).toContain('overview-screen');
      const labels = charts.map(chart => chart.props('label'));
      for (const [i, chart] of charts.entries())
        expect(chart.props('option')).toMatchObject({
          xAxis: { axisLabel: { color: palette.screenMuted } },
          yAxis: { axisLabel: { color: palette.screenMuted } },
          series: [{ itemStyle: { color: screenChartPalette[i] } }],
        });
      await wrapper.setProps({ screen: false });
      expect(wrapper.classes()).not.toContain('overview-screen');
      await vi.waitFor(() => expect(wrapper.findAllComponents(OverviewChart)).toHaveLength(3));
      const dashboard = wrapper.findAllComponents(OverviewChart);
      expect(dashboard.map(chart => chart.props('label'))).toEqual(labels);
      expect(dashboard[0]!.props('option')).toMatchObject({ series: [{ lineStyle: { color: palette.primary } }] });
    } finally {
      wrapper.unmount();
    }
  });
  it('空数据大屏不伪造流量，支持全屏的成功、退出与失败反馈', async () => {
    const empty: Overview = structuredClone(overview);
    empty.events.total = '0';
    empty.events.interval = 'day';
    empty.events.trend = [{ key: empty.window.start, count: '0' }];
    for (const name of ['severity', 'protocols', 'rules', 'sensors'] as const) empty.events[name].buckets = [];
    request.mockResolvedValue(empty);
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [{ path: '/:pathMatch(.*)*', component: { render: () => h('div') } }],
    });
    const wrapper = mount(OverviewWorkspace, {
      props: { screen: true },
      global: { plugins: [registerAnt, router] },
      attachTo: document.body,
    });
    await flushPromises();
    expect(wrapper.text()).toContain('态势大屏');
    expect(wrapper.text()).toContain('暂无已索引告警');
    expect(wrapper.text()).toContain('按天（UTC 日界）');
    expect(wrapper.text()).toContain('暂无告警趋势数据');
    expect(chartInit).not.toHaveBeenCalled();
    expect(wrapper.text()).toContain('暂无协议数据');
    expect(wrapper.text()).toContain('暂无规则命中数据');
    expect(wrapper.text()).toContain('暂无告警级别数据');
    await click('全屏展示');
    const enter = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(wrapper.element, 'requestFullscreen', { configurable: true, value: enter });
    await click('全屏展示');
    expect(enter).toHaveBeenCalledOnce();
    Object.defineProperty(document, 'fullscreenElement', { configurable: true, value: wrapper.element });
    const exit = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(document, 'exitFullscreen', { configurable: true, value: exit });
    await click('全屏展示');
    expect(exit).toHaveBeenCalledOnce();
    expect(wrapper.text()).toContain('退出全屏');
    exit.mockRejectedValueOnce(new Error('denied'));
    await click('退出全屏');
    expect(document.body.textContent).toContain('无法切换全屏');
    Object.defineProperty(document, 'fullscreenElement', { configurable: true, value: null });
    document.dispatchEvent(new Event('fullscreenchange'));
    await flushPromises();
    expect(wrapper.text()).toContain('全屏展示');
  });
  it('图表在选项变化及容器变化时更新，销毁释放图表与观测器', async () => {
    let callback!: ResizeObserverCallback;
    const disconnect = vi.fn();
    vi.stubGlobal(
      'ResizeObserver',
      class {
        constructor(cb: ResizeObserverCallback) {
          callback = cb;
        }
        observe() {}
        disconnect = disconnect;
      },
    );
    const wrapper = mount(OverviewChart, { props: { label: '告警趋势', option: { series: [] } } });
    expect(chartInit).toHaveBeenCalledOnce();
    expect(setOption).toHaveBeenCalledWith(
      expect.objectContaining({
        animation: false,
        aria: { enabled: true, label: { description: '告警趋势' } },
        tooltip: { renderMode: 'richText', confine: true },
      }),
      true,
    );
    callback([], {} as ResizeObserver);
    expect(resize).toHaveBeenCalledOnce();
    await wrapper.setProps({ option: { series: [{ type: 'line', data: [1] }] } });
    expect(setOption).toHaveBeenCalledTimes(2);
    await wrapper.setProps({ label: '共 9007199254740993 条告警' });
    expect(setOption).toHaveBeenLastCalledWith(
      expect.objectContaining({ aria: { enabled: true, label: { description: '共 9007199254740993 条告警' } } }),
      true,
    );
    expect(setOption).toHaveBeenCalledTimes(3);
    wrapper.unmount();
    expect(disconnect).toHaveBeenCalledOnce();
    expect(dispose).toHaveBeenCalledOnce();
  });
  it('统计下钻的固定时间在筛选、翻页与刷新时不滑动，非法窗口使用标准默认', async () => {
    request.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 20 });
    let alerts!: ReturnType<typeof useAlerts>;
    const wrapper = mount({
      setup() {
        alerts = useAlerts(overview.window);
        return () => h('div');
      },
    });
    await flushPromises();
    expect(alerts.inherited.value).toBe(true);
    alerts.refresh();
    await flushPromises();
    expect(request.mock.lastCall?.[1].body).toMatchObject(overview.window);
    alerts.page(2, 20);
    await flushPromises();
    expect(request.mock.lastCall?.[1].body).toMatchObject({ ...overview.window, page: 2 });
    alerts.search(
      { keyword: '', source_ip: '', destination_ip: '', protocol: '', method: '', path: '', severity: 'high' },
      0,
    );
    await flushPromises();
    expect(request.mock.lastCall?.[1].body).toMatchObject({ ...overview.window, severity: 'high' });
    alerts.search(
      { keyword: '', source_ip: '', destination_ip: '', protocol: '', method: '', path: '', severity: '' },
      999,
    );
    await flushPromises();
    expect(request.mock.lastCall?.[1].body.start).not.toBe(overview.window.start);
    wrapper.unmount();
    mount({
      setup() {
        alerts = useAlerts({ start: 'invalid', end: 'invalid' });
        return () => h('div');
      },
    });
    await flushPromises();
    expect(alerts.inherited.value).toBe(false);
  });
});

it('来源未送齐时展示已观测数与未送齐来源，全部确认后显示总数', async () => {
  const snapshot: Overview = structuredClone(overview);
  snapshot.events.total = '12';
  snapshot.alert_progress = {
    state: 'pending',
    expected: 2,
    confirmed: 1,
    pending: [
      {
        id: 'source_a',
        name: '办公网设备',
        last_delivery: snapshot.observed_at,
        declared_through: snapshot.window.end,
      },
    ],
  };
  request.mockResolvedValue(snapshot);
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/:pathMatch(.*)*', component: { render: () => h('div') } }],
  });
  const wrapper = mount(OverviewWorkspace, { global: { plugins: [registerAnt, router] } });
  try {
    await flushPromises();
    expect(wrapper.find('.overview-metric').text()).toContain('已观测 12 条');
    expect(wrapper.text()).toContain('办公网设备');
    expect(wrapper.text()).toContain('尚未确认');
    request.mockResolvedValue({ ...snapshot, alert_progress: { state: 'complete', expected: 2, confirmed: 2 } });
    await click('刷新', wrapper.element);
    expect(wrapper.find('.overview-metric').text()).toContain('共 12 条');
    expect(wrapper.text()).not.toContain('办公网设备');
  } finally {
    wrapper.unmount();
  }
});
