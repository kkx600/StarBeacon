import { beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { Select } from 'ant-design-vue';
import { createMemoryHistory, createRouter } from 'vue-router';
import { registerAnt } from '../packages/shared/src/ant';
import AttackSituation from '../platform/src/features/overview/AttackSituation.vue';
import AttackMap from '../platform/src/features/overview/AttackMap.vue';
import {
  flightOf,
  homePosition,
  readAttacks,
  savedHome,
  type AttackView,
} from '../platform/src/features/overview/attacks';
import { landRows } from '../platform/src/features/overview/worldLand';

const { request } = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('../platform/src/session', () => ({ session: { api: { request }, current: { value: { id: 'user_owned' } } } }));

const outside = {
  address: '8.8.8.8',
  public: true,
  location: { code: 'US', country: '美国' },
  position: { longitude: -97, latitude: 39 },
};
const inside = { address: '10.0.0.8', public: false };
const event = (id: string) => ({
  event_id: id,
  raw_sha256: 'a'.repeat(64),
  at: '2026-12-28T10:00:00Z',
  severity: 'high',
  rule: '扫描',
  source: outside,
  target: inside,
});
const view: AttackView = {
  observed_at: '2026-12-28T10:00:01Z',
  located: true,
  inbound: 1200,
  outbound: 3,
  origins: [
    { code: 'US', country: '美国', count: 1200, position: outside.position },
    { code: 'CN', country: '中国', province: '江苏省', count: 3, position: { longitude: 118.8, latitude: 32.1 } },
  ],
  events: [event('event_a')],
};
beforeEach(() => {
  request.mockReset();
  request.mockResolvedValue(view);
  localStorage.clear();
});
async function open() {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/:all(.*)*', component: { template: '<i/>' } }],
  });
  const wrapper = mount(AttackSituation, { global: { plugins: [registerAnt, router] }, attachTo: document.body });
  await flushPromises();
  return wrapper;
}

describe('攻击态势', () => {
  it('显示进出数量、地区和最近告警，点击打开对应告警', async () => {
    const wrapper = await open();
    expect(wrapper.get('dl').text()).toMatch(/涉及地区2.*外部进入1,200.*向外连接3/s);
    expect(wrapper.get('.attack-ranks').text()).toContain('江苏省');
    expect(wrapper.get('.attack-feed a').attributes('href')).toContain('alert=event_a');
    expect(wrapper.get('.attack-feed').text()).toContain('美国 → 本网络');
    expect(wrapper.get('canvas').attributes('aria-label')).toContain('涉及 2 个外部地区');
    await wrapper.findAll('.attack-views button')[1]!.trigger('click');
    expect(wrapper.findComponent(AttackMap).props('domestic')).toBe(true);
    await wrapper.findComponent(Select).setValue('上海', 'value');
    expect(savedHome()).toBe('上海');
    expect(wrapper.findComponent(AttackMap).props('home')).toEqual(homePosition('上海'));
  });
  it('读取失败保留上次结果并注明中断，没有归属地库时说明', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const wrapper = await open();
    request.mockRejectedValueOnce(new Error('统计超时'));
    await vi.advanceTimersByTimeAsync(10_500);
    expect(wrapper.get('.attack-live').text()).toBe('更新中断');
    expect(wrapper.get('.attack-feed').text()).toContain('美国');
    request.mockResolvedValue({ ...view, located: false, origins: [], events: [event('event_b'), event('event_a')] });
    await vi.advanceTimersByTimeAsync(10_500);
    expect(wrapper.text()).toContain('没有安装归属地库');
    expect(wrapper.findAll('.attack-feed li').map(item => item.attributes('data-new'))).toEqual(['true', undefined]);
    vi.useRealTimers();
  });
  it('首次读取失败和没有告警时给出说明', async () => {
    request.mockRejectedValueOnce(new Error('统计超时'));
    expect((await open()).get('.attack-note').text()).toBe('统计超时');
    request.mockResolvedValue({ ...view, origins: [], events: [] });
    expect((await open()).get('.attack-note').text()).toContain('没有外部地址参与');
  });
  it('校验返回内容，内网一端放在本网络位置', () => {
    for (const broken of [
      null,
      {},
      { ...view, inbound: 'x' },
      { ...view, origins: [{ count: 1 }] },
      { ...view, events: [{}] },
    ])
      expect(() => readAttacks(broken)).toThrow('没有完整返回');
    const home = homePosition('北京');
    expect(flightOf(event('a'), home)).toMatchObject({ from: outside.position, to: home });
    expect(flightOf({ ...event('a'), source: inside }, home)).toBeUndefined();
    expect(flightOf({ ...event('a'), source: { address: '2001:db8::1', public: true } }, home)).toBeUndefined();
    localStorage.setItem('starbeacon.attack-home', '不存在');
    expect(savedHome()).toBe('北京');
    expect(landRows).toHaveLength(93);
    expect(landRows.every(row => /^[0-9a-f]{60}$/.test(row))).toBe(true);
  });
});
