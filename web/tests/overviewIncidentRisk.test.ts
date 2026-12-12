import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import IncidentRisk from '../platform/src/features/overview/IncidentRisk.vue';
import {
  riskFactors,
  riskBand,
  validRiskPage,
  type RiskPage,
  type Queue,
} from '../platform/src/features/overview/incidentRisk';
import { registerAnt } from '../packages/shared/src/ant';
import { deferred } from './fixtures';

const { request, access } = vi.hoisted(() => ({ request: vi.fn(), access: { asset_group_id: 'group_a' } }));
vi.mock('../platform/src/session', () => ({
  session: {
    api: { request },
    current: { value: { tenant_id: 'tenant', id: 'viewer', role: 'viewer', access } },
  },
}));
const window = { start: '2026-11-15T01:00:00Z', end: '2026-11-16T01:00:00Z' };
const scope = { tenant_id: 'tenant', asset_group_id: 'group_a', organization_id: '', network_domain: '' };
function report(queue: Queue): RiskPage {
  const values = [
    [100, 100],
    [100, 100],
    [75, 75],
    [0, 100],
    [75, 75],
    [75, 75],
  ];
  if (queue === 'uncertain') values[0] = [75, 75];
  return {
    definition: 'soc-incident-risk.v1',
    scope,
    window,
    criticality: '',
    queue,
    high: 1,
    uncertain: 1,
    history_incomplete: false,
    snapshot: 'a'.repeat(64),
    page: 1,
    limit: 20,
    items: [
      {
        id: queue === 'high' ? 'case_a' : 'case_b',
        lower: queue === 'high' ? 80 : 73,
        upper: queue === 'high' ? 90 : 83,
        receipt: 'b'.repeat(64),
        factors: riskFactors.map(([key, , weight], i) => ({
          key,
          weight,
          lower: values[i][0],
          upper: values[i][1],
          reason: '已核对组内依据',
          references: ['asset/visible/1'],
        })),
      },
    ],
  };
}
const wrapper = () =>
  mount(IncidentRisk, { props: { window }, global: { plugins: [registerAnt] }, attachTo: document.body });
beforeEach(() => {
  request.mockReset();
  access.asset_group_id = 'group_a';
});
describe('待处理高风险事件', () => {
  it('在首屏保留已观测和证据不足数，展开与收起复用已核实的结果', async () => {
    request.mockResolvedValue(report('high'));
    const w = mount(IncidentRisk, { props: { window, mode: 'summary' }, global: { plugins: [registerAnt] } });
    try {
      await flushPromises();
      const button = w.get('button[aria-expanded="false"]');
      expect(button.text()).toContain('已观测');
      expect(button.text()).toContain('证据不足 1');
      expect(w.find('form').exists()).toBe(false);
      await button.trigger('click');
      expect(w.emitted('toggle')).toHaveLength(1);
      await w.setProps({ mode: 'detail' });
      expect(w.text()).toContain('80–90');
      await w.setProps({ mode: 'summary' });
      expect(w.text()).not.toContain('80–90');
      expect(request).toHaveBeenCalledTimes(1);
    } finally {
      w.unmount();
    }
  });
  it('队列、六项评分下钻与刷新使用同一授权和统计时点', async () => {
    request
      .mockResolvedValueOnce(report('high'))
      .mockResolvedValueOnce(report('uncertain'))
      .mockResolvedValueOnce(report('uncertain'));
    const w = wrapper();
    try {
      await flushPromises();
      expect(w.text()).toContain('已观测');
      expect(w.text()).not.toContain('核对期末前');
      expect(w.text()).toContain('80–90');
      await w.get('button[aria-pressed="false"]').trigger('click');
      await flushPromises();
      expect(w.text()).toContain('73–83');
      expect(w.text()).toContain('中至高');
      await w.get('button.ant-btn-link').trigger('click');
      await flushPromises();
      expect(document.body.textContent).toContain('已核对组内依据');
      expect(document.body.textContent).toContain('soc-incident-risk.v1');
      expect(document.body.textContent).toContain('asset/visible/1');
      for (const name of riskFactors) expect(document.body.textContent).toContain(name[1]);
      for (const [, opts] of request.mock.calls.slice(1))
        expect(opts.body).toMatchObject({ ...window, queue: 'uncertain', snapshot: 'a'.repeat(64) });
    } finally {
      w.unmount();
    }
  });
  it('整租户核对迟到来源，送齐后只在历史完整时显示完整总数', async () => {
    access.asset_group_id = '';
    const base = { ...report('high'), scope: { ...scope, asset_group_id: '' }, high: 0, items: [] };
    const sealed = { state: 'complete', confirmed: 2, expected: 2 };
    request
      .mockResolvedValueOnce({
        ...base,
        alert_progress: {
          state: 'pending',
          confirmed: 1,
          expected: 2,
          pending: [{ id: 'office', name: '办公区设备', declared_through: window.end }],
        },
      })
      .mockResolvedValueOnce({ ...base, alert_progress: sealed, history_incomplete: true })
      .mockResolvedValueOnce({ ...base, alert_progress: sealed });
    const w = wrapper();
    try {
      await flushPromises();
      expect(w.text()).toContain('办公区设备');
      expect(w.text()).toContain('已观测');
      expect(w.text()).toContain('暂未观测');
      await w.get('form').trigger('submit');
      await flushPromises();
      expect(w.text()).toContain('部分历史修订已缺失');
      expect(w.text()).not.toContain('完整总数');
      await w.get('form').trigger('submit');
      await flushPromises();
      expect(w.text()).toContain('完整总数');
      expect(w.text()).toContain('当前范围没有已确认');
      expect(w.text()).not.toContain('办公区设备');
    } finally {
      w.unmount();
    }
  });
  it('筛选变更会取消旧请求，禁止展示错组、失效快照和伪造的合计分', async () => {
    const old = deferred<RiskPage>();
    request.mockReturnValueOnce(old.promise);
    const w = wrapper();
    try {
      const signal = request.mock.calls[0][1].signal as AbortSignal;
      request.mockResolvedValueOnce({
        ...report('high'),
        scope: { ...scope, network_domain: '办公网' },
        high: 0,
        uncertain: 0,
        items: [],
      });
      await w.get('input[aria-label="风险统计网络域"]').setValue('办公网');
      await w.get('form').trigger('submit');
      await flushPromises();
      expect(signal.aborted).toBe(true);
      old.resolve(report('high'));
      await flushPromises();
      expect(w.text()).not.toContain('case_a');
      expect(w.text()).toContain('当前范围暂未观测');
      request.mockRejectedValueOnce(new Error('范围或证据已变化'));
      await w.get('button[aria-pressed="false"]').trigger('click');
      await flushPromises();
      expect(w.text()).toContain('范围或证据已变化');
    } finally {
      w.unmount();
    }
    expect([0, 4, 5, 20, 21, 79, 80, 95, 96, 100].map(riskBand)).toEqual([
      '极低',
      '极低',
      '低',
      '低',
      '中',
      '中',
      '高',
      '高',
      '极高',
      '极高',
    ]);
    for (const change of [
      { scope: { ...scope, asset_group_id: 'b' } },
      { items: [{ ...report('high').items[0], incident_revision: 2 }] },
      { items: [{ ...report('high').items[0], lower: 95 }] },
      {
        alert_progress: { state: 'pending', expected: 1, confirmed: 0, pending: [{ id: 'hidden', name: '组外来源' }] },
      },
    ]) {
      expect(validRiskPage({ ...report('high'), ...change }, scope, window, '', 'high', 1, 20)).toBe(false);
    }
  });
});
