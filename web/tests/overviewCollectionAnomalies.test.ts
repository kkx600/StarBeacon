import { flushPromises, mount } from '@vue/test-utils';
import { ref } from 'vue';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { registerAnt } from '../packages/shared/src/ant';
import type { Principal } from '../packages/shared/src/types';
import CollectionAnomalies from '../platform/src/features/overview/CollectionAnomalies.vue';
import {
  validCollection,
  type CollectionPage,
  type CollectionQueue,
} from '../platform/src/features/overview/collectionAnomalies';
import { deferred } from './fixtures';

const { request } = vi.hoisted(() => ({ request: vi.fn() }));
const viewer: Principal = { id: 'viewer', tenant_id: 'tenant', username: '值班员', role: 'viewer', csrf_token: 'csrf' };
const current = ref<Principal | null>(viewer);
vi.mock('../platform/src/session', () => ({
  session: {
    api: { request },
    get current() {
      return current;
    },
  },
}));
const window = { start: '2026-11-03T00:00:00Z', end: '2026-11-04T00:00:00Z' };
const snapshot = 'd'.repeat(64);
const observed = '2026-11-03T12:00:00Z';
function result(queue: CollectionQueue = 'open'): CollectionPage {
  return {
    definition: 'collection-anomalies.v1',
    tenant_id: 'tenant',
    window,
    queue,
    open: 1,
    recovered: 1,
    unverified: 1,
    observed: true,
    snapshot,
    page: 1,
    limit: 20,
    items: [
      {
        id: 'a'.repeat(64),
        sensor_id: 'mirror_probe',
        registration_id: 'registration',
        interface: 'mirror0',
        site: '办公出口',
        reason: 'mirror_source_missing',
        state: queue,
        first_recorded_at: '2026-11-01T00:00:00Z',
        last_recorded_at: observed,
        ...(queue === 'unverified' ? {} : { confirmed_open_at: window.start }),
        first_evidence_id: '1'.repeat(64),
        last_evidence_id: '2'.repeat(64),
      },
    ],
  };
}
const panel = () => mount(CollectionAnomalies, { props: { window }, global: { plugins: [registerAnt] } });
beforeEach(() => {
  current.value = { ...viewer };
  request.mockReset();
});

describe('证据采集异常', () => {
  it('三类明细沿用同一快照，恢复项保留确认时间与采样编号', async () => {
    request.mockImplementation((_path, { body }) => Promise.resolve(result(body.queue)));
    const w = panel();
    try {
      await flushPromises();
      expect(w.text()).toContain('期末待处理 1 项');
      await w
        .findAll('button')
        .find(b => b.text().includes('本期确认恢复'))!
        .trigger('click');
      await flushPromises();
      expect(request.mock.calls.at(-1)?.[1].body).toMatchObject({ ...window, queue: 'recovered', snapshot });
      expect(w.text()).toContain('镜像网卡缺失或链路断开');
      await w.get('button.record-link').trigger('click');
      await flushPromises();
      expect(document.body.textContent).toContain('确认恢复');
      expect(document.body.textContent).toContain('2'.repeat(64));
    } finally {
      w.unmount();
    }
  });
  it('仅旧记录时展示待核实，缺少采样的窗口和已核实为零分别显示', async () => {
    const p = result();
    p.open = 0;
    p.recovered = 0;
    p.observed = false;
    p.items = [];
    request.mockResolvedValue(p);
    const w = panel();
    try {
      await flushPromises();
      expect(w.text()).toContain('期末数量待核实');
      expect(w.text()).toContain('历史状态待核实（1）');
      expect(w.text()).not.toContain('期末待处理 0 项');
      request.mockImplementation((_path, { body }) =>
        Promise.resolve({
          ...p,
          unverified: 0,
          window: { start: body.start, end: body.end },
          observed: body.end === '2026-11-06T00:00:00Z',
        }),
      );
      await w.setProps({ window: { ...window, end: '2026-11-05T00:00:00Z' } });
      await flushPromises();
      expect(w.text()).toContain('暂无可核实的采集记录');
      await w.setProps({ window: { ...window, end: '2026-11-06T00:00:00Z' } });
      await flushPromises();
      expect(w.text()).toContain('期末待处理 0 项');
    } finally {
      w.unmount();
    }
  });
  it('资产组不查询租户探针，切换身份取消旧请求', async () => {
    const waiting = deferred<CollectionPage>();
    request.mockReturnValue(waiting.promise);
    const w = panel();
    try {
      await flushPromises();
      const signal = request.mock.calls[0][1].signal;
      current.value = { ...viewer, access: { permissions: ['observations.read'], asset_group_id: 'group_a' } };
      waiting.resolve(result());
      await flushPromises();
      expect(signal.aborted).toBe(true);
      expect(w.text()).toBe('');
      expect(request).toHaveBeenCalledTimes(1);
    } finally {
      w.unmount();
    }
  });
  it('拒绝跨租户、期末边界和与分类不符的回执', () => {
    const p = result('recovered');
    const valid = (v: unknown) => validCollection(v, 'tenant', window, 'recovered', 1, 20);
    expect(valid(p)).toBe(true);
    expect(valid({ ...p, tenant_id: 'other' })).toBe(false);
    expect(valid({ ...p, items: [{ ...p.items[0], last_recorded_at: window.end }] })).toBe(false);
    expect(valid({ ...p, items: [{ ...p.items[0], state: 'unverified' }] })).toBe(false);
  });
});
