import { beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { registerAnt } from '../packages/shared/src/ant';
import DataSourceCatalog from '../platform/src/features/data-sources/DataSourceCatalog.vue';
import type { Overview } from '../platform/src/features/data-sources/dataSources';

const { request } = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('../platform/src/session', () => ({ session: { api: { request }, current: { value: { id: 'admin_a' } } } }));
const at = '2026-12-01T06:20:00Z';
const source: Overview = {
  id: 'source_syslog',
  kind: 'syslog',
  source_key: 'receiver_a',
  name: '日志接收器',
  sensor_id: 'probe_a',
  registration_id: 'reg_a',
  network_domain: 'office',
  owner_id: 'admin_a',
  state: 'active',
  revision: 4,
  events_per_second: 100,
  bytes_per_second: 10_000,
  verified_at: at,
  updated_at: at,
  clock: 'estimated',
  mirror: null,
  quality: {
    records: 4,
    bytes: 400,
    missing_time: 1,
    missing_primary: 0,
    missing_secondary: 2,
    late: 2,
    out_of_order: 1,
    repeated: 0,
    sequence_gaps: '3',
    inferred_time: 3,
    skewed: 0,
    max_offset_ms: 1200,
  },
  source_gap: {
    state: 'listening',
    upstream_loss: 'unmeasurable',
    dropped: '1',
    rejected: '2',
    framing_errors: '0',
    observed_at: at,
  },
};

beforeEach(() => {
  request.mockReset();
  request.mockImplementation((_path, options) =>
    Promise.resolve(
      options?.method === 'POST'
        ? { ...source, revision: 5, state: 'paused' }
        : { items: [source], next_cursor: '', day: '2026-12-01' },
    ),
  );
});

describe('平台数据源中心', () => {
  it('停用发送当前修订并显示响应中的来源状态', async () => {
    const wrapper = mount(DataSourceCatalog, {
      props: { qualityView: false },
      global: { plugins: [registerAnt] },
      attachTo: document.body,
    });
    try {
      await flushPromises();
      expect(wrapper.text()).toContain('source_syslog');
      await wrapper
        .findAll('button')
        .find(button => button.text() === '查看')!
        .trigger('click');
      await flushPromises();
      Array.from(document.body.querySelectorAll('button'))
        .find(button => button.textContent?.replace(/\s/g, '') === '停用')!
        .click();
      await flushPromises();
      const form = Array.from(document.body.querySelectorAll('form')).find(el => el.textContent?.includes('确认停用'))!;
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await flushPromises();
      expect(request).toHaveBeenCalledWith(
        '/data-sources/source_syslog/change',
        expect.objectContaining({
          method: 'POST',
          body: { action: 'pause', expected_revision: 4 },
        }),
      );
      expect(
        Array.from(document.body.querySelectorAll('button')).some(
          button => button.textContent?.replace(/\s/g, '') === '启用',
        ),
      ).toBe(true);
    } finally {
      wrapper.unmount();
    }
  });
  it('独立呈现字段覆盖与接收器缺口', async () => {
    const wrapper = mount(DataSourceCatalog, {
      props: { qualityView: true },
      global: { plugins: [registerAnt] },
      attachTo: document.body,
    });
    try {
      await flushPromises();
      await wrapper.get('#source-quality-day').setValue('2026-11-29');
      await wrapper.get('form').trigger('submit');
      await flushPromises();
      expect(request.mock.lastCall?.[0]).toContain('day=2026-11-29');
      await wrapper
        .findAll('button')
        .find(button => button.text() === '查看')!
        .trigger('click');
      await flushPromises();
      const dialog = document.body.querySelector('[role="dialog"]')!;
      expect(dialog.textContent).toContain('25.0%（1／4）');
      expect(dialog.textContent).toContain('50.0%（2／4）');
      expect(dialog.textContent).toContain('所见序列跳号');
      expect(dialog.textContent).toContain('不可测量');
    } finally {
      wrapper.unmount();
    }
  });
});
