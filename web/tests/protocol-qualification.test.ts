import { expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { Select } from 'ant-design-vue';
import { registerAnt } from '../packages/shared/src/ant';
import ProtocolQualificationPanel from '../platform/src/features/sensors/ProtocolQualificationPanel.vue';
import { click } from './fixtures';

const { request } = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('../platform/src/session', async () => ({
  session: { api: { request }, current: (await import('vue')).ref({ role: 'admin' }) },
}));

it('反样本预期和真实观测分别保留，缺证据的场景仍显示待验证', async () => {
  const revision = { engine_sha256: 'a'.repeat(64), config_sha256: 'b'.repeat(64), profile_sha256: 'c'.repeat(64) };
  const at = '2026-12-02T00:00:00Z';
  const base = { revisions: [revision], selected: revision, current_config: true, supplement: [] };
  const record = {
    ...revision,
    protocol: 'tls',
    scenario: 'encrypted',
    task_id: 'replay_fixture',
    state: 'not_observed',
    expectation: 'not_observed',
    recorded_at: at,
    sample_sha256: 'd'.repeat(64),
  };
  request.mockResolvedValueOnce({ ...base, items: [] });
  const wrapper = mount(ProtocolQualificationPanel, {
    props: { sensorId: 'probe_fixture', protocol: 'tls' },
    attachTo: document.body,
    global: { plugins: [registerAnt] },
  });
  await flushPromises();
  request.mockResolvedValueOnce({
    items: [
      {
        id: 'replay_fixture',
        kind: 'rules.replay',
        state: 'succeeded',
        created_at: at,
        receipt: { result: { protocol_observations: { http: { transactions: 1 } } } },
      },
    ],
  });
  await click('登记重放样本');
  for (const [label, value] of Object.entries({
    重放任务: 'replay_fixture',
    样本场景: 'encrypted',
    预期结果: 'not_observed',
  })) {
    wrapper
      .findAllComponents(Select)
      .find(s => s.attributes('aria-label') === label)!
      .vm.$emit('update:value', value);
  }
  await flushPromises();
  request.mockResolvedValueOnce(record).mockResolvedValueOnce({ ...base, items: [record] });
  await click('保存样本记录');
  expect(request.mock.calls.at(-2)).toEqual([
    '/sensors/probe_fixture/protocol-qualifications',
    expect.objectContaining({
      method: 'POST',
      body: expect.objectContaining({ expectation: 'not_observed', scenario: 'encrypted', task_id: 'replay_fixture' }),
    }),
  ]);
  expect(wrapper.text()).toContain('预期无观测');
  expect(wrapper.text()).toContain('已验证');
  expect(wrapper.text()).toContain('待验证');
  wrapper.unmount();
});
