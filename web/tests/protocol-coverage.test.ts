import { beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils';
import { registerAnt } from '../packages/shared/src/ant';
import ProtocolCoverage from '../platform/src/features/sensors/ProtocolCoverage.vue';
import {
  countText,
  enabledCount,
  inconsistent,
  validProtocolCoverage,
} from '../platform/src/features/sensors/protocolCoverage';

const { request } = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('../platform/src/session', () => ({ session: { api: { request } } }));

const row = (protocol: string, enabled: number, disabled = 0, missing = 0) => ({
  protocol,
  name: protocol.toUpperCase(),
  recognition: { configured: enabled, ...(disabled ? { disabled } : {}) },
  transactions: { configured: enabled, ...(disabled ? { not_configured: disabled } : {}) },
  online_rules: { requires_validation: enabled },
  verified: 1,
  missing,
});
const page = (members?: unknown[]) => ({
  observed_at: '2026-12-29T00:00:00Z',
  sensors: 4,
  observed: 3,
  unobserved: [{ id: 'probe_old', name: '老探针', code: 'not_reported' }],
  versions: [{ version: '8.0.9', sensors: 3 }],
  protocols: [row('http', 3), row('modbus', 1, 1, 1)],
  ...(members ? { members } : {}),
});
const render = () =>
  mount(ProtocolCoverage, {
    props: { groups: [{ value: '', label: '全部分组' }] },
    global: { plugins: [registerAnt] },
    attachTo: document.body,
  });
const button = (wrapper: VueWrapper, label: string) =>
  wrapper
    .findAll('button')
    .find(item => item.text().replace(/\s/g, '') === label || item.attributes('aria-label') === label)!;

describe('协议能力汇总', () => {
  beforeEach(() => {
    request.mockReset();
  });

  it('区分启用数量、不一致和引擎没有的协议', () => {
    const modbus = row('modbus', 1, 1, 1);
    expect(enabledCount(modbus.recognition)).toBe(1);
    expect(inconsistent(modbus, 3)).toBe(true);
    expect(inconsistent(row('http', 3), 3)).toBe(false);
    expect(inconsistent(row('dnp3', 0, 3), 3)).toBe(false);
    expect(countText(modbus.recognition, 1)).toBe('已配置 1 台，已禁用 1 台，引擎没有这个协议 1 台');
    expect(validProtocolCoverage(page())).toBe(true);
    expect(validProtocolCoverage({ ...page(), observed: 5 })).toBe(false);
    expect(validProtocolCoverage({ ...page(), protocols: [{ ...row('http', 1), recognition: { other: 1 } }] })).toBe(
      false,
    );
  });

  it('筛选后查看不一致的协议和具体探针', async () => {
    request.mockImplementation((path: string) =>
      Promise.resolve(
        path.includes('protocol=modbus')
          ? page([
              {
                id: 'probe_a',
                name: '甲',
                engine_version: '8.0.9',
                recognition: 'configured',
                transactions: 'configured',
                verified: true,
              },
              {
                id: 'probe_b',
                name: '乙',
                engine_version: '8.0.9',
                recognition: 'disabled',
                transactions: 'not_configured',
              },
              { id: 'probe_c', name: '丙', engine_version: '8.0.9' },
            ])
          : page(),
      ),
    );
    const wrapper = render();
    try {
      await flushPromises();
      expect(wrapper.text()).toContain('4 台启用的探针，3 台已核实');
      expect(wrapper.text()).toContain('3 / 3 台启用');
      await wrapper.get('input[type="checkbox"]').setValue(true);
      expect(wrapper.text()).not.toContain('3 / 3 台启用');
      expect(wrapper.text()).toContain('1 / 3 台启用');
      await wrapper.get('#coverage-site').setValue(' 总部 ');
      await wrapper.get('form').trigger('submit');
      await flushPromises();
      expect(request).toHaveBeenLastCalledWith(
        `/protocol-coverage?${new URLSearchParams({ site: '总部' })}`,
        expect.anything(),
      );
      await button(wrapper, '查看 MODBUS 在各探针的状态').trigger('click');
      await flushPromises();
      const detail = document.body.textContent!;
      expect(detail).toContain('MODBUS 在各探针的状态');
      expect(detail).toContain('引擎没有这个协议');
      expect(detail.indexOf('probe_b')).toBeLessThan(detail.indexOf('probe_a'));
    } finally {
      wrapper.unmount();
    }
  });

  it('说明没有核实的原因，读取失败时可以重试', async () => {
    request.mockRejectedValueOnce(new Error('服务暂不可用')).mockResolvedValue(page());
    const wrapper = render();
    try {
      await flushPromises();
      expect(wrapper.text()).toContain('服务暂不可用');
      await wrapper.get('form').trigger('submit');
      await flushPromises();
      await button(wrapper, '1台尚未核实').trigger('click');
      await flushPromises();
      expect(document.body.textContent).toContain('还没有上报协议能力');
    } finally {
      wrapper.unmount();
    }
  });
});
