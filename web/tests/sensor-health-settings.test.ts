import { flushPromises, mount, type VueWrapper } from '@vue/test-utils';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { shallowRef } from 'vue';
import { Form, InputNumber } from 'ant-design-vue';
import { ApiError } from '../packages/shared/src/api';
import { registerAnt } from '../packages/shared/src/ant';
import { defaultSensorThresholds } from '../packages/shared/src/sensorHealth';
import SensorHealthSettings from '../platform/src/features/settings/SensorHealthSettings.vue';
import { deferred, principal } from './fixtures';

const { request } = vi.hoisted(() => ({ request: vi.fn() }));
const user = shallowRef(principal);
vi.mock('../platform/src/session', () => ({
  session: {
    api: { request },
    get current() {
      return user;
    },
  },
}));
const initial = { ...defaultSensorThresholds, cpu: 73, revision: 7 };
let wrapper: VueWrapper;

function button(label: string) {
  return wrapper.findAll('button').find(item => item.text().replace(/\s/g, '') === label)!;
}
function edit(value: number | null) {
  wrapper.findAllComponents(InputNumber)[0]!.vm.$emit('update:value', value);
}
async function submit() {
  wrapper.getComponent(Form).vm.$emit('finish');
  await flushPromises();
}
const cpuInput = () => (wrapper.get('#health-cpu').element as HTMLInputElement).value;

beforeEach(() => {
  user.value = principal;
  request.mockReset().mockResolvedValue(initial);
  wrapper = mount(SensorHealthSettings, { global: { plugins: [registerAnt] } });
});
afterEach(() => wrapper.unmount());

describe('探针健康设置', () => {
  it('读取本租户阈值，恢复默认值后显式保存全部字段和预期修订', async () => {
    await flushPromises();
    expect(cpuInput()).toBe('73');
    expect(button('保存').attributes('disabled')).toBeDefined();
    await submit();
    expect(request).toHaveBeenCalledTimes(1);
    await button('恢复默认值').trigger('click');
    expect(cpuInput()).toBe('80');
    request.mockResolvedValueOnce({ ...defaultSensorThresholds, revision: 8 });
    await submit();
    expect(request).toHaveBeenLastCalledWith(
      '/sensor-health-thresholds',
      expect.objectContaining({
        method: 'PUT',
        body: { ...defaultSensorThresholds, expected_revision: 7 },
      }),
    );
    expect(wrapper.text()).toContain('探针健康阈值已保存');
    expect(button('保存').attributes('disabled')).toBeDefined();
  });

  it('拦截空字段，校验保存回执并处理其他管理员的修订冲突', async () => {
    await flushPromises();
    edit(null);
    await submit();
    expect(request).toHaveBeenCalledTimes(1);
    expect(wrapper.text()).toContain('填写全部阈值');
    edit(76);
    request.mockResolvedValueOnce({ ...initial, revision: 8 });
    await submit();
    expect(wrapper.text()).toContain('保存回执不完整');
    request.mockRejectedValueOnce(new ApiError(409, 'sensor_health_conflict', '阈值已变更'));
    await submit();
    expect(wrapper.text()).toContain('阈值已变更');
    expect(button('保存').attributes('disabled')).toBeDefined();
    const calls = request.mock.calls.length;
    await submit();
    expect(request).toHaveBeenCalledTimes(calls);
    request.mockResolvedValueOnce({ ...initial, revision: 8, cpu: 82 });
    await button('重新读取').trigger('click');
    await flushPromises();
    expect(cpuInput()).toBe('82');
    expect(wrapper.text()).not.toContain('探针健康阈值已保存');
  });

  it('错误读取可重试，切换权限会取消保存并忽略旧回执', async () => {
    await flushPromises();
    request.mockResolvedValueOnce({ ...initial, drop: 0.011 });
    await button('重新读取').trigger('click');
    await flushPromises();
    expect(wrapper.text()).toContain('未能完整返回');
    await button('重试').trigger('click');
    await flushPromises();
    expect(cpuInput()).toBe('73');
    edit(78);
    const pending = deferred<unknown>();
    request.mockReturnValueOnce(pending.promise);
    await submit();
    const signal = request.mock.lastCall![1].signal as AbortSignal;
    user.value = { ...principal, role: 'viewer' };
    await flushPromises();
    expect(signal.aborted).toBe(true);
    pending.resolve({ ...initial, revision: 8, cpu: 78 });
    await flushPromises();
    expect(wrapper.find('form').exists()).toBe(false);
    expect(wrapper.text()).toContain('无权管理探针健康阈值');
    expect(wrapper.text()).not.toContain('探针健康阈值已保存');
  });
});
