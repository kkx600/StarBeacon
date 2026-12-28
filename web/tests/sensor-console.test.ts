import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createMemoryHistory } from 'vue-router';
import { registerAnt } from '../packages/shared/src/ant';
import type { Sensor } from '../packages/shared/src/types';
import SensorTable from '../platform/src/features/sensors/SensorTable.vue';
import { connectionTitle, consoleHint } from '../platform/src/features/sensors/connection';

const sensor = (extra: Partial<Sensor> = {}): Sensor => ({
  id: 'sensor_owned',
  name: '机房探针',
  registration_id: 'registration_1',
  active: true,
  created_at: '2026-10-03T01:00:00Z',
  last_seen: '2026-10-03T01:00:00Z',
  health: {},
  status: 'online',
  metadata_revision: 1,
  ...extra,
});
const connection = {
  tls_version: 'TLS 1.3',
  cipher_suite: 'TLS_AES_128_GCM_SHA256',
  certificate_sha256: 'a'.repeat(64),
  certificate_expires_at: '2026-10-04T01:00:00Z',
  remote_address: '192.0.2.8:40000',
  connected_at: '2026-10-03T01:00:00Z',
};

describe('探针列表的加密状态与远程管理', () => {
  it('显示实际握手结果，只有建立管理通道的探针可以进入', async () => {
    const open = vi.spyOn(window, 'open').mockReturnValue(null);
    const wrapper = mount(SensorTable, {
      props: {
        items: [sensor({ connection, console: true }), sensor({ id: 'sensor_old', name: '旧版探针' })],
        admin: true,
        saving: false,
      },
      global: { plugins: [registerAnt] },
    });
    await flushPromises();
    const enter = (id: string) =>
      wrapper
        .get(`[data-row-key="${id}"]`)
        .findAll('button')
        .find(item => item.text() === '进入采集器')!;
    expect(wrapper.get('[data-row-key="sensor_owned"]').text()).toContain('TLS 1.3');
    expect(enter('sensor_old').attributes('disabled')).toBeDefined();
    await enter('sensor_owned').trigger('click');
    expect(open).toHaveBeenCalledWith('/collector/sensor_owned/', '_blank', 'noopener');
    await wrapper.setProps({ admin: false });
    expect(wrapper.text()).not.toContain('进入采集器');
    wrapper.unmount();
  });
  it('说明不能进入的原因', () => {
    expect(connectionTitle(sensor({ connection }))).toContain('双向证书验证');
    expect(connectionTitle(sensor())).toContain('未连接');
    expect(consoleHint(sensor({ status: 'offline' }))).toBe('探针不在线');
    expect(consoleHint(sensor())).toContain('没有建立管理通道');
    expect(consoleHint(sensor({ console: true }))).toContain('不需要再次登录');
  });
});

describe('平台随附的采集器页面', () => {
  const response = (value: unknown, status = 200) =>
    new Response(JSON.stringify(value), { status, headers: { 'Content-Type': 'application/json' } });
  beforeEach(() => {
    vi.resetModules();
    window.history.replaceState(null, '', '/collector/sensor_owned/network/interfaces');
  });
  afterEach(() => window.history.replaceState(null, '', '/'));

  it('接口走平台代理，沿用平台登录', async () => {
    const fetcher = vi.fn().mockResolvedValue(
      response({
        id: 'admin',
        tenant_id: 't',
        username: 'admin',
        role: 'admin',
        csrf_token: 'c',
        sensor: { id: 'sensor_owned', name: '机房探针' },
      }),
    );
    vi.stubGlobal('fetch', fetcher);
    const { consoleSensor, routeBase } = await import('../collector/src/console');
    const { session } = await import('../collector/src/session');
    const { createCollectorRouter } = await import('../collector/src/router');
    expect([consoleSensor, routeBase, session.api.prefix]).toEqual([
      'sensor_owned',
      '/collector/sensor_owned/',
      '/api/v1/sensors/sensor_owned/console',
    ]);
    const router = createCollectorRouter(createMemoryHistory(routeBase));
    await router.push('/access-denied');
    expect(String(fetcher.mock.calls[0]![0])).toBe('/api/v1/sensors/sensor_owned/console/auth/me');
    expect(session.current.value?.sensor?.name).toBe('机房探针');
  });
  it('管理通道未建立时说明原因，不显示采集器登录页', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(response({ code: 'console_disconnected', message: '采集器没有建立管理通道' }, 409)),
    );
    const { createCollectorRouter } = await import('../collector/src/router');
    const { routeBase } = await import('../collector/src/console');
    const router = createCollectorRouter(createMemoryHistory(routeBase));
    await router.push('/access-denied');
    expect(router.currentRoute.value.path).toBe('/unavailable');
  });
  it('采集器本机访问保持原有入口', async () => {
    window.history.replaceState(null, '', '/overview/status');
    const { consoleSensor, apiPrefix } = await import('../collector/src/console');
    expect([consoleSensor, apiPrefix]).toEqual(['', '/api/local/v1']);
  });
});
