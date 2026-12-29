import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { DOMWrapper, flushPromises, mount, type VueWrapper } from '@vue/test-utils';
import { type ShallowRef } from 'vue';
import { createMemoryHistory, createRouter } from 'vue-router';
import { ApiError } from '../packages/shared/src/api';
import { registerAnt } from '../packages/shared/src/ant';
import { readyConnector, validResponseHost } from '../packages/shared/src/response';
import { deviceCondition, usableDevice, type ResponseDevice } from '../packages/shared/src/responseDevices';
import type { Principal } from '../packages/shared/src/types';
import { goJSONDigest } from '../packages/shared/src/utils/goJSONDigest';
import { validEvaluation, orderedEvaluation } from '../platform/src/features/decisions/decisionEvaluations';
import { orderedPolicy } from '../platform/src/features/decisions/decisionPolicies';
import { sameIsolation, validIsolationBinding } from '../platform/src/features/decisions/isolation';
import HostIsolationDialog from '../platform/src/features/inventory/HostIsolationDialog.vue';
import InventoryDetail from '../platform/src/features/inventory/InventoryDetail.vue';
import InventoryForm from '../platform/src/features/inventory/InventoryForm.vue';
import { details, type EDRBinding, type InventoryRecord } from '../platform/src/features/inventory/inventory';
import { session } from '../platform/src/session';
import { responseEvaluation } from './decisionResponseFixtures';
import { deferred, principal } from './fixtures';

const { request } = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('../platform/src/session', async () => ({
  session: { api: { request }, current: (await import('vue')).shallowRef(null) },
}));
const user = session.current as ShallowRef<Principal | null>;
const wrappers: VueWrapper[] = [];
const hash = 'a'.repeat(64);
const binding: EDRBinding = {
  sensor_id: 'sensor_owned',
  registration_id: 'registration_owned',
  connector_id: 'connector_owned',
  device_id: 'device_owned',
  config_sha256: hash,
  protected: false,
  host_id: 'terminal_owned',
};
const id = 'task_' + 'b'.repeat(32);
const asset: InventoryRecord = {
  id: 'asset_owned',
  kind: 'assets',
  revision: 8,
  created_at: '2026-11-01T00:00:00Z',
  updated_at: '2026-11-02T00:00:00Z',
  data: {
    name: '夹具资产',
    active: true,
    owner: '',
    description: '',
    criticality: 'normal',
    network_domain: '验收',
    interfaces: [{ name: 'eth0', mac: '', ips: ['192.0.2.12'] }],
    edr: binding,
  },
};

function device(): ResponseDevice {
  const at = new Date().toISOString();
  return {
    ...binding,
    sensor_name: '受控探针',
    sensor_status: 'online',
    last_seen: at,
    host_observed_at: at,
    observed_at: at,
    observation: 'fresh',
    task_supported: false,
    qualification: 'verified',
    isolation_supported: true,
    status: 'ready',
    capabilities: ['isolate'],
    version: 'fixture/1',
    max_ttl_seconds: 60,
  };
}
function devicePage(path: string, items: ResponseDevice[] = [device()]) {
  const query = Object.fromEntries(
    [...new URLSearchParams(path.split('?')[1])].map(([key, value]) => [key, key === 'limit' ? Number(value) : value]),
  );
  return { query, items, next_cursor: '', observed_at: new Date().toISOString() };
}
const dom = () => new DOMWrapper(document.body);
const submit = async () => {
  await dom().get('form').trigger('submit');
  await flushPromises();
};
async function fillConsent() {
  await dom().get('textarea#edr-isolation-reason').setValue('  有界应急演练  ');
  await dom().get('input[type="checkbox"]').setValue(true);
}
async function renderDialog() {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', component: HostIsolationDialog },
      { path: '/response/actions', component: HostIsolationDialog },
    ],
  });
  await router.push('/');
  await router.isReady();
  const wrapper = mount(HostIsolationDialog, {
    props: { record: asset, binding },
    global: { plugins: [registerAnt, router] },
    attachTo: document.body,
  });
  wrappers.push(wrapper);
  await flushPromises();
  return wrapper;
}
beforeEach(() => {
  request.mockReset();
  user.value = principal;
  request.mockImplementation(async (path: string) =>
    path.includes('/response-connectors?') ? devicePage(path) : { items: [] },
  );
});
afterEach(() => {
  for (const wrapper of wrappers.splice(0)) wrapper.unmount();
});

describe('资产绑定和高影响隔离', () => {
  it('展示当前终端并区分隔离能力和普通封禁能力', () => {
    expect(details(asset)).toContainEqual({ label: 'EDR 终端编号', value: binding.host_id });
    const row = device();
    expect(deviceCondition(row)).toBe('ready');
    expect(usableDevice(row)).toBe(false);
    expect(usableDevice(row, Date.now(), 'isolate')).toBe(true);
    expect(usableDevice({ ...row, isolation_supported: false }, Date.now(), 'isolate')).toBe(false);
    expect(readyConnector({ ...row, capabilities: ['isolate', 'block'] })).toBe(false);
    const host = {
      asset_id: asset.id,
      asset_revision: asset.revision,
      host_id: binding.host_id,
      addresses: ['192.0.2.12', '2001:db8::1'],
    };
    expect(validResponseHost(host)).toBe(true);
    expect(validResponseHost({ ...host, addresses: [...host.addresses].reverse() })).toBe(false);
    expect(validResponseHost({ ...host, addresses: [] })).toBe(false);
    expect(validResponseHost({ ...host, extra: true })).toBe(true);
    expect(validResponseHost({ ...host, host_id: undefined })).toBe(false);
  });
  it('受理不明确时保留原确认、原修订和请求键，受理后跳转任务', async () => {
    request.mockImplementation(async (path: string) => {
      if (path.includes('/response-connectors?')) return devicePage(path);
      throw new ApiError(503, 'unavailable', '提交结果未知');
    });
    await renderDialog();
    await vi.waitFor(() => expect(dom().get('input#edr-isolation-ttl').attributes('aria-valuemax')).toBe('60'));
    await submit();
    expect(request).toHaveBeenCalledTimes(1);
    await fillConsent();
    await submit();
    expect(dom().text()).toContain('核对原提交');
    const original = request.mock.calls[1]?.[1];
    expect(request.mock.calls[1]?.[0]).toBe('/sensors/sensor_owned/response-tasks');
    expect(original.body).toEqual({
      kind: 'response.isolate',
      connector_id: binding.connector_id,
      config_sha256: hash,
      asset: { asset_id: asset.id, asset_revision: asset.revision },
      ttl_seconds: 60,
      reason: '有界应急演练',
      confirmed: true,
    });
    expect(dom().get('textarea#edr-isolation-reason').attributes('disabled')).toBeDefined();
    request.mockResolvedValueOnce({ id });
    await submit();
    expect(request.mock.calls[2]?.[1]).toMatchObject({ headers: original.headers, body: original.body });
    expect(dom().get('a').attributes('href')).toBe('/response/actions?task=' + id);
  });
  it('明确拒绝时清除请求键并防止换账号后继续原请求', async () => {
    const first = deferred<{ id: string }>();
    request.mockImplementation(async (path: string) =>
      path.includes('/response-connectors?') ? devicePage(path) : first.promise,
    );
    await renderDialog();
    await vi.waitFor(() => expect(dom().find('textarea#edr-isolation-reason').exists()).toBe(true));
    await fillConsent();
    await submit();
    first.reject(new ApiError(409, 'response_host_binding_changed', '绑定已变更'));
    await flushPromises();
    const rejected = request.mock.calls[1]?.[1];
    expect(dom().text()).toContain('绑定已变更');
    expect(dom().text()).not.toContain('核对原提交');
    const pending = deferred<{ id: string }>();
    request.mockImplementationOnce(() => pending.promise);
    await submit();
    const next = request.mock.calls[2]?.[1];
    expect(next.headers['Idempotency-Key']).not.toBe(rejected.headers['Idempotency-Key']);
    user.value = { ...principal, role: 'viewer' };
    await flushPromises();
    expect(next.signal.aborted).toBe(true);
    pending.resolve({ id });
    await flushPromises();
    expect(dom().find('a').exists()).toBe(false);
  });
  it('配置或注册代次变化时不显示隔离表单', async () => {
    request.mockImplementation(async (path: string) =>
      devicePage(path, [{ ...device(), registration_id: 'registration_new' }]),
    );
    await renderDialog();
    await vi.waitFor(() => expect(dom().text()).toContain('绑定修订已变化'));
    expect(dom().find('form').exists()).toBe(false);
  });
  it('旧绑定仍可维护保护状态，只接受稳定终端编号', async () => {
    request.mockImplementation(async (path: string) =>
      path.includes('/response-connectors?')
        ? devicePage(path, [{ ...device(), registration_id: 'registration_new' }])
        : { items: [], next_cursor: '' },
    );
    const form = mount(InventoryForm, {
      props: { kind: 'assets', record: asset, groups: [], pending: false, error: '' },
      global: { plugins: [registerAnt] },
      attachTo: document.body,
    });
    wrappers.push(form);
    await flushPromises();
    await dom().get('input#inventory-edr-host').setValue('显示名称');
    await submit();
    expect(dom().text()).toContain('填写稳定终端编号');
    expect(form.emitted('save')).toBeUndefined();
    await dom().get('input#inventory-edr-host').setValue(binding.host_id);
    await dom().get('#inventory-edr-protected').trigger('click');
    await submit();
    expect(form.emitted('save')?.[0]?.[0]).toMatchObject({ edr: { ...binding, protected: true } });
  });
  it('只对当前未保护资产和管理员开放人工隔离', async () => {
    const wrapper = mount(InventoryDetail, {
      props: { record: { ...asset, data: { ...asset.data, criticality: 'critical' } } },
      global: { plugins: [registerAnt] },
      attachTo: document.body,
    });
    wrappers.push(wrapper);
    await flushPromises();
    expect(dom().text()).not.toContain('隔离主机');
    await wrapper.setProps({ record: asset });
    expect(dom().text()).toContain('隔离主机');
    user.value = { ...principal, role: 'viewer' };
    await flushPromises();
    expect(dom().text()).not.toContain('隔离主机');
  });
  it('处置评估将设备、终端及资产修订纳入可复核摘要', async () => {
    const value = await responseEvaluation('approval');
    const isolation = { ...binding, asset_id: asset.id, asset_revision: asset.revision };
    expect(validIsolationBinding(isolation)).toBe(true);
    expect(sameIsolation(isolation, { ...isolation, asset_revision: isolation.asset_revision + 1 })).toBe(false);
    expect(sameIsolation(isolation, { ...isolation, protected: true })).toBe(false);
    expect(sameIsolation(isolation, { ...isolation })).toBe(true);
    value.policy.definition.candidate_action = 'isolate_host';
    value.policy.definition_sha256 = await goJSONDigest(orderedPolicy(value.policy.definition));
    value.result.definition_sha256 = value.policy.definition_sha256;
    value.result.candidate_action = 'isolate_host';
    value.result.target_ip = '';
    value.isolation = isolation;
    value.sha256 = await goJSONDigest(orderedEvaluation(value));
    await expect(validEvaluation(value, principal.tenant_id, principal.id)).resolves.toBe(true);
    await expect(
      validEvaluation(
        { ...value, isolation: { ...isolation, host_id: 'terminal_other' } },
        principal.tenant_id,
        principal.id,
      ),
    ).resolves.toBe(false);
  });
});
