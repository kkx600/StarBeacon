import { afterEach, describe, expect, it, vi } from 'vitest';
import { DOMWrapper, flushPromises, mount, type VueWrapper } from '@vue/test-utils';
import { createMemoryHistory, createRouter, RouterView } from 'vue-router';
import { registerAnt } from '../packages/shared/src/ant';
import { platformRoutes } from '../platform/src/navigation';
import type { Hit, Hunt, Source, Sync } from '../platform/src/features/intelligence/intelligence';

const { request } = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('../platform/src/session', async () => {
  const { shallowRef } = await import('vue');
  return {
    session: {
      api: { request },
      current: shallowRef({ id: 'admin_intel', tenant_id: 'tenant_intel', role: 'admin', csrf_token: 'test' }),
    },
  };
});

const source: Source = {
  id: 'feed_stix',
  name: '演练情报源',
  owner: '安全运营组',
  revision: 1,
  state: 'active',
  license: '演练许可',
  residency: '隔离测试环境',
  trust: 'trusted',
  sharing: 'restricted',
  format: 'stix_2_1',
  has_credential: false,
  updated_at: '2026-11-30T00:00:00Z',
};
const job: Hunt = {
  id: 'hunt_fixture',
  start: '2026-11-29T00:00:00Z',
  end: '2026-11-29T01:00:00Z',
  dataset: 'alerts',
  source_id: source.id,
  state: 'succeeded',
  scanned: 2,
  hits: 1,
  coverage: { ip: 2, domain: 0 },
  created_at: '2026-11-30T00:00:00Z',
};
const hit: Hit = {
  id: 'ioc_fixture',
  source_id: source.id,
  upstream_id: 'indicator--preview',
  version: '2026-11-29T00:00:00Z',
  kind: 'cidr',
  indicator_value: '192.0.2.0/24',
  field: 'source.ip',
  value: '192.0.2.5',
  event_id: 'evt_intel',
  raw_sha256: 'a'.repeat(64),
  sensor_id: 'sensor_intel',
  registration_id: 'reg_intel',
  dataset: 'alerts',
  observed_at: '2026-11-29T00:30:00Z',
  current_state: 'withdrawn',
  assets: [{ id: 'asset_intel', revision: 4, field: 'source.ip', address: '192.0.2.5' }],
  case_id: 'case_intel',
};
let wrapper: VueWrapper | undefined;
async function start(path: string) {
  const router = createRouter({ history: createMemoryHistory(), routes: platformRoutes() });
  await router.push(path);
  await router.isReady();
  wrapper = mount(RouterView, { attachTo: document.body, global: { plugins: [registerAnt, router] } });
  await flushPromises();
  return { router, component: wrapper };
}
function body() {
  return new DOMWrapper(document.body);
}
async function click(text: string, scope: Pick<DOMWrapper<HTMLElement>, 'findAll'> = body()) {
  const button = scope.findAll('button').find(item => item.text().replace(/\s/g, '') === text);
  expect(button, `可操作入口 ${text}`).toBeDefined();
  await button!.trigger('click');
  await flushPromises();
}
afterEach(() => {
  wrapper?.unmount();
  wrapper = undefined;
  request.mockReset();
  document.body.replaceChildren();
});

describe('威胁情报工程工作区', () => {
  it('以独立编号列展示来源，试导入保留原文并要求明确提交', async () => {
    const document = '{\n  "type": "bundle", "objects": []\n}';
    const receipt: Sync = {
      id: 'sync_fixture',
      source_id: source.id,
      mode: 'incremental',
      revision: 2,
      state: 'succeeded',
      supported: 0,
      skipped: 0,
      withdrawn: 0,
      created_at: source.updated_at,
    };
    request.mockImplementation(async (url: string) => {
      if (url.endsWith('/preview')) return { supported: 0, skipped: 0, withdrawn: 0, items: [] };
      if (url.endsWith('/sync')) return receipt;
      if (url.startsWith('/intelligence/syncs?')) return { items: [receipt], total: 1 };
      return { items: [source], total: 1 };
    });
    const { router, component } = await start('/detection/intelligence');
    expect(router.currentRoute.value.path).toBe('/detection/intelligence/sources');
    expect(component.get('tr[data-row-key="feed_stix"] td').text()).toBe(source.id);
    await click('试导入');
    await body().get('textarea#intel-document').setValue(document);
    await click('试导入', body().get('.ant-modal'));
    expect(request).toHaveBeenCalledWith(
      `/intelligence/sources/${source.id}/preview`,
      expect.objectContaining({ body: { document } }),
    );
    expect(request.mock.calls.every(([url]) => !url.endsWith('/sync'))).toBe(true);
    expect(body().get('.ant-modal').text()).toContain('支持 0 项');
    await click('导入', body().get('.ant-modal'));
    await vi.waitFor(() => expect(router.currentRoute.value.path).toBe('/detection/intelligence/syncs'));
    expect(request).toHaveBeenCalledWith(
      `/intelligence/sources/${source.id}/sync`,
      expect.objectContaining({
        body: { document, expected_revision: 1, mode: 'incremental' },
        headers: { 'Idempotency-Key': expect.stringMatching(/^intel_/) },
      }),
    );
  }, 15000);

  it('同步记录显示本批计数并提示操作员继续增量同步', async () => {
    const receipt: Sync = {
      id: 'sync_batch',
      source_id: source.id,
      mode: 'incremental',
      revision: 3,
      state: 'succeeded',
      code: 'more_available',
      supported: 2000,
      skipped: 0,
      withdrawn: 0,
      created_at: source.updated_at,
    };
    request.mockImplementation(async (url: string) => {
      if (url.startsWith('/intelligence/syncs?')) return { items: [receipt], total: 1 };
      return { items: [source], total: 1 };
    });
    const { component } = await start('/detection/intelligence/syncs');
    await vi.waitFor(() => expect(component.text()).toContain('2000 / 0 / 0 · 本批已保存，可继续增量同步'));
  });

  it('在指标目录和详情区分显式后缀', async () => {
    const indicator = {
      upstream_id: 'upstream_suffix',
      source_id: source.id,
      version: source.updated_at,
      valid_from: source.updated_at,
      current_state: 'active',
      state: 'active',
      kind: 'domain_suffix',
      value: 'example.test',
    };
    request.mockImplementation(async (url: string) =>
      url.startsWith('/intelligence/indicators?') ? { items: [indicator], total: 1 } : { items: [source], total: 1 },
    );
    const { component } = await start('/detection/intelligence/indicators');
    await vi.waitFor(() => expect(component.get('tbody').text()).toContain('域名后缀'));
    await click('查看');
    expect(body().get('.ant-modal').text()).toContain('域名后缀');
  });

  it('回溯命中只加载该任务的结果并显示证据和案件入口', async () => {
    request.mockImplementation(async (url: string) => {
      if (url.startsWith('/intelligence/history?')) return { items: [job], total: 1 };
      if (url.startsWith('/intelligence/hits?')) return { items: [hit], total: 1 };
      return { items: [source], total: 1 };
    });
    const { router, component } = await start('/detection/intelligence/history');
    await component.get('tr[data-row-key="hunt_fixture"] a').trigger('click');
    await vi.waitFor(() => expect(router.currentRoute.value.query.job_id).toBe(job.id));
    await flushPromises();
    expect(request).toHaveBeenCalledWith(expect.stringContaining(`job_id=${job.id}`), expect.anything());
    expect(component.get('tr[data-row-key="ioc_fixture"]').text()).toContain('已撤销');
    await click('查看');
    expect(body().get('.ant-modal').text()).toContain('asset_intel · 修订 4');
    expect(body().get('.ant-modal').text()).toContain('CDN 和共享出口可能由多个业务共用同一 IP');
    expect(body().get('.ant-modal').text()).toContain(hit.raw_sha256);
    expect(body().get('.ant-modal a').attributes('href')).toBe('/incidents/investigation?incident_id=case_intel');
  }, 15000);
});
