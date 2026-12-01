import { afterEach, expect, it, vi } from 'vitest';
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils';
import { createMemoryHistory, createRouter } from 'vue-router';
import PacketAnalysisWorkspace from '../platform/src/features/traffic/PacketAnalysisWorkspace.vue';
import { ApiClient } from '../packages/shared/src/api';
import { registerAnt } from '../packages/shared/src/ant';

const job = {
  id: 'pcap_job',
  state: 'completed',
  profile: 'tshark-4.6.9-offline-v1',
  source: { id: 'packet_demo', kind: 'archive', version: 'version_a', raw_sha256: 'a'.repeat(64) },
  hits: 1,
  created_at: '2026-12-01T00:55:00Z',
  expires_at: '2027-01-01T00:00:00Z',
};
const frame = {
  ordinal: 2,
  original_ordinal: '9',
  section_id: 0,
  interface_id: 1,
  linktype: 101,
  captured_at: '2026-12-01T00:55:00.123456789Z',
  observed_direction: 'unknown',
  data_offset: '210',
  record_offset: '182',
  captured_length: 39,
  original_length: 39,
  timestamp_resolution: '10^-9',
  protocols: ['ip', 'dns'],
};
let wrapper: VueWrapper | undefined;
afterEach(() => {
  wrapper?.unmount();
  wrapper = undefined;
  document.body.innerHTML = '';
});

async function open(archive = '', available = true) {
  const api = new ApiClient('/api/v1');
  const request = vi.spyOn(api, 'request').mockImplementation(async path => {
    if (path === '/packet-analysis/jobs') return job;
    if (path.endsWith('/packets/2')) return { ...frame, layers: [{ name: 'dns', display: 'DNS 查询' }] };
    if (path.includes('/packets?')) return { items: [frame], hits: 1 };
    return { items: [job], available };
  });
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/', component: PacketAnalysisWorkspace }],
  });
  await router.push({ path: '/', query: archive ? { archive } : {} });
  wrapper = mount(PacketAnalysisWorkspace, {
    props: { api },
    global: { plugins: [router, registerAnt] },
    attachTo: document.body,
  });
  await flushPromises();
  return { wrapper, request };
}

it('保留归档来源并从独立逐包结果显示原序号和精确时间', async () => {
  const { wrapper, request } = await open('packet_demo');
  const source = wrapper.get<HTMLInputElement>('input[aria-label="证据编号"]');
  expect(source.element.value).toBe('packet_demo');
  await wrapper.get('form').trigger('submit');
  await flushPromises();
  expect(request).toHaveBeenCalledWith(
    '/packet-analysis/jobs',
    expect.objectContaining({
      method: 'POST',
      body: { archive_id: 'packet_demo', filter: '' },
      headers: { 'Idempotency-Key': expect.any(String) },
    }),
  );
  expect(wrapper.text()).toContain(frame.captured_at);
  expect(wrapper.text()).toContain('未采集');
  const inspect = wrapper.findAll('button').find(button => button.text() === '协议树');
  expect(inspect).toBeDefined();
  await inspect!.trigger('click');
  await flushPromises();
  expect(wrapper.text()).toContain('DNS 查询');
  expect(wrapper.text()).toContain('210 字节');
  expect(wrapper.text()).toContain('原包序号');
});

it('锁版解析服务未就绪时禁止提交且仍呈现已有任务', async () => {
  const { wrapper, request } = await open('packet_demo', false);
  expect(wrapper.text()).toContain('TShark 4.6.9 离线解析服务未就绪');
  expect(wrapper.text()).toContain('已完成');
  expect(wrapper.get('button[type="submit"]').attributes('disabled')).toBeDefined();
  await wrapper.get('form').trigger('submit');
  expect(request).not.toHaveBeenCalledWith('/packet-analysis/jobs', expect.anything());
});
