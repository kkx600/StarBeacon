import { afterEach, expect, it, vi } from 'vitest';
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils';
import { Select } from 'ant-design-vue';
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
});

const evidence = (view: VueWrapper) =>
  view
    .findAllComponents(Select)
    .find(item => item.attributes('aria-label') === '取证对象' || item.props('placeholder')?.includes('按捕获时间'))
    ?.props('value');
async function open(archive = '', available = true, decryption = false) {
  const api = new ApiClient('/api/v1');
  const request = vi.spyOn(api, 'request').mockImplementation(async (path, options) => {
    if (path === '/packet-analysis/jobs') return job;
    if (path.endsWith('/packets/2')) return { ...frame, layers: [{ name: 'dns', display: 'DNS 查询' }] };
    if (path.includes('/packets?')) return { items: [frame], hits: 1 };
    if (path === '/packet-analysis/decryption/verify') {
      return { engine_version: '4.6.9', observed_at: job.created_at, findings: [{ ordinal: 9, protocol: 'http2' }] };
    }
    if (path === '/packet-analysis/mirror/compare') {
      const upstream = (options?.body as { upstream?: object })?.upstream;
      return {
        comparison: {
          start: job.created_at,
          end: job.expires_at,
          matched: 2,
          reference_only: 1,
          observed_only: 0,
          reference: { packets: 3, bytes: 310, truncated: 0, average_bps: 48_000_000 },
          observed: { packets: 3, bytes: 230, truncated: 1, average_bps: 42_000_000 },
          ...(upstream
            ? { upstream: { ...upstream, input_only: '4', output_only: '0', average_bps: 45_000_000 } }
            : {}),
        },
      };
    }
    return { items: [job], available, decryption_available: decryption };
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
  expect(evidence(wrapper)).toBe('packet_demo');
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

it('短期解密核验及镜像对比通过表单提交冻结来源', async () => {
  const { wrapper, request } = await open('packet_demo', true, true);
  async function begin(text: string) {
    const button = wrapper.findAll('button').find(item => item.text() === text);
    expect(button).toBeDefined();
    await button!.trigger('click');
    await flushPromises();
  }
  function enter(label: string, value: string) {
    const input = document.body.querySelector<HTMLInputElement>(`[role="dialog"] input[aria-label="${label}"]`)!;
    input.value = value;
    input.dispatchEvent(new Event('input', { bubbles: true }));
  }
  async function submit() {
    document.body.querySelector<HTMLFormElement>('[role="dialog"] form')!.dispatchEvent(
      new Event('submit', {
        bubbles: true,
        cancelable: true,
      }),
    );
    await flushPromises();
  }
  await begin('授权解密核验');
  enter('案件编号', 'fixture_case');
  enter('密钥引用', 'fixture_reference');
  await submit();
  expect(request).toHaveBeenCalledWith(
    '/packet-analysis/decryption/verify',
    expect.objectContaining({
      method: 'POST',
      body: { archive_id: 'packet_demo', case_id: 'fixture_case', key_reference: 'fixture_reference' },
    }),
  );
  expect(document.body.textContent).toContain('HTTP/2');
  document.body.querySelector<HTMLButtonElement>('[role="dialog"] button[aria-label="Close"]')!.click();
  await flushPromises();
  await begin('镜像对比');
  enter('参照归档编号', 'reference_demo');
  await submit();
  expect(request).toHaveBeenCalledWith(
    '/packet-analysis/mirror/compare',
    expect.objectContaining({
      method: 'POST',
      body: { reference_archive_id: 'reference_demo', observed_archive_id: 'packet_demo' },
    }),
  );
  expect(document.body.textContent).toContain('匹配 2 包');
  expect(document.body.textContent).toContain('48 Mbit/s');
  document.body.querySelector<HTMLDetailsElement>('[role="dialog"] details')!.open = true;
  enter('上游端口计数来源', '参照交换端口');
  enter('入口帧数差值', '104');
  enter('出口帧数差值', '100');
  enter('出口字节数差值', '45000');
  enter('测试带宽（bit/s）', '50000000');
  document.body
    .querySelectorAll<HTMLFormElement>('[role="dialog"] form')[1]!
    .dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  await flushPromises();
  expect(request).toHaveBeenLastCalledWith(
    '/packet-analysis/mirror/compare',
    expect.objectContaining({
      body: {
        reference_archive_id: 'reference_demo',
        observed_archive_id: 'packet_demo',
        upstream: {
          source: '参照交换端口',
          start: job.created_at,
          end: job.expires_at,
          input_frames: '104',
          output_frames: '100',
          output_octets: '45000',
          target_bps: '50000000',
        },
      },
    }),
  );
  expect(document.body.textContent).toContain('45 Mbit/s');
  expect(document.body.textContent).toContain('出口平均速率');
});

it('部分结果说明处理位置，可带入续查条件，并提示省略的协议树', async () => {
  const partial = {
    ...job,
    limit: { reason: 'output', through_ordinal: 5662 },
    source: { ...job.source, id: 'packet_big' },
  };
  const exported = { ...job, id: 'analysis_export', hits: 9, limit: { reason: 'export', through_ordinal: 7 } };
  const api = new ApiClient('/api/v1');
  vi.spyOn(api, 'request').mockImplementation(async path => {
    if (path.endsWith('/packets/2')) return { ...frame, layers_omitted: true };
    if (path.includes('/packets?')) return { items: [frame], hits: 1 };
    return { items: [partial, exported], available: true };
  });
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/', component: PacketAnalysisWorkspace }],
  });
  await router.push('/');
  wrapper = mount(PacketAnalysisWorkspace, {
    props: { api },
    global: { plugins: [router, registerAnt] },
    attachTo: document.body,
  });
  await flushPromises();
  const press = async (label: string) => {
    await wrapper!
      .findAll('button')
      .find(button => button.text() === label)!
      .trigger('click');
    await flushPromises();
  };
  expect(wrapper.text()).toContain('1（部分）');
  await press('查看');
  expect(wrapper.text()).toContain('结果达到大小上限，只处理到第 5662 号报文，其后的报文没有检查。');
  await press('填入续查条件');
  expect(evidence(wrapper)).toBe('packet_big');
  expect(wrapper.get<HTMLInputElement>('input[aria-label="显示过滤器"]').element.value).toBe('frame.number > 5662');
  await press('协议树');
  expect(wrapper.text()).toContain('frame.number == 2');
  expect(wrapper.text()).not.toContain('9（部分）');
  await wrapper
    .findAll('button')
    .filter(button => button.text() === '查看')
    .at(-1)!
    .trigger('click');
  await flushPromises();
  expect(wrapper.text()).toContain('下载文件只包含到第 7 号报文，逐包结果不受影响。');
});
