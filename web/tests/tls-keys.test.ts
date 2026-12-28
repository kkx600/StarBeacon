import { describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { registerAnt } from '../packages/shared/src/ant';
import type { ApiClient } from '../packages/shared/src/api';
import TlsKeysDrawer from '../platform/src/features/traffic/TlsKeysDrawer.vue';
import { click } from './fixtures';

const batch = {
  id: 'tlskeys_1',
  name: '办公网浏览器',
  keys: 4,
  created_by: 'admin',
  created_at: '2026-10-03T01:00:00Z',
  expires_at: '2026-11-02T01:00:00Z',
};

describe('TLS 会话密钥', () => {
  async function open(request: ReturnType<typeof vi.fn>) {
    const wrapper = mount(TlsKeysDrawer, {
      props: { api: { request } as unknown as ApiClient, open: true },
      attachTo: document.body,
      global: { plugins: [registerAnt] },
    });
    await flushPromises();
    return wrapper;
  }
  it('从文件读取密钥日志并导入，不在界面回显已保存的内容', async () => {
    const request = vi.fn(async (_path: string, options?: { method?: string }) =>
      options?.method === 'POST' ? { ...batch, skipped: 2 } : { items: [batch] },
    );
    const wrapper = await open(request);
    expect(document.body.textContent).toContain('仅凭镜像流量或服务器证书都无法还原');
    expect(document.body.textContent).toContain('办公网浏览器');
    const input = document.querySelector<HTMLInputElement>('input[type=file]')!;
    const file = new File(['CLIENT_RANDOM a b'], 'keys.log');
    Object.defineProperty(file, 'text', { value: () => Promise.resolve('CLIENT_RANDOM a b') });
    Object.defineProperty(input, 'files', { value: [file], configurable: true });
    Object.defineProperty(input, 'value', { value: '', writable: true });
    input.dispatchEvent(new Event('change'));
    await flushPromises();
    await click('导入');
    await flushPromises();
    const [path, options] = request.mock.calls.find(([, value]) => value?.method === 'POST')!;
    expect(path).toBe('/tls-keys');
    expect(options).toMatchObject({ body: { name: 'keys.log', content: 'CLIENT_RANDOM a b', days: 30 } });
    expect(document.querySelector('textarea')!.value).toBe('');
    expect(wrapper.emitted('changed')).toHaveLength(1);
    wrapper.unmount();
  });
  it('内容无效时保留输入并说明原因', async () => {
    const request = vi.fn(async (_path: string, options?: { method?: string }) => {
      if (options?.method === 'POST') throw new Error('内容不是有效的 TLS 会话密钥日志');
      return { items: [] };
    });
    const wrapper = await open(request);
    expect(document.body.textContent).toContain('还没有导入会话密钥');
    const set = (selector: string, value: string) => {
      const target = document.querySelector<HTMLInputElement | HTMLTextAreaElement>(selector)!;
      target.value = value;
      target.dispatchEvent(new Event('input'));
    };
    set('.tls-form input[type=text]', '测试');
    set('.tls-form textarea', 'x');
    await flushPromises();
    await click('导入');
    await flushPromises();
    expect(document.body.textContent).toContain('内容不是有效的 TLS 会话密钥日志');
    expect(document.querySelector('textarea')!.value).toBe('x');
    expect(wrapper.emitted('changed')).toBeUndefined();
    wrapper.unmount();
  });
});
