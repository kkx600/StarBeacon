import { flushPromises, mount } from '@vue/test-utils';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { registerAnt } from '../packages/shared/src/ant';
import RuleEntriesDialog from '../platform/src/features/rules/RuleEntriesDialog.vue';
import { click } from './fixtures';

const { request } = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('../platform/src/session', () => ({ session: { api: { request } } }));
const rulePackage = {
  id: 'pkg',
  name: '基础规则',
  revision: 3,
  engine_version: '8.0.7',
  sha256: 'a'.repeat(64),
  created_at: '2026-12-27T10:00:00Z',
};
const page = {
  items: [
    {
      sid: 2001219,
      revision: 20,
      message: 'SSH 扫描',
      protocol: 'tcp',
      classtype: 'attempted-recon',
      text: 'alert tcp any any -> any 22 (msg:"SSH 扫描"; sid:2001219; rev:20;)',
      hits: 1234,
      last_hit_at: '2026-12-27T10:00:00Z',
    },
    { sid: 2, revision: 1, message: '未命中', protocol: 'dns', text: 'alert dns any any -> any any (sid:2;)', hits: 0 },
  ],
  total: 2,
  rules: 53275,
  hit_rules: 41,
  page: 1,
  page_size: 20,
  classes: [{ name: 'attempted-recon', count: 900 }],
  hits_days: 7,
};
const text = () => document.body.textContent ?? '';

describe('规则明细', () => {
  beforeEach(() => request.mockReset().mockResolvedValue(page));

  it('显示总条数与命中数，按条件查询，点击名称查看原文', async () => {
    const wrapper = mount(RuleEntriesDialog, {
      props: { rulePackage, keyword: '2001219' },
      global: {
        plugins: [registerAnt],
        stubs: { RuleEditorField: { props: ['modelValue'], template: '<pre>{{ modelValue }}</pre>' } },
      },
      attachTo: document.body,
    });
    await flushPromises();
    expect(request.mock.lastCall?.[0]).toBe('/rule-packages/pkg/3/rules?page=1&page_size=20&keyword=2001219');
    expect(text()).toContain('共 53,275 条规则，近 7 天命中 41 条');
    expect(text()).toContain('1,234');
    await click('SSH扫描');
    expect(text()).toContain('sid:2001219; rev:20;');
    await click('重置');
    expect(request.mock.lastCall?.[0]).toBe('/rule-packages/pkg/3/rules?page=1&page_size=20');
    expect(text()).not.toContain('sid:2001219; rev:20;');
    request.mockRejectedValueOnce(new Error('统计未完成'));
    await click('查询');
    expect(text()).toContain('统计未完成');
    wrapper.unmount();
  });
});
