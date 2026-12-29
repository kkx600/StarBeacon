import { describe, expect, it } from 'vitest';
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils';
import { Select } from 'ant-design-vue';
import { registerAnt } from '../packages/shared/src/ant';
import PacketRetentionEditor from '../packages/shared/src/components/PacketRetentionEditor.vue';
import {
  normalizePort,
  normalizePrefix,
  retentionRulesProblem,
  sameRetentionPolicy,
  validRetentionPolicy,
  type PacketRetentionChange,
  type PacketRetentionObservation,
  type PacketRetentionPolicy,
} from '../packages/shared/src/packetRetention';

const policy: PacketRetentionPolicy = {
  network_domain: 'test_domain',
  revision: 2,
  mode: 'full',
  encrypted_bytes: 16384,
  plain_bytes: 65536,
  dedup_millis: 50,
};
const observation = (rules?: PacketRetentionPolicy['rules']): PacketRetentionObservation => ({
  policy: rules ? { ...policy, rules } : policy,
  sha256: 'a'.repeat(64),
  origin: 'file',
});
const editor = (rules?: PacketRetentionPolicy['rules'], supported = true) =>
  mount(PacketRetentionEditor, {
    props: { observation: observation(rules), rulesSupported: supported },
    global: { plugins: [registerAnt] },
  });
const button = (wrapper: VueWrapper, label: string, index = 0) =>
  wrapper.findAll('button').filter(item => item.text().replace(/\s/g, '') === label)[index]!;
const select = (wrapper: VueWrapper, id: string) =>
  wrapper.findAllComponents(Select).find(item => item.props('id') === id)!;
async function set(wrapper: VueWrapper, id: string, value: unknown) {
  select(wrapper, id).vm.$emit('update:value', value);
  await flushPromises();
}
async function submit(wrapper: VueWrapper) {
  await wrapper.get('form').trigger('submit');
  await flushPromises();
  return wrapper.emitted<[PacketRetentionChange]>('save')?.at(-1)?.[0].policy.rules;
}

describe('自定义存储规则', () => {
  it.each([
    ['192.0.2.7', '192.0.2.7/32'],
    ['10.20.33.44/12', '10.16.0.0/12'],
    ['0.0.0.0/0', '0.0.0.0/0'],
    ['2001:DB8:0:0::1', '2001:db8::1/128'],
    ['2001:db8:abcd:ef01::/52', '2001:db8:abcd:e000::/52'],
    ['::/0', '::/0'],
    ['192.0.2.256', undefined],
    ['192.0.2', undefined],
    ['192.0.2.0/33', undefined],
    ['192.0.2.0/24/8', undefined],
    ['2001:db8::/129', undefined],
    ['example.com', undefined],
    ['', undefined],
  ])('网段 %s 统一为 %s', (input, expected) => expect(normalizePrefix(input)).toBe(expected));

  it.each([
    ['443', '443'],
    [' 8000 - 8100 ', '8000-8100'],
    ['80-80', '80'],
    ['90-80', undefined],
    ['0', undefined],
    ['65536', undefined],
    ['http', undefined],
  ])('端口 %s 统一为 %s', (input, expected) => expect(normalizePort(input)).toBe(expected));

  it('校验与采集器一致，规则顺序参与比较', () => {
    const rules: PacketRetentionPolicy['rules'] = [
      { ports: ['443'], protocols: ['tls'], keep: 'prefix', bytes: 4096 },
      { networks: ['192.0.2.0/24'], keep: 'none' },
    ];
    expect(validRetentionPolicy({ ...policy, rules })).toBe(true);
    expect(sameRetentionPolicy({ ...policy, rules }, { ...policy, rules: structuredClone(rules) })).toBe(true);
    expect(sameRetentionPolicy({ ...policy, rules }, { ...policy, rules: rules.toReversed() })).toBe(false);
    expect(sameRetentionPolicy({ ...policy, rules }, policy)).toBe(false);
    for (const [rule, problem] of [
      [{ keep: 'all' }, '至少填写'],
      [{ ports: ['443'], keep: 'drop' }, '处理方式'],
      [{ ports: ['443'], keep: 'prefix', bytes: 100 }, '保留大小'],
      [{ ports: ['443'], keep: 'all', bytes: 4096 }, '保留大小'],
      [{ protocols: ['tls'], keep: 'none' }, '网段和端口'],
      [{ protocols: ['dns'], keep: 'all' }, '不支持的协议'],
      [{ networks: ['192.0.2.1/24'], keep: 'all' }, '192.0.2.1/24'],
      [{ ports: ['443', '443'], keep: 'all' }, '不能重复'],
    ] as const)
      expect(retentionRulesProblem([rule])).toContain(problem);
    expect(retentionRulesProblem(Array(33).fill({ ports: ['53'], keep: 'all' }))).toContain('最多 32 条');
    const ports = (from: number) => Array.from({ length: 100 }, (_, index) => String(from + index));
    expect(
      retentionRulesProblem([
        { ports: ports(1000), keep: 'all' },
        { ports: ports(2000), keep: 'all' },
      ]),
    ).toContain('合计最多');
  });

  it('添加、填写、排序和移除规则后按顺序提交', async () => {
    const wrapper = editor();
    try {
      expect(wrapper.find('#retention-protect').exists()).toBe(false);
      await button(wrapper, '添加规则').trigger('click');
      expect(wrapper.find('#retention-protect').exists()).toBe(true);
      expect(await submit(wrapper)).toBeUndefined();
      expect(wrapper.text()).toContain('规则 1：至少填写网段、端口或协议中的一项');
      await set(wrapper, 'retention-rule-networks-0', ['192.0.2.9/24', '198.51.100.7']);
      await set(wrapper, 'retention-rule-protocols-0', ['tls']);
      await set(wrapper, 'retention-rule-keep-0', 'prefix');
      await button(wrapper, '添加规则').trigger('click');
      await set(wrapper, 'retention-rule-ports-1', ['873', '8000 - 8100']);
      await set(wrapper, 'retention-rule-keep-1', 'metadata');
      await button(wrapper, '上移', 1).trigger('click');
      expect(await submit(wrapper)).toEqual([
        { ports: ['873', '8000-8100'], keep: 'metadata' },
        { networks: ['192.0.2.0/24', '198.51.100.7/32'], protocols: ['tls'], keep: 'prefix', bytes: 1048576 },
      ]);
      await button(wrapper, '移除', 0).trigger('click');
      expect(await submit(wrapper)).toHaveLength(1);
    } finally {
      wrapper.unmount();
    }
  });

  it('改为不写入磁盘时清除协议条件并说明后果', async () => {
    const wrapper = editor([{ ports: ['873'], protocols: ['tcp'], keep: 'prefix', bytes: 4096 }]);
    try {
      await set(wrapper, 'retention-rule-keep-0', 'none');
      expect(wrapper.text()).toContain('之后命中告警也没有原包');
      expect(select(wrapper, 'retention-rule-protocols-0').props('disabled')).toBe(true);
      expect(await submit(wrapper)).toEqual([{ ports: ['873'], keep: 'none' }]);
    } finally {
      wrapper.unmount();
    }
  });

  it('旧版采集器提示升级，不能添加规则', () => {
    const wrapper = editor(undefined, false);
    expect(wrapper.text()).toContain('自定义存储规则需要升级采集器后使用');
    expect(button(wrapper, '添加规则')).toBeUndefined();
    wrapper.unmount();
  });
});
