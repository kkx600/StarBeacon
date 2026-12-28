import { shallowRef } from 'vue';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { InputNumber, Select } from 'ant-design-vue';
import { registerAnt } from '../packages/shared/src/ant';
import ListTable from '../packages/shared/src/components/ListTable.vue';
import ListFilters from '../packages/shared/src/components/ListFilters.vue';
import SensorField from '../packages/shared/src/components/SensorField.vue';
import StatePanel from '../packages/shared/src/components/StatePanel.vue';
import TimeRangeField from '../packages/shared/src/components/TimeRangeField.vue';
import UnitNumber from '../packages/shared/src/components/UnitNumber.vue';
import { sensorDirectory } from '../packages/shared/src/sensorDirectory';
import { alertLink } from '../platform/src/features/alerts/alertLink';

const plugins = [registerAnt];
const directory = () => {
  const names = shallowRef<ReadonlyMap<string, string>>(new Map());
  const load = vi.fn(async () => {
    names.value = new Map([['probe_office_01', '办公出口探针']]);
  });
  return { names, load };
};
afterEach(() => vi.useRealTimers());

describe('探针按名称选择和显示', () => {
  it('有目录时按名称选择，目录外的编号仍可保留，读不到目录时可直接填写', async () => {
    const source = directory();
    const wrapper = mount(SensorField, {
      props: { modelValue: 'probe_retired', label: '接入探针' },
      global: { plugins, provide: { [sensorDirectory as symbol]: source } },
    });
    await flushPromises();
    const select = wrapper.getComponent(Select);
    expect(select.props('options')).toEqual([
      { value: 'probe_retired', label: 'probe_retired' },
      { value: 'probe_office_01', label: '办公出口探针 · probe_office_01' },
    ]);
    select.vm.$emit('update:value', 'probe_office_01');
    select.vm.$emit('update:value', undefined);
    expect(wrapper.emitted('update:modelValue')).toEqual([['probe_office_01'], ['']]);
    const plain = mount(SensorField, { props: { modelValue: '', label: '接入探针' }, global: { plugins } });
    await plain.get('input').setValue('probe_typed');
    expect(plain.emitted('update:modelValue')).toEqual([['probe_typed']]);
  });
  it('列表中的探针列显示名称，编号留在提示里', async () => {
    const wrapper = mount(ListTable, {
      props: {
        columns: [{ title: '探针编号', dataIndex: 'sensor_id' }],
        dataSource: [
          { id: '1', sensor_id: 'probe_office_01' },
          { id: '2', sensor_id: 'probe_unknown' },
        ],
      },
      global: { plugins, provide: { [sensorDirectory as symbol]: directory() } },
    });
    await flushPromises();
    expect(wrapper.get('thead th').text()).toBe('探针');
    const cells = wrapper.findAll('tbody tr[data-row-key] td span');
    expect(cells.map(cell => [cell.text(), cell.attributes('title')])).toEqual([
      ['办公出口探针', 'probe_office_01'],
      ['probe_unknown', 'probe_unknown'],
    ]);
  });
});

describe('时间范围', () => {
  it('常用范围在提交时以当前时刻为准，自定义时间保持不变', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const now = new Date(2026, 9, 18, 9, 0, 0);
    vi.setSystemTime(now);
    const local = (value: Date) =>
      new Date(value.getTime() - value.getTimezoneOffset() * 60000).toISOString().slice(0, 19);
    const range = { start: local(new Date(now.getTime() - 86400000)), end: local(now) };
    const wrapper = mount(
      {
        components: { ListFilters, TimeRangeField },
        data: () => ({ range, submitted: '' }),
        template: `<form @submit.prevent="submitted = range.end"><ListFilters><TimeRangeField
          id-prefix="at" :max-hours="24" v-model:start="range.start" v-model:end="range.end" /></ListFilters></form>`,
      },
      { attachTo: document.body, global: { plugins } },
    );
    const select = wrapper.getComponent(Select);
    expect(select.props('value')).toBe(24);
    expect(select.props('options')!.map(item => item.label)).toEqual(['最近 1 小时', '最近 24 小时', '自定义时间']);
    vi.setSystemTime(new Date(now.getTime() + 600000));
    await wrapper.get('form').trigger('submit');
    expect(wrapper.vm.submitted).toBe(local(new Date(now.getTime() + 600000)));
    select.vm.$emit('update:value', 0);
    await flushPromises();
    await wrapper.get('#at-end').setValue('2026-10-01T00:00:00');
    await wrapper.get('form').trigger('submit');
    expect(new Date(wrapper.vm.submitted).getTime()).toBe(new Date('2026-10-01T00:00:00').getTime());
    wrapper.unmount();
  });
});

describe('带单位的数值', () => {
  const units = [
    { label: '分钟', factor: 60 },
    { label: '小时', factor: 3600 },
  ];
  it('按能整除的最大单位显示，换单位时保持所填数字并限制在范围内', async () => {
    const wrapper = mount(UnitNumber, { props: { modelValue: 7200, units, min: 60, max: 86400 }, global: { plugins } });
    expect(wrapper.getComponent(InputNumber).props('value')).toBe(2);
    expect(wrapper.getComponent(Select).props('value')).toBe(3600);
    wrapper.getComponent(InputNumber).vm.$emit('update:value', 3);
    expect(wrapper.emitted('update:modelValue')!.at(-1)).toEqual([10800]);
    await wrapper.setProps({ modelValue: 5400 });
    expect(wrapper.getComponent(InputNumber).props('value')).toBe(90);
    wrapper.getComponent(Select).vm.$emit('update:value', 3600);
    expect(wrapper.emitted('update:modelValue')!.at(-1)).toEqual([86400]);
  });
});

describe('状态面板与告警链接', () => {
  it('空状态给出下一步操作，读取失败始终提供重试', async () => {
    const wrapper = mount(StatePanel, {
      props: { empty: true, title: '还没有编排', action: '新建编排' },
      global: { plugins },
    });
    await wrapper.get('button').trigger('click');
    expect(wrapper.emitted('action')).toHaveLength(1);
    await wrapper.setProps({ error: '读取失败' });
    expect(wrapper.get('button').text().replace(/\s/g, '')).toBe('重试');
    await wrapper.get('button').trigger('click');
    expect(wrapper.emitted('retry')).toHaveLength(1);
  });
  it('告警链接带上编号和发生时间', () => {
    expect(alertLink('event_1', '2026-10-03T01:00:00Z')).toEqual({
      path: '/alerts/list',
      query: { alert: 'event_1', at: '2026-10-03T01:00:00Z' },
    });
  });
});
