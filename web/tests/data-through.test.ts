import { describe, expect, it } from 'vitest';
import { mount } from '@vue/test-utils';
import { registerAnt } from '../packages/shared/src/ant';
import DataThroughNote from '../platform/src/features/overview/DataThroughNote.vue';
import type { DataThrough } from '../platform/src/features/overview/overview';

const at = '2026-12-29T09:30:00Z';
const show = (value: DataThrough) =>
  mount(DataThroughNote, { props: { value }, global: { plugins: [registerAnt] }, attachTo: document.body });

describe('数据完整性说明', () => {
  it('区分已送齐、平台处理中、探针落后和没有探针', () => {
    const complete = show({ at, complete: true, count: 0 });
    expect(complete.text()).toContain('数据完整至 2026-12-29');
    expect(complete.attributes('data-complete')).toBeDefined();
    expect(show({ at, complete: false, indexing: true, count: 0 }).text()).toContain('平台正在处理');
    expect(show({ at: null, complete: false, count: 0 }).text()).toContain('还没有启用的探针');
    const limited = show({ at, complete: false, count: 2 });
    expect(limited.text()).toContain('有 2 台探针的数据没有送齐');
    expect(limited.find('button').exists()).toBe(false);
  });

  it('可以查看落后的探针及其数据截止时间', async () => {
    const wrapper = show({
      at,
      complete: false,
      count: 12,
      behind: [{ id: 'a', name: '机房出口', state: 'offline', at }],
    });
    await wrapper.get('button').trigger('click');
    await new Promise(resolve => setTimeout(resolve, 50));
    expect(document.body.textContent).toContain('机房出口离线，数据到 2026-12-29');
    expect(document.body.textContent).toContain('另有 11 台');
  });
});
