import { flushPromises, mount } from '@vue/test-utils';
import { nextTick } from 'vue';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ListTable from '../packages/shared/src/components/ListTable.vue';
import RefreshControl from '../packages/shared/src/components/RefreshControl.vue';
import StatePanel from '../packages/shared/src/components/StatePanel.vue';
import { registerAnt } from '../packages/shared/src/ant';
import { refreshing, refreshSeconds, setRefreshSeconds } from '../packages/shared/src/refresh';
import { collapsedColumns, fitColumns } from '../packages/shared/src/tableColumns';

const global = { plugins: [registerAnt] };
const columns = [
  { title: '规则编号', dataIndex: 'id', width: 140 },
  { title: '规则名称', dataIndex: 'name', width: 200 },
  { title: '修订', dataIndex: 'revision', width: 80 },
  { title: '保存时间', dataIndex: 'at', width: 180, optional: 3 },
  { title: '操作', key: 'action', width: 120, fixed: 'right' as const },
];

describe('列表列设置', () => {
  let width = 0;
  beforeEach(() => {
    localStorage.clear();
    vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockImplementation(() => width);
  });
  const titles = (wrapper: ReturnType<typeof mount>) => wrapper.findAll('thead th').map(cell => cell.text());

  it('按版本、编号、次要列的顺序收起，放得下时全部显示', () => {
    expect([...collapsedColumns(columns, 720)]).toEqual([]);
    expect([...collapsedColumns(columns, 640)]).toEqual(['revision']);
    expect([...collapsedColumns(columns, 500)]).toEqual(['revision', 'id']);
    expect([...collapsedColumns(columns, 400)]).toEqual(['revision', 'id', 'at']);
    expect([...collapsedColumns(columns, 0)]).toEqual([]);
    // 没有名称类列时保留第一个编号，否则无法辨认记录。
    const bare = [{ title: '投递编号' }, { title: '来源编号' }, { title: '状态' }];
    expect([...collapsedColumns(bare, 100)]).toEqual(['来源编号']);
  });
  it('略微超宽时先压缩可省略的列，仍不够才由全部列分担', () => {
    const fields = [
      { title: '名称', width: 200, ellipsis: true },
      { title: '时间', width: 150 },
      { title: '操作', width: 100, fixed: 'right' },
    ];
    const widths = (room: number) => fitColumns(fields, room).map(column => column.width);
    expect(widths(500)).toEqual([200, 150, 100]);
    expect(widths(400)).toEqual([150, 150, 100]);
    expect(widths(342)).toEqual([117, 135, 90]);
    expect(fitColumns([{ width: 100 }, { width: 100 }], 180).map(column => column.width)).toEqual([90, 90]);
  });

  it('用户选择覆盖自动收起，重新打开后保留，可恢复默认', async () => {
    width = 500;
    const options = { props: { columns, dataSource: [], scroll: { x: 720 } }, global, attachTo: document.body };
    const wrapper = mount(ListTable, options);
    await nextTick();
    expect(titles(wrapper)).toEqual(['规则名称', '保存时间', '操作']);
    await wrapper.get('[aria-label="选择显示的列"]').trigger('click');
    await flushPromises();
    const choice = (name: string) =>
      [...document.body.querySelectorAll<HTMLElement>('.list-table-options label')].find(e => e.textContent === name)!;
    choice('修订').querySelector('input')!.click();
    choice('保存时间').querySelector('input')!.click();
    await flushPromises();
    expect(titles(wrapper)).toEqual(['规则名称', '修订', '操作']);
    const reopened = mount(ListTable, options);
    await nextTick();
    expect(titles(reopened)).toEqual(['规则名称', '修订', '操作']);
    document.body.querySelector<HTMLButtonElement>('.list-table-options button')!.click();
    await flushPromises();
    expect(titles(wrapper)).toEqual(['规则名称', '保存时间', '操作']);
    expect(localStorage.length).toBe(0);
  });
});

describe('统一刷新', () => {
  beforeEach(() => {
    localStorage.clear();
    setRefreshSeconds(10);
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval', 'Date'] });
  });
  afterEach(() => {
    vi.useRealTimers();
    refreshing.value = false;
  });

  it('按间隔刷新，读取中、有弹窗或页面隐藏时跳过，关闭后停止', async () => {
    const wrapper = mount(RefreshControl, { props: { loading: false }, global });
    const count = () => wrapper.emitted('refresh')?.length ?? 0;
    vi.advanceTimersByTime(10_000);
    expect(count()).toBe(1);
    await wrapper.setProps({ loading: true });
    vi.advanceTimersByTime(20_000);
    expect(count()).toBe(1);
    await wrapper.setProps({ loading: false });
    const modal = document.body.appendChild(
      Object.assign(document.createElement('div'), { className: 'ant-modal-wrap' }),
    );
    vi.advanceTimersByTime(20_000);
    expect(count()).toBe(1);
    modal.remove();
    const hidden = vi.spyOn(document, 'hidden', 'get').mockReturnValue(true);
    vi.advanceTimersByTime(20_000);
    expect(count()).toBe(1);
    hidden.mockReturnValue(false);
    document.dispatchEvent(new Event('visibilitychange'));
    expect(count()).toBe(2);
    setRefreshSeconds(0);
    vi.advanceTimersByTime(60_000);
    expect(count()).toBe(2);
    expect(localStorage.getItem('starbeacon.refresh-seconds')).toBe('0');
    expect(refreshSeconds.value).toBe(0);
  });

  it('刷新期间保留已有内容，首次加载和改变条件仍显示加载状态', async () => {
    const control = mount(RefreshControl, {
      props: { loading: false, onRefresh: () => void control.setProps({ loading: true }) },
      global,
    });
    const panel = mount(StatePanel, { props: { loading: true }, slots: { default: '已有记录' }, global });
    expect(panel.text()).toContain('正在读取数据');
    await panel.setProps({ loading: false });
    await panel.setProps({ loading: true });
    expect(panel.text()).toContain('正在读取数据');
    await panel.setProps({ loading: false });
    await control.get('button').trigger('click');
    expect(refreshing.value).toBe(true);
    await panel.setProps({ loading: true });
    expect(panel.text()).toBe('已有记录');
    await control.setProps({ loading: false });
    expect(refreshing.value).toBe(false);
    await panel.setProps({ loading: false, error: '服务异常' });
    expect(panel.text()).toContain('服务异常');
  });
});
