import { ref } from 'vue';

// 刷新当前页面数据时保留已显示的内容，不切换为加载占位；同一时刻只有一个页面处于前台。
export const refreshing = ref(false);

export const refreshIntervals = [
  { value: 0, label: '关闭自动刷新' },
  { value: 10, label: '每 10 秒' },
  { value: 30, label: '每 30 秒' },
  { value: 60, label: '每 1 分钟' },
  { value: 300, label: '每 5 分钟' },
] as const;
const key = 'starbeacon.refresh-seconds',
  fallback = 30;

function stored(): number {
  try {
    const value = Number(localStorage.getItem(key) ?? fallback);
    return refreshIntervals.some(item => item.value === value) ? value : fallback;
  } catch {
    return fallback;
  }
}
// 刷新间隔由全部页面共用。
export const refreshSeconds = ref(stored());
export function setRefreshSeconds(value: number) {
  refreshSeconds.value = value;
  try {
    localStorage.setItem(key, String(value));
  } catch {
    // 浏览器禁用存储时仅本次有效。
  }
}

// 弹窗、抽屉或已勾选的行表示用户正在处理当前数据，此时不替换列表。
export function interacting(): boolean {
  const open = [...document.querySelectorAll<HTMLElement>('.ant-modal-wrap, .ant-drawer-open')];
  return (
    open.some(element => element.style.display !== 'none') ||
    !!document.querySelector(
      '.ant-table-tbody .ant-checkbox-checked, .ant-select-dropdown:not(.ant-select-dropdown-hidden)',
    )
  );
}
