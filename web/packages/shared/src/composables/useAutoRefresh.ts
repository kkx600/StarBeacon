import { onMounted, onScopeDispose } from 'vue';

// 页面可见时按固定间隔刷新；切回页面后若已超过间隔则立即补一次。
// blocked 返回真时跳过本次，避免打断正在进行的读取、编辑或弹窗。
export function useAutoRefresh(run: () => unknown, options: { seconds: () => number; blocked?: () => boolean }) {
  let last = Date.now();
  function tick() {
    const seconds = options.seconds();
    if (!seconds || document.hidden || options.blocked?.() || Date.now() - last < seconds * 1000 - 200) return;
    last = Date.now();
    void run();
  }
  let timer: ReturnType<typeof setInterval> | undefined;
  onMounted(() => {
    last = Date.now();
    timer = setInterval(tick, 1000);
    document.addEventListener('visibilitychange', tick);
  });
  onScopeDispose(() => {
    clearInterval(timer);
    document.removeEventListener('visibilitychange', tick);
  });
  // 手动刷新后重新计时。
  return { touch: () => (last = Date.now()) };
}
