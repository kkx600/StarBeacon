import { afterEach, vi } from 'vitest';
import { enableAutoUnmount } from '@vue/test-utils';

// 地址归属查询由专门用例核对，其余用例不产生附加请求。
vi.mock('../platform/src/addressInfo', () => ({
  addressInfo: () => undefined,
  addressNote: () => '',
  countryName: (code?: string, fallback?: string) => fallback ?? code ?? '',
  requestAddress: () => {},
}));
// 默认关闭列表自动刷新，使计时用例只观察页面自身的轮询；自动刷新由专门用例开启。
localStorage.setItem('starbeacon.refresh-seconds', '0');
Object.defineProperty(window, 'matchMedia', {
  writable: true,
  value: vi.fn().mockImplementation(query => ({
    matches: false,
    media: query,
    onchange: null,
    addListener: vi.fn(),
    removeListener: vi.fn(),
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
    dispatchEvent: vi.fn(),
  })),
});
globalThis.ResizeObserver = class {
  observe() {}
  unobserve() {}
  disconnect() {}
};
Object.defineProperty(window, 'scrollTo', { configurable: true, value: vi.fn() });
// JSDOM 不计算伪元素；真实布局尺寸由浏览器验收核对。
const readComputedStyle = window.getComputedStyle.bind(window);
window.getComputedStyle = (element: Element) => readComputedStyle(element);
// 组件库运行时注入的样式只影响外观，由主题用例和浏览器验收核对。
// 其余用例留空，避免 JSDOM 每次读取样式都逐条匹配数千条规则。
Object.defineProperty(HTMLStyleElement.prototype, 'innerHTML', { configurable: true, get: () => '', set() {} });
// Vue 卸载弹窗时还需要页面中的传送节点。等卸载完成后再清理宿主和测试替身。
enableAutoUnmount(unmount => {
  afterEach(() => {
    try {
      unmount();
    } finally {
      vi.unstubAllGlobals();
      vi.useRealTimers();
      document.body.replaceChildren();
    }
  });
});
