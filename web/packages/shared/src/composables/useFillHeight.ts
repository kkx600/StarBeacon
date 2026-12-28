import { onBeforeUnmount, onMounted, shallowRef, type Ref } from 'vue';

// 让元素占满窗口剩余高度，内部区域各自滚动。
export function useFillHeight(root: Ref<HTMLElement | undefined>, least = 480) {
  const height = shallowRef(least);
  function measure() {
    if (root.value) height.value = Math.max(least, window.innerHeight - root.value.getBoundingClientRect().top - 16);
  }
  let observer: ResizeObserver | undefined;
  onMounted(() => {
    measure();
    window.addEventListener('resize', measure);
    if (typeof ResizeObserver === 'undefined') return;
    observer = new ResizeObserver(measure);
    if (root.value?.parentElement) observer.observe(root.value.parentElement);
  });
  onBeforeUnmount(() => {
    window.removeEventListener('resize', measure);
    observer?.disconnect();
  });
  return height;
}
