import { computed, onMounted, onScopeDispose, ref, shallowRef, watch, type Ref } from 'vue';

// 固定行高的长列表只渲染可见部分。
export function useVirtualRows(container: Ref<HTMLElement | undefined>, total: () => number, height: number) {
  const top = shallowRef(0),
    view = shallowRef(0),
    ready = ref(false);
  const first = computed(() => Math.max(0, Math.min(Math.floor(top.value / height) - 6, total() - 1)));
  const count = computed(() => Math.min(total() - first.value, Math.ceil(view.value / height) + 12));
  let observer: ResizeObserver | undefined;
  function scroll() {
    top.value = container.value?.scrollTop ?? 0;
  }
  function reveal(index: number) {
    const target = container.value;
    if (!target) return;
    const start = index * height;
    if (start < target.scrollTop) target.scrollTop = start;
    else if (start + height > target.scrollTop + target.clientHeight)
      target.scrollTop = start + height - target.clientHeight;
    scroll();
  }
  function restart() {
    if (container.value) container.value.scrollTop = 0;
    top.value = 0;
  }
  onMounted(() => {
    watch(
      container,
      target => {
        observer?.disconnect();
        if (!target) return;
        view.value = target.clientHeight;
        observer = new ResizeObserver(() => (view.value = target.clientHeight));
        observer.observe(target);
        ready.value = true;
      },
      { immediate: true },
    );
  });
  onScopeDispose(() => observer?.disconnect());
  return { first, count, ready, scroll, reveal, restart };
}
