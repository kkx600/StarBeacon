import { computed, shallowRef, watch, type Ref } from 'vue';
import { defaultPageSize } from '@starbeacon/shared/pagination.ts';
import { session } from '../../session';

interface Page<T> {
  items: T[];
  next_cursor: string;
}

export function useInvestigationPages<T>(path: Readonly<Ref<string>>) {
  const page = shallowRef<Page<T>>({ items: [], next_cursor: '' }),
    cursors = shallowRef(['']),
    size = shallowRef(defaultPageSize),
    pending = shallowRef(false),
    error = shallowRef(''),
    revision = shallowRef(0);
  watch(
    path,
    () => {
      cursors.value = [''];
    },
    { flush: 'sync' },
  );
  watch(
    [path, cursors, size, revision],
    async ([url, positions, limit], _, onCleanup) => {
      const controller = new AbortController();
      onCleanup(() => controller.abort());
      const search = new URLSearchParams({ before: positions.at(-1)!, limit: String(limit) });
      pending.value = true;
      error.value = '';
      try {
        const data = await session.api.request<Page<T>>(url + '?' + search, { signal: controller.signal });
        if (!controller.signal.aborted) page.value = data;
      } catch (e) {
        if (!controller.signal.aborted) error.value = e instanceof Error ? e.message : '调查材料读取失败';
      } finally {
        if (!controller.signal.aborted) pending.value = false;
      }
    },
    { immediate: true },
  );
  return {
    page,
    size,
    pending,
    error,
    index: computed(() => cursors.value.length),
    reload: () => {
      revision.value++;
    },
    previous: () => {
      if (cursors.value.length > 1) cursors.value = cursors.value.slice(0, -1);
    },
    next: () => {
      if (!error.value && page.value.next_cursor) cursors.value = [...cursors.value, page.value.next_cursor];
    },
    changeSize: (limit: number) => {
      size.value = limit;
      cursors.value = [''];
    },
  };
}
