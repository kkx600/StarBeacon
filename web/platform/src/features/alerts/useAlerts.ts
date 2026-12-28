import { computed, onScopeDispose, shallowRef, watch, shallowReadonly } from 'vue';
import {
  canInvestigateIncidents,
  type AlertSearchRequest,
  type SearchRequest,
  type SearchResult,
} from '@starbeacon/shared/types.ts';
import { defaultPageSize } from '@starbeacon/shared/pagination.ts';
import { session } from '../../session';
import { definitionFromQuery } from '../search/savedSearch';

export interface AlertEntry {
  start?: string;
  end?: string;
  source_ip?: string;
  destination_ip?: string;
  // 从事件、助手等处直接打开的一条告警及其发生时间。
  alert?: string;
  at?: string;
}
const entryWindow = (entry?: AlertEntry) => {
  const at = Date.parse(entry?.at ?? '');
  return entry?.alert && Number.isFinite(at) ? { start: at - 300_000, end: at + 300_000 } : undefined;
};
// 地址条件来自总览等页面的链接，只接受 IP 字符。
const address = (value?: string) => (value && /^[0-9a-fA-F:.]{2,45}$/.test(value) ? value : '');
export function useAlerts(initial?: AlertEntry) {
  const now = new Date();
  const single = entryWindow(initial);
  const firstStart = single?.start ?? (initial?.start ? Date.parse(initial.start) : NaN),
    firstEnd = single?.end ?? (initial?.end ? Date.parse(initial.end) : NaN);
  const initialInherited =
    Number.isFinite(firstStart) &&
    Number.isFinite(firstEnd) &&
    firstEnd > firstStart &&
    firstEnd - firstStart <= 31 * 86400000;
  const fixed = shallowRef<{ start: string; end: string } | null>(
      initialInherited ? { start: new Date(firstStart).toISOString(), end: new Date(firstEnd).toISOString() } : null,
    ),
    inherited = computed(() => !!fixed.value);
  const query = shallowRef<AlertSearchRequest>({
    start: fixed.value?.start ?? new Date(now.getTime() - 86400000).toISOString(),
    end: fixed.value?.end ?? now.toISOString(),
    page: 1,
    page_size: defaultPageSize,
    keyword: '',
    source_ip: address(initial?.source_ip),
    destination_ip: address(initial?.destination_ip),
    protocol: '',
    method: '',
    path: '',
    severity: '',
    ...(single && /^[A-Za-z0-9_-]{1,128}$/.test(initial!.alert!) ? { filter: `event_id == "${initial!.alert}"` } : {}),
  });
  const result = shallowRef<SearchResult>({ items: [], total: 0, page: 1, page_size: defaultPageSize }),
    pending = shallowRef(true),
    error = shallowRef('');
  const windowHours = shallowRef(initialInherited ? 0 : 24);
  const stop = watch(
    query,
    async (_value, _previous, onCleanup) => {
      const controller = new AbortController();
      onCleanup(() => controller.abort());
      pending.value = true;
      error.value = '';
      try {
        const value = await session.api.request<SearchResult>('/alerts/search', {
          method: 'POST',
          body: withWorkflow(query.value),
          signal: controller.signal,
        });
        if (!controller.signal.aborted) result.value = value;
      } catch (e) {
        if (!controller.signal.aborted) error.value = e instanceof Error ? e.message : '检索失败';
      } finally {
        if (!controller.signal.aborted) pending.value = false;
      }
    },
    { immediate: true },
  );
  onScopeDispose(stop);
  function withWorkflow(value: AlertSearchRequest): AlertSearchRequest {
    return canInvestigateIncidents(session.current.value) ? { ...value, include_workflow: true } : value;
  }
  function search(filters: Omit<AlertSearchRequest, 'start' | 'end' | 'page' | 'page_size'>, hours: number) {
    windowHours.value = hours === 0 && fixed.value ? 0 : [24, 168, 720].includes(hours) ? hours : 24;
    if (windowHours.value !== 0) fixed.value = null;
    const end = new Date();
    query.value = {
      ...filters,
      start:
        windowHours.value === 0
          ? fixed.value!.start
          : new Date(end.getTime() - windowHours.value * 3600000).toISOString(),
      end: windowHours.value === 0 ? fixed.value!.end : end.toISOString(),
      page: 1,
      page_size: query.value.page_size,
    };
  }
  function applyQuery(value: SearchRequest, hours: number) {
    windowHours.value = hours;
    fixed.value = hours === 0 ? { start: value.start, end: value.end } : null;
    query.value = { ...value, page: 1, page_size: query.value.page_size };
  }
  function page(value: number, size: number) {
    query.value = { ...query.value, page: value, page_size: size };
  }
  function refresh() {
    const end = new Date();
    query.value = {
      ...query.value,
      start:
        windowHours.value === 0
          ? query.value.start
          : new Date(end.getTime() - windowHours.value * 3600000).toISOString(),
      end: windowHours.value === 0 ? query.value.end : end.toISOString(),
      page: 1,
    };
  }
  watch(
    () =>
      [
        session.current.value?.tenant_id,
        session.current.value?.id,
        session.current.value?.role,
        session.current.value?.incident_access,
      ].join('/'),
    () => {
      result.value = { items: [], total: 0, page: 1, page_size: defaultPageSize };
      query.value = { ...query.value, page_size: defaultPageSize };
      fixed.value = null;
      windowHours.value = 24;
      search(
        {
          keyword: '',
          source_ip: '',
          destination_ip: '',
          protocol: '',
          method: '',
          path: '',
          severity: '',
          filter: '',
        },
        24,
      );
    },
  );
  return {
    result: shallowReadonly(result),
    pending: shallowReadonly(pending),
    error: shallowReadonly(error),
    appliedQuery: shallowReadonly(query),
    inherited,
    range: computed(() => ({ start: query.value.start, end: query.value.end })),
    definition: computed(() => definitionFromQuery('alerts', query.value, windowHours.value)),
    search,
    page,
    refresh,
    applyQuery,
  };
}
