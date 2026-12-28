import { onMounted, onScopeDispose, shallowReadonly, shallowRef } from 'vue';
import { ApiError } from '@starbeacon/shared/api.ts';
import { useCursorPageSize } from '@starbeacon/shared/composables/useCursorPageSize.ts';
import { defaultPageSize } from '@starbeacon/shared/pagination.ts';
import { session } from '../../session';
import {
  validJob,
  validPage,
  validThreads,
  validConversation,
  working,
  type AnalysisJob,
  type AnalysisPage,
  type ThreadPage,
  type AnalysisRequest,
  type AnalysisSummary,
  type AnalysisThread,
  type Conversation,
} from './analysis';

export function useAnalysis(group: 'chat' | 'reports') {
  const items = shallowRef<AnalysisSummary[]>([]),
    threads = shallowRef<AnalysisThread[]>([]),
    next = shallowRef(''),
    cursors = shallowRef(['']),
    pending = shallowRef(false),
    error = shallowRef(''),
    available = shallowRef(false);
  const { pageSize, changePageSize } = useCursorPageSize(cursors, pending, refresh);
  const selected = shallowRef<AnalysisJob | null>(null),
    conversation = shallowRef<Conversation | null>(null),
    loading = shallowRef(false),
    detailError = shallowRef(''),
    busy = shallowRef(false),
    actionError = shallowRef(''),
    unconfirmed = shallowRef(false),
    // 正在生成的文本，作业结束后以保存的回答为准。
    partial = shallowRef<{ id: string; text: string }>();
  let stopped = false,
    listEpoch = 0,
    detailEpoch = 0,
    listController: AbortController | undefined,
    detailController: AbortController | undefined,
    mutation: AbortController | undefined,
    timer: ReturnType<typeof setInterval> | undefined;
  let attempt: { key: string; input: AnalysisRequest } | undefined;
  async function refresh() {
    if (stopped) return;
    const epoch = ++listEpoch;
    listController?.abort();
    const control = new AbortController();
    listController = control;
    pending.value = true;
    error.value = '';
    const before = cursors.value.at(-1) ?? '',
      limit = pageSize.value,
      listLimit = group === 'reports' ? limit : defaultPageSize;
    try {
      const query = new URLSearchParams({ group, limit: String(listLimit) });
      if (group === 'reports' && before) query.set('before', before);
      const status = await session.api.request<AnalysisPage>('/analysis/jobs?' + query, { signal: control.signal });
      if (epoch !== listEpoch || stopped) return;
      if (!validPage(status, listLimit)) throw new Error('分析记录未能完整返回');
      available.value = status.model_execution_available;
      if (group === 'reports') {
        items.value = status.items;
        next.value = status.next_cursor;
      } else {
        const threadsQuery = new URLSearchParams();
        if (before) threadsQuery.set('before', before);
        if (limit !== defaultPageSize) threadsQuery.set('limit', String(limit));
        const page = await session.api.request<ThreadPage>(
          '/analysis/threads' + (threadsQuery.size ? '?' + threadsQuery : ''),
          { signal: control.signal },
        );
        if (epoch !== listEpoch || stopped) return;
        if (!validThreads(page, limit)) throw new Error('对话记录未能完整返回');
        threads.value = page.items;
        next.value = page.next_cursor;
      }
    } catch (e) {
      if (!control.signal.aborted) error.value = e instanceof Error ? e.message : '分析记录读取失败';
    } finally {
      if (epoch === listEpoch && !stopped) pending.value = false;
    }
  }
  function firstPage() {
    cursors.value = [''];
    return refresh();
  }
  function previousPage() {
    if (pending.value || cursors.value.length <= 1) return;
    cursors.value = cursors.value.slice(0, -1);
    void refresh();
  }
  function nextPage() {
    if (pending.value || error.value || !next.value) return;
    cursors.value = [...cursors.value, next.value];
    void refresh();
  }
  async function loadJob(id: string) {
    if (stopped) return;
    const epoch = ++detailEpoch;
    detailController?.abort();
    const control = new AbortController();
    detailController = control;
    loading.value = true;
    detailError.value = '';
    try {
      const job = await session.api.request<AnalysisJob>('/analysis/jobs/' + encodeURIComponent(id), {
        signal: control.signal,
      });
      if (epoch !== detailEpoch || stopped) return;
      if (!validJob(job) || job.id !== id) throw new Error('分析结果未能完整返回');
      selected.value = job;
      items.value = items.value.map(row =>
        row.id === job.id ? { ...row, state: job.state, cancel_requested: job.cancel_requested } : row,
      );
      threads.value = threads.value.map(row => (row.last_job_id === job.id ? { ...row, state: job.state } : row));
      if (conversation.value?.id === job.request.thread_id)
        conversation.value = {
          ...conversation.value,
          jobs: conversation.value.jobs.map(row => (row.id === job.id ? job : row)),
        };
    } catch (e) {
      if (!control.signal.aborted) detailError.value = e instanceof Error ? e.message : '分析结果读取失败';
    } finally {
      if (epoch === detailEpoch && !stopped) loading.value = false;
    }
  }
  async function loadThread(id: string, before = '') {
    if (stopped) return;
    const epoch = ++detailEpoch;
    detailController?.abort();
    const control = new AbortController();
    detailController = control;
    loading.value = true;
    detailError.value = '';
    try {
      const page = await session.api.request<Conversation>(
        '/analysis/threads/' + encodeURIComponent(id) + (before ? '?before=' + encodeURIComponent(before) : ''),
        { signal: control.signal },
      );
      if (epoch !== detailEpoch || stopped) return;
      if (!validConversation(page, id)) throw new Error('对话内容未能完整返回');
      if (before && conversation.value?.id === id) {
        const known = new Set(conversation.value.jobs.map(job => job.id));
        conversation.value = {
          ...page,
          jobs: [...page.jobs.filter(job => !known.has(job.id)), ...conversation.value.jobs],
        };
      } else {
        conversation.value = page;
        selected.value = page.jobs.at(-1) ?? null;
      }
    } catch (e) {
      if (!control.signal.aborted) detailError.value = e instanceof Error ? e.message : '对话记录读取失败';
    } finally {
      if (epoch === detailEpoch && !stopped) loading.value = false;
    }
  }
  async function submit(input: AnalysisRequest) {
    if (stopped || busy.value) return undefined;
    if (attempt && JSON.stringify(attempt.input) !== JSON.stringify(input)) {
      actionError.value = '上次提交结果尚未确认，请先确认原请求。';
      return undefined;
    }
    if (!attempt) attempt = { key: crypto.randomUUID().replaceAll('-', ''), input: structuredClone(input) };
    const control = new AbortController();
    mutation = control;
    busy.value = true;
    actionError.value = '';
    try {
      const job = await session.api.request<AnalysisJob>('/analysis/jobs', {
        method: 'POST',
        body: attempt.input,
        headers: { 'Idempotency-Key': attempt.key },
        signal: control.signal,
      });
      if (stopped || control.signal.aborted) return undefined;
      if (!validJob(job)) throw new Error('提交结果未能完整返回，请确认原请求');
      attempt = undefined;
      unconfirmed.value = false;
      selected.value = job;
      if (group === 'chat') await loadThread(job.request.thread_id);
      void firstPage();
      return job;
    } catch (e) {
      if (!control.signal.aborted) {
        actionError.value = e instanceof Error ? e.message : '分析提交结果未确认';
        if (e instanceof ApiError && e.status >= 400 && e.status < 500 && e.status !== 408) {
          attempt = undefined;
          unconfirmed.value = false;
        } else unconfirmed.value = true;
      }
      return undefined;
    } finally {
      if (mutation === control) {
        mutation = undefined;
        busy.value = false;
      }
    }
  }
  /** 改名或删除对话。成功后刷新列表，失败时说明原因。 */
  async function changeThread(id: string, method: 'PATCH' | 'DELETE', body?: { title: string }) {
    if (stopped || busy.value) return false;
    const control = new AbortController();
    mutation = control;
    busy.value = true;
    actionError.value = '';
    try {
      await session.api.request('/analysis/threads/' + encodeURIComponent(id), {
        method,
        body,
        signal: control.signal,
      });
      if (stopped || control.signal.aborted) return false;
      void (method === 'DELETE' ? firstPage() : refresh());
      return true;
    } catch (e) {
      if (!control.signal.aborted) actionError.value = e instanceof Error ? e.message : '对话没有更新，请重试';
      return false;
    } finally {
      if (mutation === control) {
        mutation = undefined;
        busy.value = false;
      }
    }
  }
  async function confirm() {
    if (attempt) return submit(attempt.input);
    return undefined;
  }
  async function cancel(id: string) {
    if (stopped || busy.value) return undefined;
    const control = new AbortController();
    mutation = control;
    busy.value = true;
    actionError.value = '';
    try {
      const job = await session.api.request<AnalysisJob>('/analysis/jobs/' + encodeURIComponent(id) + '/cancel', {
        method: 'POST',
        body: {},
        signal: control.signal,
      });
      if (stopped || control.signal.aborted) return undefined;
      if (!validJob(job)) throw new Error('取消结果未能完整返回，请刷新记录核对');
      selected.value = job;
      if (conversation.value?.id === job.request.thread_id)
        conversation.value = {
          ...conversation.value,
          jobs: conversation.value.jobs.map(row => (row.id === job.id ? job : row)),
        };
      void firstPage();
      return job;
    } catch (e) {
      if (!control.signal.aborted) actionError.value = e instanceof Error ? e.message : '取消请求未确认';
      return undefined;
    } finally {
      if (mutation === control) {
        mutation = undefined;
        busy.value = false;
      }
    }
  }
  function clear() {
    detailEpoch++;
    detailController?.abort();
    conversation.value = null;
    selected.value = null;
    loading.value = false;
    detailError.value = '';
    actionError.value = '';
  }
  let events: EventSource | undefined;
  let watching = '';
  let polling = '';
  function stopEvents() {
    events?.close();
    events = undefined;
    watching = '';
  }
  function follow() {
    const job = selected.value;
    if (!job || !working(job.state) || document.visibilityState !== 'visible') {
      stopEvents();
      if (!job || !working(job.state)) polling = '';
      return;
    }
    if (typeof EventSource === 'undefined' || polling === job.id) {
      if (!loading.value) void loadJob(job.id);
      return;
    }
    if (watching === job.id) return;
    stopEvents();
    watching = job.id;
    const source = new EventSource('/api/v1/analysis/jobs/' + encodeURIComponent(job.id) + '/events');
    events = source;
    source.addEventListener('job', (event: MessageEvent<string>) => {
      if (events !== source || selected.value?.id !== job.id) return;
      try {
        const update = JSON.parse(event.data);
        if (update.id !== job.id || typeof update.state !== 'string' || typeof update.cancel_requested !== 'boolean')
          return;
        if (update.state !== selected.value.state || update.cancel_requested !== selected.value.cancel_requested) {
          if (!loading.value) void loadJob(job.id);
        }
        if (!working(update.state)) {
          stopEvents();
          polling = job.id;
        }
      } catch {
        stopEvents();
        polling = job.id;
      }
    });
    source.addEventListener('text', (event: MessageEvent<string>) => {
      if (events !== source) return;
      try {
        const update = JSON.parse(event.data);
        if (update.id === job.id && typeof update.text === 'string') partial.value = update;
      } catch {
        // 中间内容只用于显示，格式异常时等待最终结果。
      }
    });
    source.onerror = () => {
      if (events !== source) return;
      stopEvents();
      polling = job.id;
    };
  }
  onMounted(() => {
    void refresh();
    timer = setInterval(follow, 1000);
  });
  onScopeDispose(() => {
    stopped = true;
    listEpoch++;
    detailEpoch++;
    listController?.abort();
    detailController?.abort();
    mutation?.abort();
    stopEvents();
    if (timer) clearInterval(timer);
  });
  return {
    items: shallowReadonly(items),
    threads: shallowReadonly(threads),
    next: shallowReadonly(next),
    cursors: shallowReadonly(cursors),
    pageSize: shallowReadonly(pageSize),
    pending: shallowReadonly(pending),
    error: shallowReadonly(error),
    available: shallowReadonly(available),
    selected: shallowReadonly(selected),
    conversation: shallowReadonly(conversation),
    loading: shallowReadonly(loading),
    detailError: shallowReadonly(detailError),
    busy: shallowReadonly(busy),
    actionError: shallowReadonly(actionError),
    unconfirmed: shallowReadonly(unconfirmed),
    partial: shallowReadonly(partial),
    refresh,
    firstPage,
    previousPage,
    nextPage,
    changePageSize,
    loadJob,
    loadThread,
    submit,
    confirm,
    changeThread,
    cancel,
    clear,
  };
}
