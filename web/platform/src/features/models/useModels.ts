import { onScopeDispose, shallowRef, shallowReadonly, watch } from 'vue';
import { session } from '../../session';
import type {
  ModelChange,
  ModelProvider,
  ModelCheck,
  ModelRoute,
  ModelRouteChange,
  ModelProbe,
  ModelEvaluationInput,
} from './models';

export function useModels(enabled = () => true) {
  const items = shallowRef<ModelProvider[]>([]),
    routes = shallowRef<ModelRoute[]>([]),
    available = shallowRef(false),
    pending = shallowRef(true),
    error = shallowRef(''),
    busy = shallowRef(false),
    actionError = shallowRef(''),
    generation = shallowRef(0);
  const keys = new Map<string, { revision: number; key: string; fingerprint: string }>();
  let stopped = false,
    mutation: AbortController | undefined;
  const stop = watch(
    generation,
    async (_value, _old, onCleanup) => {
      if (!enabled()) return;
      const controller = new AbortController();
      onCleanup(() => controller.abort());
      pending.value = true;
      error.value = '';
      try {
        const result = await session.api.request<{ items: ModelProvider[]; available: boolean; routes?: ModelRoute[] }>(
          '/models/providers',
          {
            signal: controller.signal,
          },
        );
        if (!controller.signal.aborted) {
          items.value = result.items;
          routes.value = result.routes ?? [];
          available.value = result.available;
        }
      } catch (e) {
        if (!controller.signal.aborted) error.value = e instanceof Error ? e.message : '模型配置读取失败';
      } finally {
        if (!controller.signal.aborted) pending.value = false;
      }
    },
    { immediate: true },
  );
  onScopeDispose(() => {
    stopped = true;
    stop();
    mutation?.abort();
    keys.clear();
  });
  function refresh() {
    generation.value++;
  }
  async function mutate<T>(
    path: string,
    body: unknown,
    headers?: Record<string, string>,
    method = 'POST',
  ): Promise<T | undefined> {
    if (stopped || busy.value) return undefined;
    const controller = new AbortController();
    mutation = controller;
    busy.value = true;
    actionError.value = '';
    try {
      const result = await session.api.request<T>(path, { method, body, headers, signal: controller.signal });
      if (stopped || controller.signal.aborted) return undefined;
      refresh();
      return result;
    } catch (e) {
      if (!controller.signal.aborted) actionError.value = e instanceof Error ? e.message : '模型操作失败';
      return undefined;
    } finally {
      if (mutation === controller) {
        mutation = undefined;
        busy.value = false;
      }
    }
  }
  async function test(provider: ModelProvider, purpose: ModelProbe = 'connection', evaluation?: ModelEvaluationInput) {
    const identifier = provider.id + '/' + purpose;
    const body = {
      expected_revision: provider.revision,
      ...(purpose === 'connection' ? {} : { purpose }),
      ...(evaluation ? { evaluation } : {}),
    };
    const fingerprint = JSON.stringify(body);
    let entry = keys.get(identifier);
    if (!entry || entry.revision !== provider.revision) {
      entry = { revision: provider.revision, key: crypto.randomUUID().replaceAll('-', ''), fingerprint };
      keys.set(identifier, entry);
    }
    if (entry.fingerprint !== fingerprint) {
      actionError.value = '上次验证结果尚待确认，请先提交原评测材料。';
      return;
    }
    const result = await mutate<ModelCheck>('/models/providers/' + encodeURIComponent(provider.id) + '/test', body, {
      'Idempotency-Key': entry.key,
    });
    if (result && result.state !== 'running') keys.delete(identifier);
    return result;
  }
  return {
    items: shallowReadonly(items),
    routes: shallowReadonly(routes),
    available: shallowReadonly(available),
    pending: shallowReadonly(pending),
    error: shallowReadonly(error),
    busy: shallowReadonly(busy),
    actionError: shallowReadonly(actionError),
    refresh,
    test,
    save: (change: ModelChange) => mutate<ModelProvider>('/models/providers', change),
    remove: (provider: ModelProvider) =>
      mutate<object>(
        `/models/providers/${encodeURIComponent(provider.id)}?revision=${provider.revision}`,
        undefined,
        undefined,
        'DELETE',
      ),
    saveRoute: (change: ModelRouteChange) => mutate<ModelRoute>('/models/routes', change),
    clearActionError: () => {
      actionError.value = '';
    },
  };
}
