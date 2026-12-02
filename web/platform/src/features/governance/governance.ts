import { onScopeDispose, ref, shallowRef, watch } from 'vue';
import { session } from '../../session';

export const capabilityNames = {
  'observations.read': '查看资产、告警与流量',
  'evidence.read': '查看原始事件字段',
  'exports.run': '导出告警与流量',
  'incidents.manage': '使用事件调查',
  'policies.manage': '使用全部策略功能',
  'reports.read': '查看已发布报告',
  'audits.read': '查看和下载审计',
} as const;

export interface Role {
  id: string;
  name: string;
  enabled: boolean;
  builtin: boolean;
  revision: number;
  permissions: string[];
  asset_group_id?: string;
}
export interface Member {
  id: string;
  username: string;
  role_id: string;
  active: boolean;
  federated: boolean;
  revision: number;
}
export interface Directory {
  roles: Role[];
  members: Member[];
}
export type Write = { path: string; body: unknown };

export function useGovernance<T>(load: (signal: AbortSignal) => Promise<T>) {
  const data = shallowRef<T>();
  const pending = ref(false);
  const saving = ref(false);
  const error = ref('');
  let reading: AbortController | undefined;
  let writing: AbortController | undefined;

  async function refresh() {
    reading?.abort();
    const request = new AbortController();
    reading = request;
    pending.value = true;
    error.value = '';
    try {
      const page = await load(request.signal);
      if (!request.signal.aborted) data.value = page;
    } catch (err) {
      if (!request.signal.aborted) error.value = err instanceof Error ? err.message : '授权目录读取失败';
    } finally {
      if (reading === request) pending.value = false;
    }
  }

  async function write<R>(input: Write): Promise<R | undefined> {
    if (saving.value) return;
    const request = new AbortController();
    writing = request;
    saving.value = true;
    error.value = '';
    try {
      const result = await session.api.request<R>(input.path, {
        method: 'POST',
        body: input.body,
        signal: request.signal,
      });
      if (!request.signal.aborted) {
        void refresh();
        return result;
      }
    } catch (err) {
      if (!request.signal.aborted) error.value = err instanceof Error ? err.message : '授权变更未完成';
    } finally {
      if (writing === request) saving.value = false;
    }
  }

  function cancel() {
    reading?.abort();
    writing?.abort();
  }
  watch(
    () => [session.current.value?.tenant_id, session.current.value?.id].join('/'),
    () => {
      cancel();
      data.value = undefined;
      void refresh();
    },
    { immediate: true },
  );
  onScopeDispose(cancel);
  return { data, pending, saving, error, refresh, write };
}

export const readDirectory = (signal: AbortSignal) => session.api.request<Directory>('/governance/roles', { signal });
