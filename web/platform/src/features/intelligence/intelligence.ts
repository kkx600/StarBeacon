import { onScopeDispose, ref } from 'vue';
import type { StatusTerm } from '@starbeacon/shared/terms.ts';
import { session } from '../../session';

export const base = '/detection/intelligence';
export const api = '/intelligence';
export const views = [
  { key: 'sources', label: '情报源' },
  { key: 'indicators', label: '指标目录' },
  { key: 'hits', label: '命中记录' },
  { key: 'history', label: '历史回溯' },
  { key: 'syncs', label: '同步记录' },
] as const;
export type IntelView = (typeof views)[number]['key'];
export const formats = { stix_2_1: 'STIX 2.1 / TAXII', misp_json: 'MISP JSON' } as const;
export const fields: Record<string, string> = {
  'source.ip': '源 IP',
  'destination.ip': '目的 IP',
  'http.hostname': 'HTTP 主机名',
  'http.url': 'HTTP URL',
  'tls.sni': 'TLS 服务器名称',
  'dns.query': 'DNS 查询名',
  'fileinfo.md5': '文件 MD5',
  'fileinfo.sha1': '文件 SHA-1',
  'fileinfo.sha256': '文件 SHA-256',
};
export const states: Record<string, StatusTerm> = {
  active: '启用',
  paused: '停用',
  withdrawn: '已撤销',
  unsupported: '不支持',
  pending: '待验证',
  expired: '已过期',
  queued: '排队中',
  running: '运行中',
  succeeded: '已完成',
  failed: '失败',
};
export const reports: Record<string, string> = {
  more_available: '本批已保存，可继续增量同步',
  document_limit: '来源文档超过同步上限',
  invalid_document: '来源返回了无效文档',
  source_unavailable: '来源响应不可用或分页不完整',
  permissions_changed: '发起人权限已变化',
  scan_unavailable: '回溯服务暂不可用',
  outside_retention: '请求时段超出最长留存范围',
  scan_limit: '事件超过扫描上限，请缩短时段',
  hit_limit: '命中数量超过回溯上限，请缩小范围',
  delivery_failed: '任务未能完成执行',
  index_gap: '数据分片或原文完整性未能确认',
  retention_gap_possible: '时段早于当前留存设置，可能有缺口',
  no_indexed_events: '时段内没有可检索记录',
  field_gap: '部分事件缺少可匹配字段或原文',
};
export const datasets = { alerts: '告警', context: '网络事件' } as const;

export interface Source {
  id: string;
  revision: number;
  name: string;
  owner: string;
  license: string;
  residency: string;
  sharing: 'tenant' | 'restricted';
  trust: 'unverified' | 'trusted';
  format: keyof typeof formats;
  endpoint?: string;
  method?: 'get' | 'search';
  auth?: 'none' | 'basic' | 'token';
  username?: string;
  state: 'active' | 'paused' | 'withdrawn';
  has_credential: boolean;
  updated_at: string;
}
export interface Version {
  upstream_id: string;
  version: string;
  kind: string;
  value: string;
  direction?: 'src' | 'dst';
  valid_from: string;
  valid_until?: string;
  state: string;
}
export interface Indicator extends Version {
  source_id: string;
  current_state: string;
}
export interface Hit {
  id: string;
  source_id: string;
  upstream_id: string;
  version: string;
  kind: string;
  indicator_value: string;
  field: string;
  value: string;
  event_id: string;
  raw_sha256: string;
  sensor_id: string;
  registration_id: string;
  dataset: keyof typeof datasets;
  observed_at: string;
  assets: { id: string; revision: number; field: string; address: string }[];
  case_id?: string;
  current_state: string;
}
export interface Sync {
  id: string;
  source_id: string;
  revision: number;
  mode: 'full' | 'incremental';
  state: 'succeeded' | 'failed';
  code?: string;
  evidence_sha256?: string;
  supported: number;
  skipped: number;
  withdrawn: number;
  created_at: string;
}
export interface Hunt {
  id: string;
  start: string;
  end: string;
  dataset: keyof typeof datasets;
  source_id?: string;
  sensor_id?: string;
  state: 'queued' | 'running' | 'succeeded' | 'failed';
  code?: string;
  scanned: number;
  hits: number;
  coverage: Record<string, number>;
  created_at: string;
  finished_at?: string;
}
export interface Preview {
  supported: number;
  skipped: number;
  withdrawn: number;
  items: Version[];
}
export interface Page<T> {
  items: T[];
  total: number;
  latest_gap_at?: string;
}

export function useIntelAction() {
  const busy = ref(false),
    error = ref('');
  let controller: AbortController | undefined;
  let attempt: { input: string; key: string } | undefined;
  onScopeDispose(() => controller?.abort());
  async function submit<T>(path: string, body: object, method = 'POST', idempotent = true): Promise<T | undefined> {
    if (busy.value) return;
    const input = JSON.stringify({ path, method, body });
    if (idempotent && attempt?.input !== input) attempt = { input, key: `intel_${crypto.randomUUID()}` };
    const request = new AbortController();
    controller = request;
    busy.value = true;
    error.value = '';
    try {
      const result = await session.api.request<T>(api + path, {
        method,
        body,
        signal: request.signal,
        ...(idempotent && attempt ? { headers: { 'Idempotency-Key': attempt.key } } : {}),
      });
      if (request.signal.aborted) return;
      if (idempotent) attempt = undefined;
      return result;
    } catch (e) {
      if (!request.signal.aborted) error.value = e instanceof Error ? e.message : '提交失败，请稍后重试';
    } finally {
      if (!request.signal.aborted) busy.value = false;
    }
  }
  return { busy, error, submit };
}
