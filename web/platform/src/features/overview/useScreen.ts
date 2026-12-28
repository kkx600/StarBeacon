import { computed, onMounted, onScopeDispose, shallowRef, type ShallowRef } from 'vue';
import { useAutoRefresh } from '@starbeacon/shared/composables/useAutoRefresh.ts';
import { interfaceTotal, mirrorInterfaces, validHostTrend } from '@starbeacon/shared/hostMetrics.ts';
import { readSensorDirectory } from '@starbeacon/shared/sensors.ts';
import type { Alert, SearchResult, Sensor } from '@starbeacon/shared/types.ts';
import { session } from '../../session';
import { readAttacks, type AttackView } from './attacks';
import { readOrigins, type AlertOrigins } from './origins';
import { defaultTrafficFilters, validTrafficResult, type TrafficQuery } from '../traffic/traffic';
import { overviewWindow, validOverview, type Overview } from './overview';

export interface AlertGroup {
  key: string;
  alert: Alert;
  count: number;
}

// 同一来源、目标和规则的告警合并为一行，避免单条规则刷屏。
export function groupAlerts(items: readonly Alert[], limit: number): AlertGroup[] {
  const groups = new Map<string, AlertGroup>();
  for (const alert of items) {
    const key = [alert.rule.id, alert.source.ip, alert.destination.ip].join('|');
    const group = groups.get(key);
    if (group) group.count++;
    else groups.set(key, { key, alert, count: 1 });
  }
  return [...groups.values()].slice(0, limit);
}

export interface RatePoint {
  at: number;
  rate: number;
}
// 汇总各探针同一分钟的镜像流量；某个探针缺少样本时按其余探针合计。
export function sumRates(rows: readonly RatePoint[][]): RatePoint[] {
  const total = new Map<number, number>();
  for (const points of rows) for (const { at, rate } of points) total.set(at, (total.get(at) ?? 0) + rate);
  return [...total].map(([at, rate]) => ({ at, rate })).sort((a, b) => a.at - b.at);
}

interface Source<T> {
  data: ShallowRef<T | undefined>;
  error: ShallowRef<string>;
  at: ShallowRef<number>;
  refresh: () => Promise<void>;
}
// 每类数据按自己的间隔更新。读取失败时保留上次结果，并在对应面板提示。
function source<T>(seconds: number, load: (signal: AbortSignal) => Promise<T>): Source<T> {
  const data = shallowRef<T>(),
    error = shallowRef(''),
    at = shallowRef(0);
  let controller: AbortController | undefined;
  async function refresh() {
    controller?.abort();
    const current = new AbortController();
    controller = current;
    try {
      const value = await load(current.signal);
      if (current.signal.aborted) return;
      data.value = value;
      at.value = Date.now();
      error.value = '';
    } catch (cause) {
      if (!current.signal.aborted) error.value = cause instanceof Error ? cause.message : '读取失败';
    } finally {
      if (controller === current) controller = undefined;
    }
  }
  useAutoRefresh(refresh, { seconds: () => seconds, blocked: () => controller !== undefined });
  onMounted(refresh);
  onScopeDispose(() => controller?.abort());
  return { data, error, at, refresh };
}

// 统计窗口按整分钟对齐以便复用服务端缓存；实时告警取到当前时刻。
const recent = (hours: number) => ({
  start: new Date(Date.now() - hours * 3600_000).toISOString(),
  end: new Date().toISOString(),
});
const maxProbes = 8;
export function useScreen() {
  const api = session.api;
  const post = <T>(path: string, body: object, signal: AbortSignal) =>
    api.request<T>(path, { method: 'POST', body, signal });
  const sensors = source<Sensor[]>(10, signal => readSensorDirectory(api, signal));
  const alerts = source<SearchResult>(10, signal =>
    post('/alerts/search', { ...recent(24), page: 1, page_size: 100 }, signal),
  );
  const overview = source<Overview>(60, async signal => {
    const value = await post<unknown>('/overview', overviewWindow(24), signal);
    if (!validOverview(value)) throw new Error('态势统计未能完整返回');
    return value;
  });
  const origins = source<AlertOrigins>(60, async signal =>
    readOrigins(await post<unknown>('/overview/origins', overviewWindow(24), signal)),
  );
  const attacks = source<AttackView>(10, async signal =>
    readAttacks(await post<unknown>('/overview/attacks', recent(24), signal)),
  );
  const sessions = source(60, async signal => {
    const query: TrafficQuery = { ...defaultTrafficFilters(), ...overviewWindow(1), page: 1, page_size: 10 };
    const value = await post<unknown>('/traffic/search', { ...query, with_protocols: true }, signal);
    if (!validTrafficResult(value, query, session.current.value?.tenant_id ?? ''))
      throw new Error('会话统计未能完整返回');
    return { total: value.total, protocols: value.protocols ?? [] };
  });
  const traffic = source<RatePoint[]>(30, async signal => {
    const probes = (sensors.data.value ?? (await readSensorDirectory(api, signal)))
      .filter(probe => probe.status === 'online')
      .slice(0, maxProbes);
    const { start, end } = overviewWindow(1);
    const query = new URLSearchParams({ start, end });
    const rows = await Promise.all(
      probes.map(async probe => {
        const value = await api.request<unknown>(`/sensors/${encodeURIComponent(probe.id)}/metrics?${query}`, {
          signal,
        });
        if (!validHostTrend(value)) throw new Error('镜像流量未能完整返回');
        const names = mirrorInterfaces(probe.health.capture);
        return value.items.flatMap(sample => {
          const rate = interfaceTotal(sample, names);
          return rate ? [{ at: Date.parse(sample.at), rate: rate.rx_bps }] : [];
        });
      }),
    );
    return sumRates(rows);
  });
  const online = computed(() => sensors.data.value?.filter(probe => probe.status === 'online') ?? []);
  // 当前速率取自最近一次心跳，曲线为分钟平均值。
  const currentRate = computed(() => {
    const rates = online.value.flatMap(probe => {
      const rate = interfaceTotal(probe.health.metrics, mirrorInterfaces(probe.health.capture));
      return rate ? [rate.rx_bps] : [];
    });
    return rates.length ? rates.reduce((sum, rate) => sum + rate, 0) : null;
  });
  return { sensors, alerts, overview, origins, attacks, sessions, traffic, online, currentRate };
}
