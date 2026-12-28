import type { ApiClient } from '@starbeacon/shared/api.ts';
import type { Alert } from '@starbeacon/shared/types.ts';
import { flowQuery, validPacketFlowPage, type PacketFlowRow } from '../traffic/packetFlows';
import { flowFilter, packetViewerLink } from '../traffic/packetView';

const endpoint = (side: Alert['source']) => `${side.ip?.includes(':') ? `[${side.ip}]` : side.ip}:${side.port ?? 0}`;

export function hasPacketFlow(alert: Alert) {
  return (
    !!alert.source.ip && !!alert.destination.ip && ['tcp', 'udp'].includes(alert.network.transport?.toLowerCase() ?? '')
  );
}

// 告警只记录五元组和时间，按这两项查找会话分段，得到所在的原包归档。
export async function alertPacketLink(api: ApiClient, alert: Alert, tenant: string, now = Date.now()) {
  const at = Date.parse(alert['@timestamp']);
  const search = async (minutes: number, a = '', b = '') => {
    const query = flowQuery(
      {
        hours: 0,
        start: new Date(at - 1000).toISOString(),
        end: new Date(Math.max(at + 1000, Math.min(now, at + minutes * 60_000))).toISOString(),
        a,
        b,
        sensor: alert.sensor_id,
      },
      now,
      100,
    );
    const page = await api.request<unknown>('/traffic/search', { method: 'POST', body: query });
    if (!validPacketFlowPage(page, query, tenant)) throw new Error('会话分段响应无法核对，请重试');
    return page.items;
  };
  const time = (row: PacketFlowRow, key: 'first_observed' | 'last_observed' | 'window_start' | 'window_end') =>
    Date.parse(row.details.segment[key]);
  // 分段按末包时间检索。单个归档不超过一小时，末包时间不会晚于告警后一小时。
  const own = await search(60, endpoint(alert.source), endpoint(alert.destination));
  const match =
    own
      .filter(row => row.details.segment.retention !== 'metadata_only' && time(row, 'first_observed') <= at + 1000)
      .sort((a, b) => time(a, 'last_observed') - time(b, 'last_observed'))[0] ??
    // 会话很多时分段目录只收录一部分，此时取同一时刻的其他会话所在的归档。
    (own.length
      ? undefined
      : (await search(1)).find(row => time(row, 'window_start') <= at && time(row, 'window_end') >= at));
  if (!match)
    throw new Error(
      own.length
        ? '这条会话按留存策略只保留了元数据，没有原包'
        : '没有找到对应的原包。原包按分段上传，刚产生的告警请过几分钟再试',
    );
  return packetViewerLink(
    'archive',
    match.details.segment.archive_id,
    flowFilter({ a: alert.source, b: alert.destination, transport: alert.network.transport }),
  );
}
