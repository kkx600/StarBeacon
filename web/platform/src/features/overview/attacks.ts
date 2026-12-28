import { isDateText, isRecord } from '@starbeacon/shared/utils/validate.ts';
import { countryName, type AddressInfo, type AddressLocation } from '../../addressInfo';

export interface Position {
  longitude: number;
  latitude: number;
}
export type AttackEndpoint = AddressInfo & { position?: Position };
export interface AttackEvent {
  event_id: string;
  raw_sha256: string;
  at: string;
  severity: string;
  rule: string;
  source: AttackEndpoint;
  target: AttackEndpoint;
}
export type AttackOrigin = AddressLocation & { count: number; position: Position };
export interface AttackView {
  observed_at: string;
  located: boolean;
  inbound: number;
  outbound: number;
  origins: AttackOrigin[];
  events: AttackEvent[];
}

const positioned = (value: unknown): value is Position =>
  isRecord(value) &&
  typeof value.longitude === 'number' &&
  Math.abs(value.longitude) <= 180 &&
  typeof value.latitude === 'number' &&
  Math.abs(value.latitude) <= 90;
const endpoint = (value: unknown) =>
  isRecord(value) && typeof value.address === 'string' && (value.position === undefined || positioned(value.position));

export function readAttacks(value: unknown): AttackView {
  if (
    !isRecord(value) ||
    typeof value.located !== 'boolean' ||
    !isDateText(value.observed_at) ||
    !Number.isSafeInteger(value.inbound) ||
    !Number.isSafeInteger(value.outbound) ||
    !Array.isArray(value.origins) ||
    !value.origins.every(row => isRecord(row) && Number.isSafeInteger(row.count) && positioned(row.position)) ||
    !Array.isArray(value.events) ||
    !value.events.every(
      row =>
        isRecord(row) &&
        typeof row.event_id === 'string' &&
        typeof row.raw_sha256 === 'string' &&
        isDateText(row.at) &&
        endpoint(row.source) &&
        endpoint(row.target),
    )
  )
    throw new Error('攻击态势没有完整返回');
  return value as unknown as AttackView;
}

export const placeName = (row: AddressLocation) => row.province || countryName(row.code, row.country) || '未知地区';

/** 本网络在地图上的位置，只影响显示，由使用者按所在地选择。 */
export const homePlaces: { name: string; position: Position }[] = (
  [
    ['北京', 116.4, 39.9],
    ['天津', 117.2, 39.1],
    ['河北', 114.5, 38],
    ['山西', 112.5, 37.9],
    ['内蒙古', 111.7, 40.8],
    ['辽宁', 123.4, 41.8],
    ['吉林', 125.3, 43.8],
    ['黑龙江', 126.6, 45.8],
    ['上海', 121.5, 31.2],
    ['江苏', 118.8, 32.1],
    ['浙江', 120.2, 30.3],
    ['安徽', 117.3, 31.8],
    ['福建', 119.3, 26.1],
    ['江西', 115.9, 28.7],
    ['山东', 117, 36.7],
    ['河南', 113.7, 34.8],
    ['湖北', 114.3, 30.6],
    ['湖南', 113, 28.2],
    ['广东', 113.3, 23.1],
    ['广西', 108.3, 22.8],
    ['海南', 110.3, 20],
    ['重庆', 106.5, 29.6],
    ['四川', 104.1, 30.7],
    ['贵州', 106.7, 26.6],
    ['云南', 102.7, 25],
    ['西藏', 91.1, 29.7],
    ['陕西', 108.9, 34.3],
    ['甘肃', 103.8, 36.1],
    ['青海', 101.8, 36.6],
    ['宁夏', 106.3, 38.5],
    ['新疆', 87.6, 43.8],
    ['台湾', 121.5, 25],
    ['香港', 114.2, 22.3],
    ['澳门', 113.5, 22.2],
  ] as const
).map(([name, longitude, latitude]) => ({ name, position: { longitude, latitude } }));

export interface Flight {
  id: string;
  from: Position;
  to: Position;
  severity: string;
}
/** 内网一端放在本网络所在处。两端位置相同或都没有位置时不画线。 */
export function flightOf(event: AttackEvent, home: Position): Flight | undefined {
  const from = event.source.position ?? (event.source.public ? undefined : home);
  const to = event.target.position ?? (event.target.public ? undefined : home);
  if (!from || !to || (from.longitude === to.longitude && from.latitude === to.latitude)) return;
  return { id: event.event_id, from, to, severity: event.severity };
}

const storageKey = 'starbeacon.attack-home';
/** 本网络位置保存在浏览器中，态势总览与大屏共用。 */
export function savedHome(): string {
  try {
    const saved = localStorage.getItem(storageKey);
    if (homePlaces.some(item => item.name === saved)) return saved!;
  } catch {
    // 浏览器禁用本地存储时使用默认位置。
  }
  return '北京';
}
export function saveHome(name: string) {
  try {
    localStorage.setItem(storageKey, name);
  } catch {
    // 只影响下次打开时的默认位置。
  }
}
export const homePosition = (name: string) => homePlaces.find(item => item.name === name)!.position;
