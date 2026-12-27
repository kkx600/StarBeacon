import { shallowReactive, watch } from 'vue';
import { session } from './session';

export interface AddressLocation {
  code?: string;
  country?: string;
  province?: string;
  city?: string;
  isp?: string;
}
export interface AddressInfo {
  address: string;
  public: boolean;
  location?: AddressLocation;
  owner?: { kind: 'assets' | 'networks'; id: string; name: string };
}

// 同一页面的地址合并为一次查询，结果缓存 10 分钟；失败的地址一分钟后可再次查询。
const known = shallowReactive(new Map<string, AddressInfo>());
const expires = new Map<string, number>();
let waiting = new Set<string>();
let timer: ReturnType<typeof setTimeout> | undefined;
const batch = 200,
  limit = 5000;

async function flush() {
  timer = undefined;
  const addresses = [...waiting];
  waiting = new Set();
  const owner = session.current.value?.id;
  for (let i = 0; i < addresses.length; i += batch) {
    const part = addresses.slice(i, i + batch);
    for (const address of part) expires.set(address, Date.now() + 60_000);
    try {
      const result = await session.api.request<{ items: AddressInfo[] }>('/addresses/resolve', {
        method: 'POST',
        body: { addresses: part },
      });
      if (session.current.value?.id !== owner) return;
      if (known.size > limit) {
        known.clear();
        expires.clear();
      }
      for (const item of result.items) {
        known.set(item.address, item);
        expires.set(item.address, Date.now() + 600_000);
      }
    } catch {
      // 归属地只是辅助信息，查询失败时仍显示地址本身。
    }
  }
}
export function requestAddress(address: string) {
  if ((expires.get(address) ?? 0) > Date.now() || waiting.has(address)) return;
  waiting.add(address);
  timer ??= setTimeout(() => void flush(), 20);
}
export const addressInfo = (address: string) => known.get(address);
// 切换账号后资产名称的可见范围可能不同。
watch(
  () => `${session.current.value?.tenant_id}/${session.current.value?.id}`,
  () => {
    known.clear();
    expires.clear();
    waiting.clear();
  },
);

const regions = new Intl.DisplayNames(['zh-CN'], { type: 'region' });
export function countryName(code?: string, fallback?: string): string {
  if (!code || !/^[A-Z]{2}$/.test(code)) return fallback ?? '';
  try {
    return regions.of(code) ?? fallback ?? code;
  } catch {
    return fallback ?? code;
  }
}
// 国内地址省略国家名，直辖市的省市同名时只写一次。
export function locationName(location?: AddressLocation): string {
  if (!location) return '';
  const { code, country, province, city, isp } = location;
  const places = code === 'CN' ? [province, city] : [countryName(code, country), province, city];
  const text = places.filter((value, i, all) => value && all.indexOf(value) === i).join(' ');
  return [text || countryName(code, country), isp].filter(Boolean).join(' · ');
}
export function addressNote(info?: AddressInfo): string {
  if (!info) return '';
  if (info.owner) return info.owner.name;
  return info.public ? locationName(info.location) : '内网';
}
