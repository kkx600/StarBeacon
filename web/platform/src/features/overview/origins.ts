import { isRecord } from '@starbeacon/shared/utils/validate.ts';
import type { AddressInfo, AddressLocation } from '../../addressInfo';

export interface AlertOrigins {
  total: number;
  complete: boolean;
  sources: (AddressInfo & { count: number })[];
  targets: (AddressInfo & { count: number })[];
  regions: (AddressLocation & { count: number })[];
}

const counted = (value: unknown) => isRecord(value) && Number.isSafeInteger(value.count) && Number(value.count) >= 0;
export function readOrigins(value: unknown): AlertOrigins {
  const addresses = (rows: unknown) =>
    Array.isArray(rows) && rows.every(row => counted(row) && typeof (row as AddressInfo).address === 'string');
  if (
    !isRecord(value) ||
    !addresses(value.sources) ||
    !addresses(value.targets) ||
    !Array.isArray(value.regions) ||
    !value.regions.every(counted)
  )
    throw new Error('来源统计未能完整返回');
  return value as unknown as AlertOrigins;
}
