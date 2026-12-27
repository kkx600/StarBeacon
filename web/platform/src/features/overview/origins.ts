import type { AddressInfo, AddressLocation } from '../../addressInfo';

export interface AlertOrigins {
  total: number;
  complete: boolean;
  sources: (AddressInfo & { count: number })[];
  targets: (AddressInfo & { count: number })[];
  regions: (AddressLocation & { count: number })[];
}
