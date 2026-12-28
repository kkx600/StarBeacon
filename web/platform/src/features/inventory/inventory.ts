export type InventoryKind = 'assets' | 'groups' | 'networks' | 'organizations' | 'businesses';
export type AssetLifecycle = 'in_use' | 'maintenance' | 'retired';
export interface GroupRule {
  tags?: string[];
  network_domain?: string;
  prefix?: string;
  organization_id?: string;
  business_id?: string;
}
export interface AssetInterface {
  name: string;
  mac: string;
  ips: string[];
}
export interface EDRBinding {
  sensor_id: string;
  registration_id: string;
  connector_id: string;
  device_id: string;
  config_sha256: string;
  host_id: string;
  protected: boolean;
}
export interface InventoryData {
  name: string;
  active: boolean;
  description: string;
  owner?: string;
  group_id?: string;
  network_domain?: string;
  criticality?: string;
  interfaces?: AssetInterface[];
  edr?: EDRBinding;
  prefix?: string;
  purpose?: string;
  lifecycle?: AssetLifecycle;
  organization_id?: string;
  business_id?: string;
  tags?: string[];
  service_hours?: string;
  rule?: GroupRule;
  claim?: { ip: string; event_id: string; raw_sha256: string; observed_at: string };
}
export interface InventoryRecord {
  id: string;
  kind: InventoryKind;
  revision: number;
  data: InventoryData;
  created_at: string;
  updated_at: string;
  valid_until?: string;
}
export interface InventoryPage {
  items: InventoryRecord[];
  next_cursor: string;
}
export const inventoryNames: Record<InventoryKind, string> = {
  assets: '资产目录',
  groups: '资产组',
  networks: '网段定义',
  organizations: '组织目录',
  businesses: '业务系统',
};
export const inventoryObjectNames: Record<InventoryKind, string> = {
  assets: '资产',
  groups: '资产组',
  networks: '网段',
  organizations: '组织',
  businesses: '业务系统',
};
// 目录为空时说明这一项的用处和下一步。
export const inventoryGuides: Record<InventoryKind, string> = {
  assets: '还没有登记资产。可以新建，也可以从“被动发现”中认领流量里出现过的地址。',
  groups: '还没有资产组。分组后可以按组授权、统计和分派告警。',
  networks: '还没有网段。登记内部网段后，才能区分内外网并进行被动发现。',
  organizations: '还没有组织。登记部门或分公司后，可以把资产归到责任单位。',
  businesses: '还没有业务系统。登记后可以查看告警影响到哪些业务。',
};
export const criticalityNames: Record<string, string> = { critical: '关键', high: '重要', normal: '一般', low: '低' };
export const lifecycleNames = { in_use: '在用', maintenance: '维护', retired: '退役' } as const;
export function assetPhase(data: InventoryData): AssetLifecycle {
  return data.lifecycle ?? (data.active ? 'in_use' : 'retired');
}
export const purposeNames: Record<string, string> = {
  internal: '内部网络',
  external: '外部网络',
  excluded: '禁止响应范围',
};
export function createDraft(kind: InventoryKind, data?: InventoryData): InventoryData {
  if (data) return JSON.parse(JSON.stringify(data)) as InventoryData;
  const base = { name: '', active: true, description: '' };
  if (kind === 'groups' || kind === 'organizations') return { ...base, owner: '' };
  if (kind === 'businesses')
    return { ...base, owner: '', organization_id: '', criticality: 'normal', service_hours: '' };
  if (kind === 'networks') return { ...base, group_id: '', network_domain: 'default', prefix: '', purpose: 'internal' };
  return { ...base, owner: '', group_id: '', network_domain: 'default', criticality: 'normal', interfaces: [] };
}
export function details(record: InventoryRecord): { label: string; value: string }[] {
  const data = record.data,
    rows = [
      { label: '名称', value: data.name },
      {
        label: '状态',
        value: record.kind === 'assets' ? lifecycleNames[assetPhase(data)] : data.active ? '启用' : '停用',
      },
      { label: '修订', value: String(record.revision) },
    ];
  if (record.kind !== 'networks') rows.push({ label: '责任人', value: data.owner || '未指定' });
  if (record.kind === 'assets' || record.kind === 'networks')
    rows.push(
      { label: '网络域', value: data.network_domain || '未指定' },
      { label: '资产组标识', value: data.group_id || '未分组' },
    );
  if (record.kind === 'assets')
    rows.push(
      { label: '重要性', value: criticalityNames[data.criticality ?? ''] ?? '未指定' },
      { label: '组织编号', value: data.organization_id || '未指定' },
      { label: '业务系统编号', value: data.business_id || '未指定' },
      { label: '标签', value: data.tags?.join('、') || '无' },
      {
        label: '网络接口',
        value:
          data.interfaces
            ?.map(iface => `${iface.name} · ${iface.mac || '未配置 MAC'} · ${iface.ips.join('、') || '未配置 IP'}`)
            .join('\n') || '未配置网络接口',
      },
    );
  if (record.kind === 'assets' && data.claim)
    rows.push({
      label: '认领观测',
      value: `${data.claim.ip} · ${data.claim.observed_at}\n${data.claim.event_id}\n${data.claim.raw_sha256}`,
    });
  if (record.kind === 'businesses')
    rows.push(
      { label: '组织编号', value: data.organization_id || '未指定' },
      { label: '业务时间', value: data.service_hours || '未指定' },
      { label: '重要性', value: criticalityNames[data.criticality ?? ''] ?? '未指定' },
    );
  if (record.kind === 'groups' && data.rule)
    rows.push(
      { label: '分组方式', value: '动态组' },
      { label: '标签', value: data.rule.tags?.join('、') || '不限' },
      {
        label: '网络域／网段',
        value: [data.rule.network_domain, data.rule.prefix].filter(Boolean).join(' / ') || '不限',
      },
      { label: '组织编号', value: data.rule.organization_id || '不限' },
      { label: '业务系统编号', value: data.rule.business_id || '不限' },
    );
  if (record.kind === 'networks')
    rows.push(
      { label: '网段', value: data.prefix || '未配置' },
      { label: '用途', value: purposeNames[data.purpose ?? ''] ?? '未指定' },
    );
  if (record.kind === 'assets' && data.edr)
    rows.push(
      { label: 'EDR 设备', value: data.edr.device_id },
      { label: 'EDR 终端编号', value: data.edr.host_id },
      { label: '隔离保护', value: data.edr.protected || data.criticality === 'critical' ? '启用' : '停用' },
    );
  rows.push({ label: '说明', value: data.description || '无' });
  return rows;
}
