export interface ReleaseRef {
  label: string;
  version: string;
  commit: string;
  database_schema?: number;
}
export interface UpgradeOperation {
  id: string;
  kind: 'install' | 'upgrade' | 'rollback' | 'engine' | 'engine_rollback';
  phase: string;
  from?: ReleaseRef;
  to?: ReleaseRef;
  actor?: string;
  started: string;
  finished?: string;
  message?: string;
  engine_from?: string;
  engine_to?: string;
}
export interface UpgradePackage {
  product: 'platform' | 'collector';
  kind: 'full' | 'update';
  version: string;
  commit: string;
  arch: string;
  built_at: string;
  base_version?: string;
  size: number;
  changed: number;
  database_schema?: number;
}
export interface UpgradeView {
  version: string;
  commit: string;
  enabled: boolean;
  reason?: string;
  mode?: 'docker' | 'systemd';
  key_id?: string;
  current: ReleaseRef | null;
  previous: ReleaseRef | null;
  engine?: { version: string; previous?: string };
  pending: boolean;
  active: UpgradeOperation | null;
  package: UpgradePackage | null;
  history: UpgradeOperation[];
}

const record = (value: unknown): value is Record<string, unknown> =>
  !!value && typeof value === 'object' && !Array.isArray(value);
const release = (value: unknown) => value === null || (record(value) && typeof value.version === 'string');
const operation = (value: unknown) =>
  record(value) &&
  typeof value.id === 'string' &&
  typeof value.kind === 'string' &&
  typeof value.phase === 'string' &&
  Number.isFinite(Date.parse(String(value.started)));

export function validUpgradePackage(value: unknown): value is UpgradePackage {
  return (
    record(value) &&
    (value.product === 'platform' || value.product === 'collector') &&
    (value.kind === 'full' || value.kind === 'update') &&
    typeof value.version === 'string' &&
    typeof value.commit === 'string' &&
    Number.isSafeInteger(value.size) &&
    Number.isFinite(Date.parse(String(value.built_at)))
  );
}
export function validUpgradeView(value: unknown): value is UpgradeView {
  return (
    record(value) &&
    typeof value.version === 'string' &&
    typeof value.enabled === 'boolean' &&
    typeof value.pending === 'boolean' &&
    release(value.current ?? null) &&
    release(value.previous ?? null) &&
    (value.active == null || operation(value.active)) &&
    (value.package == null || validUpgradePackage(value.package)) &&
    Array.isArray(value.history) &&
    value.history.every(operation)
  );
}

export const upgradeKinds: Record<string, string> = {
  install: '安装',
  upgrade: '升级',
  rollback: '回退',
  engine: '升级检测引擎',
  engine_rollback: '回退检测引擎',
};
export const packageKinds = { full: '全量包', update: '增量包' } as const;
// 与升级程序的阶段顺序一致，采集器没有备份和数据库步骤。
export const upgradeSteps = [
  { phase: 'preparing', title: '准备新版本' },
  { phase: 'backup', title: '备份数据库' },
  { phase: 'stopping', title: '停止服务' },
  { phase: 'migrating', title: '调整数据库' },
  { phase: 'starting', title: '启动新版本' },
  { phase: 'checking', title: '核对运行' },
] as const;
// 升级记录中的版本变化。检测引擎与程序的版本分别记录。
export function upgradeVersions(item: UpgradeOperation): string {
  const engine = item.kind.startsWith('engine');
  const from = engine ? item.engine_from : item.from?.version;
  const to = engine ? item.engine_to : item.to?.version;
  return (from ? from + ' → ' : '') + (to ?? '—');
}
export function upgradeResult(item: UpgradeOperation): {
  text: string;
  tone: 'success' | 'warning' | 'danger' | 'info';
} {
  switch (item.phase) {
    case 'done':
      return { text: '成功', tone: 'success' };
    case 'restored':
      return { text: '失败，已还原', tone: 'warning' };
    case 'failed':
      return { text: '失败，未改动', tone: 'warning' };
    case 'stuck':
      return { text: '需要人工处理', tone: 'danger' };
    default:
      return { text: item.phase === 'restoring' ? '正在还原' : '进行中', tone: 'info' };
  }
}
export const maxUpgradePackageBytes = 512 * 1024 * 1024;
