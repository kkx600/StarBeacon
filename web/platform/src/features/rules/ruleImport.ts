import type { RulePackage } from '@starbeacon/shared/types.ts';

export const maxRuleFileBytes = 64 * 1024 * 1024;
export interface RuleImportResult {
  package: RulePackage;
  rules: number;
  disabled: number;
  skipped: Record<string, number>;
}
const skipReasons: Record<string, string> = {
  action: '动作不是 alert',
  capability: '需要独立授权的关键词',
  syntax: '缺少编号或无法识别',
  duplicate: '编号重复',
};
export function importSummary(result: RuleImportResult): string {
  const skipped = Object.entries(result.skipped ?? {}).filter(([, count]) => count > 0);
  return [
    `已导入 ${result.rules} 条规则`,
    ...(result.disabled ? [`${result.disabled} 条停用规则未导入`] : []),
    ...skipped.map(([reason, count]) => `略过 ${count} 条（${skipReasons[reason] ?? '不适用'}）`),
  ].join('，');
}
