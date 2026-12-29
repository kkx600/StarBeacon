import { isID, isRecord } from '@starbeacon/shared/utils/validate.ts';
import { session } from '../../session';

// 与接口一致：一级只有一名审批人时是字符串，多人或不限定时是数组。
export type ApproverLevel = string | string[];
export interface ApproverOption {
  id: string;
  name: string;
}
export interface Approver extends ApproverOption {
  plan_access: boolean;
}
export const maxApprovalLevels = 3;
const maxLevelApprovers = 8;

export function levelIDs(level: ApproverLevel): string[] {
  return typeof level === 'string' ? [level] : level;
}
export function approvalLevels(count: number, approvers?: ApproverLevel[]): string[][] {
  return Array.from({ length: Math.max(1, count) }, (_, i) => [...levelIDs(approvers?.[i] ?? [])]);
}
export function encodeLevels(levels: string[][]): ApproverLevel[] | undefined {
  return levels.some(level => level.length)
    ? levels.map(level => (level.length === 1 ? level[0]! : [...level]))
    : undefined;
}
function staffed(levels: string[][], used: string[]): boolean {
  const [level, ...rest] = levels;
  if (!level) return true;
  if (!level.length) return staffed(rest, used);
  return level.some(value => !used.includes(value) && staffed(rest, [...used, value]));
}
export function validApprovers(value: unknown, count: number): value is ApproverLevel[] {
  if (!Array.isArray(value) || value.length !== count) return false;
  const levels = value.map(level => (typeof level === 'string' ? [level] : (level as unknown)));
  return (
    levels.every(
      (level): level is string[] =>
        Array.isArray(level) &&
        level.length <= maxLevelApprovers &&
        level.every(isID) &&
        new Set(level).size === level.length,
    ) && staffed(levels, [])
  );
}
// 每人只能确认一级，并且确认后剩余级别仍须有人能够确认。
export function mayApprove(approvers: ApproverLevel[] | undefined, decided: string[], actor?: string): boolean {
  if (!actor || decided.includes(actor)) return false;
  const levels = (approvers ?? []).map(levelIDs),
    level = levels[decided.length];
  return (
    !level ||
    ((!level.length || level.includes(actor)) && staffed(levels.slice(decided.length + 1), [...decided, actor]))
  );
}
export function approverNames(level: ApproverLevel | undefined, options: ApproverOption[]): string {
  const ids = levelIDs(level ?? []);
  return ids.length
    ? ids.map(value => options.find(option => option.id === value)?.name ?? value).join('、')
    : '任何有处置权限的人';
}
export async function readApprovers(signal: AbortSignal): Promise<Approver[]> {
  const data = await session.api.request<unknown>('/decision-policies/approvers', { signal });
  if (
    !isRecord(data) ||
    !Array.isArray(data.items) ||
    !data.items.every(
      v => isRecord(v) && isID(v.id) && typeof v.name === 'string' && typeof v.plan_access === 'boolean',
    )
  )
    throw new Error('审批人列表不完整，请刷新后重试。');
  return data.items as Approver[];
}
