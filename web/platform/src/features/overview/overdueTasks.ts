import { canInvestigateIncidents, type Principal } from '@starbeacon/shared/types.ts';
import { incidentID } from '../incidents/incident';
import { taskInstant, validTaskTime } from '../incidents/incidentTask';
import { keys, type CoverageWindow } from './coverage';
import { isCount } from '@starbeacon/shared/utils/validate.ts';

export interface OverdueTask {
  id: string;
  incident_id: string;
  revision: number;
  title: string;
  status: 'open' | 'in_progress';
  assignee_name: string;
  due_at: string;
}
export interface OverdueTasksPage {
  definition: 'incident-task-backlog.v1';
  window: CoverageWindow;
  tenant_id: string;
  snapshot: string;
  page: number;
  limit: number;
  total: number;
  items: OverdueTask[];
}

export function canViewOverdueTasks(user: Principal | null | undefined) {
  return (
    !!user &&
    !user.access?.asset_group_id &&
    canInvestigateIncidents(user) &&
    (user.role === 'admin' || !user.access || user.access.permissions.includes('incidents.manage'))
  );
}

export function validOverdueTasks(
  value: unknown,
  tenant: string,
  window: CoverageWindow,
  page: number,
  limit: number,
): value is OverdueTasksPage {
  if (
    !keys(value, 'definition tenant_id window snapshot total page limit items') ||
    value.definition !== 'incident-task-backlog.v1' ||
    value.tenant_id !== tenant ||
    !keys(value.window, 'start end') ||
    !validTaskTime(value.window.start) ||
    !validTaskTime(value.window.end) ||
    taskInstant(value.window.start) !== taskInstant(window.start) ||
    taskInstant(value.window.end) !== taskInstant(window.end) ||
    value.page !== page ||
    value.limit !== limit ||
    !isCount(value.total) ||
    typeof value.snapshot !== 'string' ||
    !/^[a-f0-9]{64}$/.test(value.snapshot) ||
    !Array.isArray(value.items) ||
    value.items.length !== Math.min(limit, Math.max(0, value.total - (page - 1) * limit))
  )
    return false;
  const seen = new Set<string>();
  const cutoff = taskInstant(window.end);
  return value.items.every(row => {
    if (
      !keys(row, 'id incident_id revision title status assignee_name due_at') ||
      !incidentID(row.id) ||
      seen.has(row.id) ||
      !incidentID(row.incident_id) ||
      !isCount(row.revision) ||
      row.revision < 1 ||
      row.revision > 1000 ||
      typeof row.title !== 'string' ||
      !row.title.trim() ||
      typeof row.assignee_name !== 'string' ||
      (row.status !== 'open' && row.status !== 'in_progress') ||
      !validTaskTime(row.due_at) ||
      taskInstant(row.due_at) >= cutoff
    )
      return false;
    seen.add(row.id);
    return true;
  });
}
