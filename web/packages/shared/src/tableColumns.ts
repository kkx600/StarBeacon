import type { TableColumnType } from 'ant-design-vue';

// optional：窄屏放不下时可以先收起的列，数值越小越先收起；0 表示始终显示。
export type ListColumn<Row> = TableColumnType<Row> & { optional?: number };

const revision = /修订$|代次$|摘要$|SHA|指纹$/,
  identifier = /编号$|标识$|注册身份$|^SID$/,
  descriptive = /名称|标题|规则$|账号|说明|对象|目标|网卡|端点|IP|场景|主题|任务$/;
const defaultWidth = 120;

export const columnTitle = (column: { title?: unknown }) => (typeof column.title === 'string' ? column.title : '');
export const columnID = (column: { key?: unknown; dataIndex?: unknown; title?: unknown }) =>
  String(column.key ?? column.dataIndex ?? columnTitle(column));
export const widthOf = (column: { width?: unknown }) => (typeof column.width === 'number' ? column.width : defaultWidth);
export const totalWidth = (columns: readonly { width?: unknown }[]) =>
  columns.reduce((sum, column) => sum + widthOf(column), 0);

// 版本摘要类最先收起，其次是内部编号；没有其他可辨认内容时保留第一个编号列。
function priority<Row>(column: ListColumn<Row>, index: number, columns: readonly ListColumn<Row>[]): number {
  if (column.optional !== undefined) return column.optional;
  const title = columnTitle(column);
  if (!title || column.fixed) return 0;
  if (revision.test(title)) return 1;
  if (!identifier.test(title)) return 0;
  const named = columns.some(item => !identifier.test(columnTitle(item)) && descriptive.test(columnTitle(item)));
  return named || columns.findIndex(item => identifier.test(columnTitle(item))) !== index ? 2 : 0;
}

// 返回放不下时应收起的列。available 为零表示宽度未知，不收起任何列。
export function collapsedColumns<Row>(columns: readonly ListColumn<Row>[], available: number): Set<string> {
  const hidden = new Set<string>();
  if (available <= 0) return hidden;
  let used = totalWidth(columns);
  const candidates = columns
    .map((column, index) => ({ column, index, rank: priority(column, index, columns) }))
    .filter(item => item.rank > 0)
    .sort((a, b) => a.rank - b.rank || b.index - a.index);
  for (const { column } of candidates) {
    if (used <= available) break;
    hidden.add(columnID(column));
    used -= widthOf(column);
  }
  return hidden;
}
