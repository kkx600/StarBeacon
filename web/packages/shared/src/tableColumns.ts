import type { TableColumnType } from 'ant-design-vue';

// optional：窄屏放不下时可以先收起的列，数值越小越先收起；0 表示始终显示。
export type ListColumn<Row> = TableColumnType<Row> & { optional?: number };

const revision = /修订$|代次$|摘要$|SHA|指纹$/,
  opaque = /代次$|SHA/,
  identifier = /编号$|标识$|注册身份$|^SID$/,
  descriptive = /名称|标题|规则$|账号|说明|对象|目标|网卡|端点|IP|场景|主题|任务$|证据$/;
const defaultWidth = 120;

export const isIdentifier = (column: { title?: unknown }) => identifier.test(columnTitle(column));
export const columnTitle = (column: { title?: unknown }) => (typeof column.title === 'string' ? column.title : '');
export const columnID = (column: { key?: unknown; dataIndex?: unknown; title?: unknown }) =>
  String(column.key ?? column.dataIndex ?? columnTitle(column));
export const widthOf = (column: { width?: unknown }) =>
  typeof column.width === 'number' ? column.width : defaultWidth;
export const totalWidth = (columns: readonly { width?: unknown }[]) =>
  columns.reduce((sum, column) => sum + widthOf(column), 0);

// 将列宽压缩到可用宽度。可省略显示的列先让出最多 35%，仍不够再由全部列按比例分担，避免时间、端点和按钮被盖住。
export function fitColumns<Column extends { width?: unknown; ellipsis?: unknown; fixed?: unknown }>(
  columns: readonly Column[],
  room: number,
): Column[] {
  const deficit = totalWidth(columns) - room;
  if (deficit <= 0) return [...columns];
  const flexible = columns.filter(column => column.ellipsis && !column.fixed);
  const spare = Math.min(deficit, totalWidth(flexible) * 0.35);
  const flexRatio = flexible.length ? 1 - spare / totalWidth(flexible) : 1;
  const ratio = room / (totalWidth(columns) - spare);
  return columns.map(column => ({
    ...column,
    width: Math.floor(widthOf(column) * (flexible.includes(column) ? flexRatio : 1) * ratio),
  }));
}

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

// 记录自身的编号和注册代次对阅读没有帮助，有名称等内容时默认收起，需要时可在列设置中打开。
function needless<Row>(column: ListColumn<Row>, index: number, rank: number): boolean {
  if (!rank) return false;
  const title = columnTitle(column);
  return opaque.test(title) || (index === 0 && column.optional === undefined && identifier.test(title));
}

// 返回默认收起的列。available 为零表示宽度未知，不收起任何列。
export function collapsedColumns<Row>(columns: readonly ListColumn<Row>[], available: number): Set<string> {
  const hidden = new Set<string>();
  if (available <= 0) return hidden;
  let used = totalWidth(columns);
  const candidates = columns
    .map((column, index) => ({ column, index, rank: priority(column, index, columns) }))
    .filter(item => item.rank > 0)
    .map(item => ({ ...item, needless: needless(item.column, item.index, item.rank) }))
    .sort((a, b) => Number(b.needless) - Number(a.needless) || a.rank - b.rank || b.index - a.index);
  for (const { column, needless: always } of candidates) {
    if (used <= available && !always) break;
    hidden.add(columnID(column));
    used -= widthOf(column);
  }
  return hidden;
}
