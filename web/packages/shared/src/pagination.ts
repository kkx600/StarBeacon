import { formatNumber } from './utils/format.ts';
// 全部列表共用的分页标准：每页条数、默认值和总数文案只在这里定义。
export const pageSizeOptions = [10, 20, 50, 100] as const;
export const defaultPageSize = 20;

export function cursorQuery(cursor: string, limit: number): string {
  const params = new URLSearchParams();
  if (cursor) params.set('cursor', cursor);
  if (limit !== defaultPageSize) params.set('limit', String(limit));
  return params.size ? '?' + params : '';
}

export function totalText(total: number | bigint | string): string {
  return `共 ${formatNumber(BigInt(total))} 条`;
}

// 取出当前页的记录；页码超出范围时回到最后一页。
export function pageOf<T>(rows: readonly T[], page: number, pageSize: number): T[] {
  const last = Math.max(1, Math.ceil(rows.length / pageSize));
  const current = Math.min(Math.max(1, page), last);
  return rows.slice((current - 1) * pageSize, current * pageSize);
}

// 组件库表格自带分页时使用的标准配置（本地数据的页码分页）。
export function tablePagination() {
  return {
    defaultPageSize,
    pageSizeOptions: pageSizeOptions.map(String),
    showSizeChanger: true,
    showTotal: totalText,
    hideOnSinglePage: true,
    size: 'small' as const,
  };
}
