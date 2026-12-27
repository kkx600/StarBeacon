import type { InjectionKey } from 'vue';

// 标记字段位于列表筛选区，时间区间据此合并为一行。
export const filterGrid: InjectionKey<true> = Symbol('filter-grid');
