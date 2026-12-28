import type { InjectionKey, Ref } from 'vue';

// 平台页面共用的探针名称目录。采集器只有自身一个探针，不提供该目录，相关组件按编号处理。
export interface SensorDirectory {
  names: Readonly<Ref<ReadonlyMap<string, string>>>;
  load: () => Promise<void>;
}
export const sensorDirectory: InjectionKey<SensorDirectory> = Symbol('探针目录');
