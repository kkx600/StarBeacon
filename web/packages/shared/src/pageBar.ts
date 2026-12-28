import { inject, provide, shallowRef, type InjectionKey, type ShallowRef } from 'vue';

type Slot = ShallowRef<HTMLElement | undefined>;
interface PageBar {
  // 有功能页签的页面把页头放到页签同一行，由页签组件提供落点。
  tabs: Slot;
  // 页头的动作区。内层面板通过 PageActions 把刷新、新建等整页动作放到这里。
  actions: Slot;
}
const key: InjectionKey<PageBar> = Symbol('page-bar');
const create = (): PageBar => ({ tabs: shallowRef(), actions: shallowRef() });

// 由外壳提供。组件脱离外壳单独使用时没有落点，内容留在原位。
export const providePageBar = () => provide(key, create());
export const usePageBar = () => inject(key, create, true);
