import { mount } from '@vue/test-utils';
import { defineComponent, Fragment, h, onBeforeUnmount, onUnmounted, ref, Teleport } from 'vue';
import { createMemoryHistory, createRouter, RouterView } from 'vue-router';
import { expect, it, onTestFinished, vi } from 'vitest';

it('公共收尾在弹窗节点仍连接时卸载路由组件并移除宿主', async () => {
  const host = document.createElement('div');
  document.body.append(host);
  let dialogWasConnected = false;
  const unmounted = vi.fn();
  const detail = defineComponent({
    setup() {
      const dialog = ref<HTMLElement | null>(null);
      onBeforeUnmount(() => {
        dialogWasConnected = dialog.value?.isConnected === true;
      });
      onUnmounted(unmounted);
      return () =>
        h(Teleport, { to: document.body }, [
          h(Fragment, [h('section', { role: 'dialog', ref: dialog }, '归档详情'), h('button', '关闭')]),
        ]);
    },
  });
  const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/detail', component: detail }] });
  await router.push('/detail');
  mount(RouterView, { global: { plugins: [router] }, attachTo: host });
  expect(document.querySelector('[role="dialog"]')?.textContent).toBe('归档详情');
  onTestFinished(() => {
    expect(dialogWasConnected).toBe(true);
    expect(unmounted).toHaveBeenCalledOnce();
    expect(host.isConnected).toBe(false);
    expect(document.querySelector('[role="dialog"]')).toBeNull();
    expect(router.currentRoute.value.matched).toHaveLength(0);
  });
});
