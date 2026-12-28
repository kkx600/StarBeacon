import { createRouter, createWebHistory, type RouterHistory, type RouteRecordRaw } from 'vue-router';
import { collectorDefaultDestination, collectorMeta } from './navigation';
import { consoleSensor, returnToPlatform, routeBase } from './console';
import { session } from './session';

const workspace = () => import('./views/CollectorView.vue');
function collectorRoutes(): RouteRecordRaw[] {
  return [
    { path: '/', redirect: to => collectorDefaultDestination(to, '/overview/status') },
    { path: '/login', component: () => import('./views/LoginView.vue') },
    {
      path: '/unavailable',
      component: () => import('./views/ConsoleUnavailableView.vue'),
      meta: { title: '无法连接' },
    },
    { path: '/access-denied', component: () => import('./views/AccessDeniedView.vue'), meta: { title: '访问受限' } },
    {
      path: '/overview',
      redirect: to => collectorDefaultDestination(to, '/overview/status'),
      children: [
        { path: 'status', component: workspace, meta: collectorMeta('overview') },
        { path: 'upgrade', component: workspace, meta: collectorMeta('upgrade') },
      ],
    },
    {
      path: '/network',
      redirect: to => collectorDefaultDestination(to, '/network/interfaces'),
      children: [
        { path: 'interfaces', component: workspace, meta: collectorMeta('interfaces') },
        { path: 'capture', component: workspace, meta: collectorMeta('capture') },
        { path: 'archives', component: workspace, meta: collectorMeta('archives') },
        { path: 'syslog', component: workspace, meta: collectorMeta('syslog') },
      ],
    },
    {
      path: '/connection',
      redirect: to => collectorDefaultDestination(to, '/connection/identity'),
      children: [{ path: 'identity', component: workspace, meta: collectorMeta('identity') }],
    },
    {
      path: '/rules',
      redirect: to => collectorDefaultDestination(to, '/rules/samples'),
      children: [
        { path: 'samples', component: workspace, meta: collectorMeta('samples') },
        { path: 'tasks', component: workspace, meta: collectorMeta('tasks') },
      ],
    },
    {
      path: '/response',
      redirect: to => collectorDefaultDestination(to, '/response/devices'),
      children: [{ path: 'devices', component: workspace, meta: collectorMeta('responses') }],
    },
    {
      path: '/:pathMatch(.*)*',
      component: () => import('@starbeacon/shared/components/NotFound.vue'),
      props: { home: '/overview/status' },
      meta: { title: '页面不存在' },
    },
  ];
}

export function createCollectorRouter(history: RouterHistory = createWebHistory(routeBase)) {
  const router = createRouter({ history, scrollBehavior: () => ({ top: 0 }), routes: collectorRoutes() });
  router.beforeEach(async to => {
    if (to.path === '/login' || to.path === '/unavailable') return;
    try {
      await session.restore();
    } catch {
      return { path: consoleSensor ? '/unavailable' : '/login', query: { redirect: to.fullPath } };
    }
    if (!session.current.value) {
      if (!consoleSensor) return { path: '/login', query: { redirect: to.fullPath } };
      // 平台登录已失效，登录后回到探针管理。
      returnToPlatform('/login?redirect=/sensors/list');
      return false;
    }
    if (to.meta.admin && session.current.value.role !== 'admin')
      return { path: '/access-denied', query: { redirect: to.fullPath } };
  });
  return router;
}

export const router = createCollectorRouter();
