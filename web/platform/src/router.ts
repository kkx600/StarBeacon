import { createRouter, createWebHistory } from 'vue-router';
import { allowedPlatformPage, platformHome, platformRoutes } from './navigation';
import { session } from './session';
export const router = createRouter({
  history: createWebHistory(import.meta.env.BASE_URL),
  scrollBehavior: () => ({ top: 0 }),
  routes: [
    { path: '/', redirect: '/overview/dashboard' },
    { path: '/login', component: () => import('./views/LoginView.vue') },
    { path: '/no-access', component: () => import('./views/NoAccessView.vue') },
    { path: '/system/accounts', redirect: '/system/settings/users' },
    { path: '/system/accounts/users', redirect: '/system/settings/users' },
    { path: '/system/users', redirect: '/system/identity/authentication' },
    { path: '/sensors/releases', redirect: '/system/settings/versions/rules' },
    ...platformRoutes(),
    {
      path: '/:pathMatch(.*)*',
      component: () => import('@starbeacon/shared/components/NotFound.vue'),
      props: { home: '/sensors/list' },
    },
  ],
});
router.beforeEach(async to => {
  if (to.path === '/login') return;
  try {
    await session.restore();
  } catch {
    return { path: '/login', query: { redirect: to.fullPath } };
  }
  if (!session.current.value) return { path: '/login', query: { redirect: to.fullPath } };
  if (!allowedPlatformPage(session.current.value, to))
    return session.current.value.access ? platformHome(session.current.value) : '/sensors/list';
});
