import type { RouteRecordRaw, RouteLocationNormalized } from 'vue-router';
import {
  canInvestigateIncidents,
  canManageDecisionPolicies,
  hasPlatformCapability,
  type Principal,
} from '@starbeacon/shared/types.ts';
import {
  navigationGroups,
  navigationWorkspaces,
  platformScreens,
  workspacePath,
  type PlatformScreen,
} from '@starbeacon/shared/navigation.ts';

const components: Record<string, NonNullable<RouteRecordRaw['component']>> = {
  watchlists: () => import('./views/WatchlistsView.vue'),
  intelligence: () => import('./views/IntelligenceView.vue'),
  correlation: () => import('./views/CorrelationView.vue'),
  dataSources: () => import('./views/DataSourcesView.vue'),
  logs: () => import('./views/LogsView.vue'),
  overview: () => import('./views/OverviewView.vue'),
  screen: () => import('./views/ScreenView.vue'),
  sensors: () => import('./views/SensorsView.vue'),
  releases: () => import('./features/releases/ReleasesWorkspace.vue'),
  rules: () => import('./views/RulesView.vue'),
  alerts: () => import('./views/AlertsView.vue'),
  traffic: () => import('./views/TrafficView.vue'),
  applicationMetrics: () => import('./features/applications/ApplicationMetricsWorkspace.vue'),
  assets: () => import('./views/InventoryView.vue'),
  operations: () => import('./views/OperationsView.vue'),
  governance: () => import('./features/governance/GovernanceWorkspace.vue'),
  notifications: () => import('./views/NotificationsView.vue'),
  models: () => import('./views/ModelsView.vue'),
  aiOps: () => import('./views/AiOpsView.vue'),
  assistant: () => import('./views/AssistantView.vue'),
  reports: () => import('./views/ReportsView.vue'),
  retention: () => import('./views/RetentionView.vue'),
  incidents: () => import('./views/IncidentsView.vue'),
  responseMetrics: () => import('./views/ResponseMetricsView.vue'),
  pipelineLatency: () => import('./views/PipelineLatencyView.vue'),
  settings: () => import('./views/SettingsView.vue'),
  responseActions: () => import('./views/ResponseActionsView.vue'),
  gatewayBlocks: () => import('./views/GatewayBlocksView.vue'),
  responseDevices: () => import('./views/ResponseDevicesView.vue'),
  responsePlugins: () => import('./views/ResponsePluginsView.vue'),
  playbooks: () => import('./views/PlaybooksView.vue'),
  playbookRuns: () => import('./views/PlaybookRunsView.vue'),
};
function decisionPolicyScreen(screen: PlatformScreen): boolean {
  return ['decision-policies', 'decision-evaluations', 'ai-ops', 'playbooks', 'playbook-runs'].includes(screen.id);
}
function incidentScreen(screen: PlatformScreen): boolean {
  return screen.id === 'incidents' || screen.id === 'response-metrics';
}

export function decisionAutomationSettings(route: Pick<RouteLocationNormalized, 'path' | 'query'>): boolean {
  return route.path === '/system/settings' && route.query.section === 'automation';
}

export function screenMeta(screen: PlatformScreen) {
  const workspace = navigationWorkspaces.find(item => item.id === screen.workspace)!;
  const related = platformScreens.filter(item => item.workspace === screen.workspace);
  return {
    title: screen.title,
    screenID: screen.id,
    // 大屏占满浏览器窗口，不显示导航。
    standalone: screen.module === 'screen',
    navGroup: workspace.group,
    navWorkspace: workspace.id,
    admin: !!screen.admin,
    decisionPolicy: decisionPolicyScreen(screen),
    incidentAccess: incidentScreen(screen),
    workspaceView: screen.view,
    syncMode: screen.mode,
    allowedViews: [...new Set(related.flatMap(item => (item.view ? [item.view] : [])))],
    viewPaths: Object.fromEntries(
      platformScreens
        .filter(item => item.module === screen.module && item.view && item.mode !== 'rollouts')
        .map(item => [item.view, item.path]),
    ),
    modePaths:
      screen.view === 'sync' ? { plans: '/detection/rules/sync', rollouts: '/detection/rules/rollouts' } : undefined,
  };
}

export function platformRoutes(): RouteRecordRaw[] {
  const routes: RouteRecordRaw[] = [];
  function insert(path: string, record: RouteRecordRaw) {
    const parts = path.slice(1).split('/');
    let level = routes;
    parts.forEach((part, index) => {
      const pathKey = index === 0 ? '/' + part : part;
      let node = level.find(item => item.path === pathKey);
      if (!node) {
        node = { path: pathKey, children: [] } as RouteRecordRaw;
        level.push(node);
      }
      if (index === parts.length - 1) Object.assign(node, record, { path: pathKey });
      else {
        node.children ??= [];
        level = node.children;
      }
    });
  }
  for (const screen of platformScreens) {
    insert(screen.path, {
      path: screen.path,
      component: components[screen.module]!,
      meta: screenMeta(screen),
      ...(screen.module === 'alerts'
        ? {
            props: (route: RouteLocationNormalized) => ({
              advanced: screen.id === 'search',
              window: Object.fromEntries(
                ['start', 'end', 'source_ip', 'destination_ip', 'alert', 'at'].map(key => {
                  const value = route.query[key];
                  return [key, typeof value === 'string' ? value : undefined];
                }),
              ),
            }),
          }
        : {}),
    });
  }
  // 逐包查看由归档、会话分段和告警打开，不单独出现在菜单中。
  insert('/traffic/packets', {
    path: '/traffic/packets',
    component: () => import('./features/traffic/PacketViewer.vue'),
    meta: { title: '逐包查看', navGroup: 'traffic', navWorkspace: 'sessions', admin: true },
  });
  for (const workspace of navigationWorkspaces) {
    if (platformScreens.some(item => item.workspace === workspace.id)) continue;
    insert(workspacePath(workspace), {
      path: workspacePath(workspace),
      component: () => import('./views/UnavailableView.vue'),
      meta: { title: workspace.title, navGroup: workspace.group, navWorkspace: workspace.id, admin: true },
    });
  }
  // 目录父级进入 navigation.json 中排在首位的子页面，查询条件与定位标记随重定向保留；各父级默认页由导航测试固定。
  function defaults(items: RouteRecordRaw[], prefix = '') {
    for (const item of items) {
      const full = prefix ? prefix + '/' + item.path : item.path;
      if (!item.component && item.children?.length) {
        item.redirect = { path: full + '/' + item.children[0]!.path };
        defaults(item.children, full);
      }
    }
  }
  defaults(routes);
  return routes;
}

const scopedScreens = new Set(['overview', 'assets', 'alerts', 'search', 'packets']);

export function allowedPlatformPage(user: Principal, route: Pick<RouteLocationNormalized, 'path' | 'query' | 'meta'>) {
  if (user.role === 'admin') return true;
  const { meta } = route;
  const policy = canManageDecisionPolicies(user) && (meta.decisionPolicy || decisionAutomationSettings(route));
  const incident = canInvestigateIncidents(user) && meta.incidentAccess;
  if (!user.access) return !meta.admin || !!(policy || incident);
  if (!meta.screenID && !meta.admin && route.path !== '/system/settings') return true;
  const id = String(meta.screenID ?? '');
  if (id === 'reports') return hasPlatformCapability(user, 'reports.read');
  if (user.access.asset_group_id) return scopedScreens.has(id) && hasPlatformCapability(user, 'observations.read');
  if (policy || incident) return true;
  if (id === 'audit' || id === 'login-logs') return hasPlatformCapability(user, 'audits.read');
  return !meta.admin && hasPlatformCapability(user, 'observations.read');
}

export function platformHome(user: Principal | null | undefined): string {
  if (!user?.access || user.role === 'admin') return '/overview/dashboard';
  if (user.access.asset_group_id && hasPlatformCapability(user, 'observations.read')) return '/inventory/list';
  if (hasPlatformCapability(user, 'observations.read')) return '/overview/dashboard';
  if (hasPlatformCapability(user, 'audits.read')) return '/system/audit/operations';
  if (hasPlatformCapability(user, 'reports.read')) return '/reports/records';
  return '/no-access';
}

export function navigationForRole(
  admin: boolean,
  decisionPolicy = false,
  incidentAccess = false,
  user?: Principal | null,
) {
  return navigationGroups.flatMap(group => {
    const children = navigationWorkspaces
      .filter(workspace => workspace.group === group.id)
      .flatMap(workspace => {
        const screen = platformScreens.find(
          item =>
            item.workspace === workspace.id &&
            (user?.access
              ? allowedPlatformPage(user, { path: item.path, query: {}, meta: screenMeta(item) })
              : !item.admin ||
                admin ||
                (decisionPolicy && decisionPolicyScreen(item)) ||
                (incidentAccess && incidentScreen(item))),
        );
        return screen ? [{ key: workspace.id, label: workspace.title, path: screen.path }] : [];
      });
    return children.length ? [{ key: group.id, label: group.title, icon: group.icon, children }] : [];
  });
}
