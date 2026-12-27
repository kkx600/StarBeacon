<script setup lang="ts">
import { computed, defineAsyncComponent, h, nextTick, provide, shallowRef, watch } from 'vue';
import {
  AlertOutlined,
  ApiOutlined,
  BarChartOutlined,
  BellOutlined,
  ClusterOutlined,
  DashboardOutlined,
  FileProtectOutlined,
  RadarChartOutlined,
  RobotOutlined,
  SafetyCertificateOutlined,
  SettingOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons-vue';
import { allowedPlatformPage, navigationForRole, platformHome } from './navigation';
import { navigationGroups, navigationWorkspaces, platformScreens } from '@starbeacon/shared/navigation.ts';
import { useRoute, useRouter } from 'vue-router';
import { App as AApp, message as antMessage } from 'ant-design-vue';
import zhCN from 'ant-design-vue/es/locale/zh_CN';
import { appTheme } from '@starbeacon/shared/theme.ts';
import AppShell from '@starbeacon/shared/components/AppShell.vue';
import { session } from './session';
import { openCopilotAlert, updateCopilotOverview, type CopilotAlert } from './features/copilot/context';
import type { Overview } from './features/overview/overview';
const CopilotDrawer = defineAsyncComponent(() => import('./features/copilot/CopilotDrawer.vue'));
const PasswordDialog = defineAsyncComponent(() => import('./features/users/PasswordDialog.vue'));
const [message, MessageContextHolder] = antMessage.useMessage();
const route = useRoute(),
  router = useRouter();
const passwordOpen = shallowRef(false);
const assistantOpen = shallowRef(false);
const assistantAlert = shallowRef<CopilotAlert>();
const assistantOverview = shallowRef<Overview>();
let assistantTrigger: HTMLElement | undefined;
const user = session.current;
const shellKey = computed(() =>
  JSON.stringify([
    user.value?.tenant_id,
    user.value?.id,
    user.value?.role,
    user.value?.decision_policy_access,
    user.value?.incident_access,
    user.value?.access,
    user.value?.federated,
  ]),
);
const icons = {
  AlertOutlined,
  ApiOutlined,
  BarChartOutlined,
  BellOutlined,
  ClusterOutlined,
  DashboardOutlined,
  FileProtectOutlined,
  RadarChartOutlined,
  RobotOutlined,
  SafetyCertificateOutlined,
  SettingOutlined,
  ThunderboltOutlined,
};
const sections = computed(() =>
  navigationForRole(
    user.value?.role === 'admin',
    user.value?.decision_policy_access === true,
    user.value?.incident_access === true,
    user.value,
  ),
);
const items = computed(() =>
  sections.value.map(group => {
    const icon = () => h(icons[group.icon as keyof typeof icons]);
    const children = group.children.map(item => ({
      key: 'workspace:' + item.key,
      label: item.label,
      title: item.label,
    }));
    return children.length === 1
      ? { ...children[0]!, icon }
      : { key: 'group:' + group.key, label: group.label, icon, children };
  }),
);
const workspace = computed(() => navigationWorkspaces.find(item => item.id === route.meta.navWorkspace));
// 规则包与应用识别共用编辑工作区，浏览器前进、后退时保留当前账号的未保存草稿。
const pageKey = computed(() =>
  route.meta.navWorkspace === 'rules' &&
  (route.meta.workspaceView === 'packages' || route.meta.workspaceView === 'applications')
    ? 'rule-package-workspace'
    : route.path,
);
const activeWorkspace = computed(() => {
  const item = workspace.value;
  if (!item || !user.value || !allowedPlatformPage(user.value, route)) return;
  return { key: item.id, label: item.title, path: route.path };
});
const assistantAllowed = computed(() => !!user.value && (!user.value.access || user.value.role === 'admin'));
const assistantPath = computed(
  () => platformScreens.find(screen => screen.id === 'chat' && (!screen.admin || user.value?.role === 'admin'))?.path,
);
function openAssistant(alert?: CopilotAlert) {
  if (!assistantAllowed.value) return;
  assistantTrigger = document.activeElement instanceof HTMLElement ? document.activeElement : undefined;
  assistantAlert.value = alert;
  assistantOpen.value = true;
}
function closeAssistant(restoreFocus = false) {
  assistantOpen.value = false;
  assistantAlert.value = undefined;
  const trigger = assistantTrigger;
  assistantTrigger = undefined;
  if (restoreFocus) void nextTick(() => trigger?.focus());
}
provide(openCopilotAlert, openAssistant);
provide(updateCopilotOverview, snapshot => {
  assistantOverview.value = snapshot;
});
watch([shellKey, () => route.path], () => closeAssistant());
const breadcrumbs = computed(() => {
  const group = navigationGroups.find(item => item.id === route.meta.navGroup);
  const item = workspace.value;
  return [
    ...(group ? [{ label: group.title }] : []),
    ...(item ? [{ label: item.title }] : []),
    ...(route.meta.title && route.meta.title !== item?.title ? [{ label: String(route.meta.title) }] : []),
  ].filter((item, index, all) => !index || item.label !== all[index - 1]!.label);
});
function navigate(key: string) {
  const item = sections.value.flatMap(group => group.children).find(item => 'workspace:' + item.key === key);
  void router.push(item?.path ?? key);
}
watch(
  () => route.meta.title,
  title => {
    document.title = (title ? String(title) + ' · ' : '') + '星烽 StarBeacon';
  },
  { immediate: true },
);
watch(session.current, user => {
  if (!user) {
    passwordOpen.value = false;
    if (route.path !== '/login') void router.replace({ path: '/login', query: { redirect: route.fullPath } });
  } else if (!allowedPlatformPage(user, route)) {
    passwordOpen.value = false;
    void router.replace(user.access ? platformHome(user) : '/sensors/list');
  }
});
async function logout() {
  try {
    await session.logout();
    await router.replace('/login');
  } catch (e) {
    message.error(e instanceof Error ? e.message : '退出失败');
  }
}
</script>
<template>
  <a-config-provider :theme="appTheme" :locale="zhCN"
    ><AApp
      ><MessageContextHolder />
      <RouterView v-if="route.path === '/login' || route.meta.standalone" />
      <AppShell
        v-else
        :key="shellKey"
        title="态势感知系统"
        :brand-target="platformHome(user)"
        :username="user?.username ?? ''"
        :current="'workspace:' + String(route.meta.navWorkspace ?? '')"
        :breadcrumbs="breadcrumbs"
        :items="items"
        :active-workspace="activeWorkspace"
        :show-assistant="assistantAllowed"
        :allow-password-change="!user?.federated"
        @assistant="openAssistant()"
        @password="passwordOpen = true"
        @navigate="navigate"
        @logout="logout"
        ><RouterView :key="pageKey"
      /></AppShell>
      <CopilotDrawer
        v-if="assistantOpen && user && route.path !== '/login' && !route.meta.standalone"
        :context="String(route.meta.title ?? '星烽 StarBeacon')"
        :workspace="String(route.meta.navWorkspace ?? '')"
        :alert="assistantAlert"
        :overview="assistantOverview"
        :chat-path="assistantPath"
        @close="closeAssistant(true)"
      />
      <PasswordDialog v-if="passwordOpen" own @close="passwordOpen = false" /> </AApp
  ></a-config-provider>
</template>
