<script setup lang="ts">
import { onScopeDispose, shallowRef, watch } from 'vue';
import {
  LogoutOutlined,
  MenuFoldOutlined,
  MenuUnfoldOutlined,
  RobotOutlined,
  SafetyCertificateOutlined,
  UserOutlined,
} from '@ant-design/icons-vue';
import { Avatar as AAvatar, Dropdown as ADropdown, Menu as AMenu } from 'ant-design-vue';
import NavigationMenu, { type NavigationItem } from './NavigationMenu.vue';
import { providePageBar } from '../pageBar';

export interface ShellWorkspace {
  key: string;
  label: string;
  path: string;
}

const AMenuItem = AMenu.Item;
providePageBar();
const props = withDefaults(
  defineProps<{
    title: string;
    username: string;
    current: string;
    items: NavigationItem[];
    brandTarget?: string;
    navigationLabel?: string;
    allowPasswordChange?: boolean;
    exitLabel?: string;
    showAssistant?: boolean;
    activeWorkspace?: ShellWorkspace;
    initialWorkspaces?: ShellWorkspace[];
  }>(),
  { navigationLabel: '主导航', exitLabel: '退出登录', initialWorkspaces: () => [] },
);
const emit = defineEmits<{ navigate: [path: string]; logout: []; password: []; assistant: [] }>();
// 半屏窗口放不下展开的侧栏，自动收起；手动展开时浮在内容上方，选择页面后收回。
const compact = window.matchMedia?.('(width < 1024px)');
const narrow = shallowRef(!!compact?.matches);
const collapsed = shallowRef(narrow.value);
const fit = (event: { matches: boolean }) => {
  narrow.value = event.matches;
  collapsed.value = event.matches;
};
compact?.addEventListener('change', fit);
onScopeDispose(() => compact?.removeEventListener('change', fit));
function navigate(path: string) {
  if (narrow.value) collapsed.value = true;
  emit('navigate', path);
}
const accountOpen = shallowRef(false);
const workspaceLimit = 5;
const visited = shallowRef(props.initialWorkspaces.slice(-workspaceLimit));

watch(
  () => props.activeWorkspace,
  workspace => {
    if (!workspace) return;
    const existing = visited.value.some(item => item.key === workspace.key);
    visited.value = existing
      ? visited.value.map(item => (item.key === workspace.key ? workspace : item))
      : [...visited.value, workspace].slice(-workspaceLimit);
  },
  { immediate: true },
);
</script>

<template>
  <a-layout class="app-shell" :class="{ 'is-collapsed': collapsed, 'is-floating': narrow && !collapsed }">
    <a-layout-sider
      class="shell-sidebar"
      :collapsed="collapsed"
      :width="212"
      theme="light"
      collapsible
      :trigger="null"
      :collapsed-width="64"
      :aria-label="navigationLabel"
      @collapse="(value: boolean) => (collapsed = value)"
    >
      <component
        :is="brandTarget ? 'button' : 'div'"
        class="brand"
        :type="brandTarget ? 'button' : undefined"
        :aria-label="brandTarget ? `星烽 StarBeacon · ${title}` : undefined"
        @click="brandTarget && navigate(brandTarget)"
      >
        <span class="brand-symbol" aria-hidden="true"><SafetyCertificateOutlined /></span>
        <span v-if="!collapsed" class="brand-copy"
          ><b>星烽 <span>StarBeacon</span></b
          ><small>{{ title }}</small></span
        >
      </component>
      <slot name="sidebar-top" :collapsed="collapsed" />
      <NavigationMenu class="main-menu" :current="current" :collapsed="collapsed" :items="items" @navigate="navigate" />
      <div v-if="$slots['sidebar-footer']" class="sidebar-footer">
        <slot name="sidebar-footer" :collapsed="collapsed" />
      </div>
    </a-layout-sider>
    <div v-if="narrow && !collapsed" class="shell-scrim" @click="collapsed = true" />
    <a-layout class="shell-main">
      <a-layout-header class="app-header">
        <div class="topbar-left">
          <a-button type="text" :aria-label="collapsed ? '展开导航' : '收起导航'" @click="collapsed = !collapsed">
            <MenuUnfoldOutlined v-if="collapsed" /><MenuFoldOutlined v-else />
          </a-button>
          <nav v-if="visited.length || $slots['workspace-actions']" class="workspace-tabs" aria-label="已访问工作区">
            <button
              v-for="workspace in visited"
              :key="workspace.key"
              type="button"
              :aria-current="workspace.key === activeWorkspace?.key ? 'page' : undefined"
              @click="emit('navigate', workspace.path)"
            >
              {{ workspace.label }}
            </button>
            <slot name="workspace-actions" />
          </nav>
          <span v-else class="header-title">{{ title }}</span>
        </div>
        <div class="topbar-actions">
          <slot name="header-before-actions" />
          <a-button v-if="showAssistant" class="copilot-entry" @click="emit('assistant')">
            <RobotOutlined aria-hidden="true" />AI 助手
          </a-button>
          <slot name="header-actions" />
          <a-dropdown v-model:open="accountOpen" :trigger="['click']">
            <button
              type="button"
              class="profile-button"
              :aria-label="username ? `账号菜单 · ${username}` : '账号菜单'"
              aria-haspopup="menu"
              :aria-expanded="accountOpen"
              :title="username"
            >
              <a-avatar :size="28"
                ><template #icon><UserOutlined /></template
              ></a-avatar>
              <span v-if="username" class="header-user">{{ username }}</span>
            </button>
            <template #overlay>
              <a-menu class="shell-account-menu" :selectable="false">
                <slot name="account-actions" />
                <a-menu-item v-if="allowPasswordChange" key="password" @click="emit('password')">修改密码</a-menu-item>
                <a-menu-item key="logout" @click="emit('logout')"
                  ><LogoutOutlined aria-hidden="true" /> {{ exitLabel }}</a-menu-item
                >
              </a-menu>
            </template>
          </a-dropdown>
        </div>
      </a-layout-header>
      <a-layout-content class="app-content content-area"><slot /></a-layout-content>
      <footer v-if="$slots.footer" class="app-footer"><slot name="footer" /></footer>
    </a-layout>
  </a-layout>
</template>

<style scoped>
.app-shell {
  min-height: 100vh;
  background: var(--workspace);
}
.shell-sidebar {
  position: sticky;
  top: 0;
  z-index: 30;
  height: 100vh;
  color: var(--side-text);
  background: var(--side-surface);
}
.shell-sidebar :deep(.ant-layout-sider-children) {
  display: flex;
  flex-direction: column;
}
.shell-sidebar .brand {
  color: var(--side-strong);
}
.shell-sidebar .brand-copy small {
  color: var(--side-text);
}
.is-floating .shell-sidebar {
  position: fixed;
  left: 0;
  box-shadow: 0 0 24px color-mix(in srgb, var(--side-surface) 28%, transparent);
}
.is-floating .shell-main {
  margin-left: 64px;
}
.shell-scrim {
  position: fixed;
  inset: 0;
  z-index: 29;
}
.shell-main {
  min-width: 0;
  background: var(--workspace);
}
.main-menu {
  flex: 1;
  min-height: 0;
  padding: 4px 8px 12px;
  overflow: hidden auto;
  scrollbar-color: var(--side-hover) transparent;
  color: var(--side-text);
  background: transparent;
  border-inline-end: 0;
}
.main-menu :deep(.ant-menu-submenu-title),
.main-menu :deep(.ant-menu-item) {
  width: 100%;
  height: 38px;
  margin: 2px 0;
  line-height: 38px;
  color: var(--side-text);
}
.main-menu :deep(.anticon),
.main-menu :deep(.ant-menu-submenu-arrow) {
  color: inherit;
}
.main-menu :deep(.ant-menu-sub.ant-menu-inline) {
  background: transparent;
}
.main-menu :deep(.ant-menu-sub .ant-menu-item) {
  height: 34px;
  font-size: 13px;
  line-height: 34px;
}
.main-menu :deep(.ant-menu-submenu-active > .ant-menu-submenu-title),
.main-menu :deep(.ant-menu-submenu-title:hover),
.main-menu :deep(.ant-menu-item:not(.ant-menu-item-selected):hover) {
  color: var(--side-strong);
  background: var(--side-hover);
}
.main-menu :deep(.ant-menu-submenu-selected > .ant-menu-submenu-title) {
  font-weight: 600;
  color: var(--side-strong);
}
.main-menu :deep(.ant-menu-item.ant-menu-item-selected) {
  font-weight: 600;
  color: var(--side-strong);
  background: var(--action);
}
.is-collapsed .main-menu {
  align-content: start;
  padding: 4px 8px;
}
.is-collapsed .main-menu :deep(.ant-menu-submenu-title),
.is-collapsed .main-menu :deep(.ant-menu-item) {
  display: grid;
  place-items: center;
  padding-inline: 0;
}
/* 收起后只显示图标。名称保留给读屏软件，不占位置，图标才能居中。 */
.is-collapsed .main-menu :deep(.ant-menu-title-content) {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip-path: inset(50%);
}
.is-collapsed .main-menu :deep(.ant-menu-submenu-arrow) {
  display: none;
}
.is-collapsed .main-menu :deep(.ant-menu-submenu-selected > .ant-menu-submenu-title) {
  background: var(--action);
}
.is-collapsed .brand {
  padding: 15px;
}
.sidebar-footer {
  display: flex;
  flex-shrink: 0;
  gap: var(--related-gap);
  align-items: center;
  height: 49px;
  padding: 0 23px;
  font-size: 12px;
  color: var(--side-text);
  border-top: 1px solid var(--side-line);
}
.is-collapsed .sidebar-footer {
  justify-content: center;
  padding: 0;
}
.app-header {
  height: 52px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--field-gap);
  line-height: normal;
  padding: 0 var(--panel-inset);
  background: var(--surface);
  border-bottom: 1px solid var(--line);
  position: sticky;
  top: 0;
  z-index: 15;
}
.topbar-left,
.topbar-actions {
  display: flex;
  align-items: center;
  gap: var(--related-gap);
}
.topbar-left {
  flex: 1;
  min-width: 0;
}
.topbar-actions {
  flex: none;
  white-space: nowrap;
}
.header-title,
.header-user {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.header-title {
  color: var(--muted);
}
.profile-button {
  border: 0;
  background: transparent;
  display: flex;
  align-items: center;
  gap: var(--related-gap);
  color: var(--record-text);
  padding: 3px;
  cursor: pointer;
}
.profile-button :deep(.ant-avatar) {
  flex: none;
  background: var(--nav-selected);
  color: var(--primary);
}
.header-user {
  max-width: 160px;
  font-size: 13px;
}
.workspace-tabs {
  display: flex;
  align-items: center;
  gap: var(--label-gap);
  min-width: 0;
  overflow-x: auto;
  scrollbar-width: none;
  white-space: nowrap;
}
.workspace-tabs > button,
.workspace-tabs > :slotted(button) {
  display: flex;
  align-items: center;
  flex: none;
  gap: 6px;
  height: 30px;
  padding: 0 12px;
  border: 0;
  border-radius: 6px;
  background: transparent;
  color: var(--muted);
  font-size: 13px;
  cursor: pointer;
}
.workspace-tabs > button:hover,
.workspace-tabs > :slotted(button:hover) {
  background: var(--row-hover);
  color: var(--text);
}
.workspace-tabs > button[aria-current='page'],
.workspace-tabs > :slotted(button[aria-current='page']) {
  background: var(--tab-selected);
  color: var(--link);
  font-weight: 600;
}
.workspace-tabs > button:focus-visible,
.workspace-tabs > :slotted(button:focus-visible) {
  outline-offset: -2px;
}
.app-content {
  padding: var(--page-inset);
  min-width: 0;
  max-width: 1920px;
  width: 100%;
  margin: 0 auto;
}
.app-footer {
  min-height: 43px;
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 0 24px;
  color: var(--muted);
  font-size: 12px;
  border-top: 1px solid var(--line);
}
@media (max-width: 1180px) {
  .header-user {
    max-width: 104px;
  }
}
</style>
