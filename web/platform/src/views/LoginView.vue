<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref } from 'vue';
import { Divider } from 'ant-design-vue';
import { useRoute, useRouter } from 'vue-router';
import { safeReturnPath } from '@starbeacon/shared/utils/history.ts';
import LoginForm from '@starbeacon/shared/components/LoginForm.vue';
import { session } from '../session';
import { platformHome } from '../navigation';
const router = useRouter(),
  route = useRoute();
const oidc = ref(false),
  pending = ref(false),
  tenant = ref(''),
  failure = ref('');
const error = computed(
  () =>
    session.error.value ||
    failure.value ||
    (route.query.oidc === 'failed' ? '统一登录未通过，请核对多因素认证与角色授权。' : ''),
);
const request = new AbortController();
onScopeDispose(() => request.abort());
onMounted(async () => {
  try {
    const status = await session.api.request<{ enabled: boolean }>('/auth/oidc/status', { signal: request.signal });
    if (!request.signal.aborted) oidc.value = status.enabled === true;
  } catch {
    // 统一身份状态暂不可用时，本地账号入口仍可使用。
  }
});
async function submit(username: string, password: string) {
  failure.value = '';
  if (await session.login(username, password)) {
    const user = session.current.value;
    await router.replace(safeReturnPath(route.query.redirect, user?.access ? platformHome(user) : '/sensors/list'));
  }
}
async function startOIDC() {
  if (pending.value || !tenant.value.trim()) return;
  pending.value = true;
  failure.value = '';
  try {
    const result = await session.api.request<{ url: string }>('/auth/oidc/start', {
      method: 'POST',
      signal: request.signal,
      body: { tenant_id: tenant.value.trim(), return_to: safeReturnPath(route.query.redirect, '/') },
    });
    if (request.signal.aborted) return;
    const target = new URL(result.url);
    if (
      target.protocol !== 'https:' &&
      !(target.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(target.hostname))
    )
      throw new Error('统一登录地址无效');
    window.location.assign(target.href);
  } catch (error) {
    if (!request.signal.aborted) failure.value = error instanceof Error ? error.message : '无法连接统一登录服务';
  } finally {
    if (!request.signal.aborted) pending.value = false;
  }
}
</script>
<template>
  <LoginForm
    title="登录"
    product="态势感知系统"
    tagline="流量检测 · 告警研判 · 响应处置"
    :pending="session.pending.value || pending"
    :error="error"
    @submit="submit"
  >
    <template v-if="oidc">
      <Divider>统一登录</Divider>
      <a-form :model="{ tenant }" layout="vertical" @finish="startOIDC">
        <a-form-item label="租户编号" name="tenant" html-for="oidc-tenant">
          <a-input id="oidc-tenant" v-model:value="tenant" :maxlength="64" :disabled="pending" />
        </a-form-item>
        <a-button block html-type="submit" :loading="pending" :disabled="!tenant.trim() || session.pending.value"
          >使用统一身份登录</a-button
        >
      </a-form>
    </template>
  </LoginForm>
</template>
