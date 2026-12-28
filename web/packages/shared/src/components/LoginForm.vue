<script setup lang="ts">
import { reactive } from 'vue';
import { ConfigProvider } from 'ant-design-vue';
import { SafetyCertificateOutlined } from '@ant-design/icons-vue';
import { nightTheme } from '../theme';
import BeaconScene from './BeaconScene.vue';

defineProps<{ title: string; product: string; tagline: string; pending: boolean; error: string }>();
const emit = defineEmits<{ submit: [username: string, password: string] }>();
const form = reactive({ username: '', password: '' });
function submit() {
  emit('submit', form.username, form.password);
  form.password = '';
}
</script>

<template>
  <main class="login-page">
    <BeaconScene />
    <header class="login-brand">
      <span class="brand-symbol" aria-hidden="true"><SafetyCertificateOutlined /></span>
      <span>星烽 <b>StarBeacon</b></span>
    </header>
    <div class="login-slogan">
      <p>{{ product }}</p>
      <span>{{ tagline }}</span>
    </div>
    <ConfigProvider :theme="nightTheme">
      <section class="login-panel" aria-labelledby="login-title">
        <h1 id="login-title">{{ title }}</h1>
        <p class="page-description">使用管理员分配的账号登录。</p>
        <a-alert v-if="error" type="error" :message="error" show-icon class="section-gap" />
        <a-form layout="vertical" :model="form" :required-mark="false" @finish="submit">
          <a-form-item label="账号" name="username" :rules="[{ required: true, message: '请输入账号' }]">
            <a-input
              v-model:value="form.username"
              size="large"
              autocomplete="username"
              :maxlength="64"
              :disabled="pending"
            />
          </a-form-item>
          <a-form-item label="密码" name="password" :rules="[{ required: true, message: '请输入密码' }]">
            <a-input-password
              v-model:value="form.password"
              size="large"
              autocomplete="current-password"
              :disabled="pending"
            />
          </a-form-item>
          <a-button type="primary" size="large" html-type="submit" block class="login-submit" :loading="pending"
            >登录</a-button
          >
        </a-form>
        <slot />
      </section>
    </ConfigProvider>
  </main>
</template>

<style scoped>
.login-page {
  position: relative;
  display: grid;
  grid-template-columns: minmax(0, 1fr) 400px;
  align-items: center;
  min-height: 100vh;
  padding: 32px max(48px, 9vw) 32px 48px;
  overflow: hidden;
  color: var(--screen-text);
  background:
    radial-gradient(56% 66% at 34% 50%, color-mix(in srgb, var(--primary) 34%, transparent), transparent 72%),
    radial-gradient(40% 50% at 92% 8%, color-mix(in srgb, var(--violet) 26%, transparent), transparent 70%),
    radial-gradient(44% 46% at 84% 100%, color-mix(in srgb, var(--teal) 18%, transparent), transparent 70%),
    var(--screen-workspace);
}
.login-brand,
.login-slogan {
  position: absolute;
  left: 48px;
  pointer-events: none;
}
.login-brand {
  top: 36px;
  display: flex;
  gap: 12px;
  align-items: center;
  font-size: 19px;
  font-weight: 600;
}
.login-brand b {
  font-weight: 600;
  letter-spacing: 0.02em;
}
.login-slogan {
  bottom: 44px;
}
.login-slogan p {
  margin: 0 0 6px;
  font-size: 34px;
  font-weight: 700;
  line-height: 1.25;
  letter-spacing: 0.06em;
  color: transparent;
  background: linear-gradient(96deg, var(--screen-text) 10%, var(--screen-number) 70%, var(--screen-amber));
  -webkit-background-clip: text;
  background-clip: text;
}
.login-slogan span {
  font-size: 15px;
  letter-spacing: 0.08em;
  color: var(--screen-muted);
}
/* 半透明卡片叠在深色背景上，底色保持足够深，文字对比度不受背后光晕影响。 */
.login-panel {
  position: relative;
  grid-column: 2;
  padding: 36px 34px 34px;
  background: color-mix(in srgb, var(--screen-panel) 86%, transparent);
  border: 1px solid color-mix(in srgb, var(--screen-blue) 30%, transparent);
  border-radius: 16px;
  box-shadow:
    0 30px 80px color-mix(in srgb, var(--screen-workspace) 78%, transparent),
    inset 0 1px 0 color-mix(in srgb, var(--screen-text) 12%, transparent);
  backdrop-filter: blur(16px);
  animation: login-rise 0.7s cubic-bezier(0.2, 0.8, 0.2, 1) both;
}
/* 卡片上沿的流光。 */
.login-panel::before {
  position: absolute;
  top: -1px;
  right: 24px;
  left: 24px;
  height: 2px;
  content: '';
  background: linear-gradient(90deg, transparent, var(--screen-number), var(--screen-amber), transparent);
  background-size: 200% 100%;
  animation: login-flow 4.5s linear infinite;
}
.login-panel h1 {
  margin: 0 0 6px;
  font-size: 24px;
  color: var(--screen-text);
}
.login-panel .page-description {
  margin-bottom: 22px;
  color: var(--screen-muted);
}
.login-panel :deep(.ant-form-item) {
  margin-bottom: 18px;
}
.login-panel :deep(.ant-form-item-label > label) {
  color: var(--screen-muted);
}
.login-panel :deep(.ant-form-item-explain-error) {
  color: var(--screen-danger);
}
.login-submit {
  margin-top: 6px;
  font-weight: 600;
  box-shadow: 0 10px 28px color-mix(in srgb, var(--primary) 46%, transparent);
}
/* 浏览器自动填充会改成浅色底，这里保持深色输入框。 */
.login-panel :deep(input:-webkit-autofill) {
  -webkit-text-fill-color: var(--screen-text);
  caret-color: var(--screen-text);
  box-shadow: 0 0 0 100px var(--screen-metric) inset;
}
@keyframes login-rise {
  from {
    opacity: 0;
    transform: translateY(22px);
  }
}
@keyframes login-flow {
  to {
    background-position: -200% 0;
  }
}
</style>
