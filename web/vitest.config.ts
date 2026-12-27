import { defineConfig } from 'vitest/config';
import vue from '@vitejs/plugin-vue';
import { fileURLToPath } from 'node:url';

export default defineConfig({
  plugins: [vue()],
  resolve: {
    // 组件库的 CommonJS 入口打包后没有具名导出，使用其 ES 模块入口。
    mainFields: ['module', 'main'],
    dedupe: ['vue', 'vue-router', 'ant-design-vue'],
    alias: {
      '@ant-design/icons-vue': fileURLToPath(
        new URL('./packages/shared/node_modules/@ant-design/icons-vue', import.meta.url),
      ),
    },
  },
  test: {
    environment: 'jsdom',
    // DOM 与覆盖插桩共享计算资源；限制进程并发，避免负载争用影响真实超时断言。
    maxWorkers: 2,
    include: ['tests/**/*.test.ts'],
    // 准备阶段加载按需页面，耗时取决于主机负载；用例自身仍使用默认的 5 秒时限。
    hookTimeout: 60_000,
    // 组件库由数千个小文件组成，逐个加载占用例时间的一半以上；预先打包后每个工作进程只读取一次。
    deps: {
      optimizer: {
        client: {
          enabled: true,
          include: [
            'vue',
            'vue-router',
            '@vue/test-utils',
            '@ant-design/icons-vue',
            'ant-design-vue',
            'ant-design-vue/es/locale/zh_CN',
            '@starbeacon/shared > @codemirror/commands',
            '@starbeacon/shared > @codemirror/language',
            '@starbeacon/shared > @codemirror/lint',
            '@starbeacon/shared > @codemirror/state',
            '@starbeacon/shared > @codemirror/view',
            '@starbeacon/shared > @lezer/highlight',
            'echarts/charts',
            'echarts/components',
            'echarts/core',
            'echarts/renderers',
          ],
        },
      },
    },
    setupFiles: ['tests/setup.ts'],
    restoreMocks: true,
    clearMocks: true,
    coverage: {
      provider: 'v8',
      include: ['platform/src/**/*.{ts,vue}', 'collector/src/**/*.{ts,vue}', 'packages/shared/src/**/*.{ts,mjs,vue}'],
      exclude: ['**/*.d.ts'],
      reporter: ['text', 'json-summary', 'lcov'],
      reportsDirectory: '../.local/acceptance/web-coverage',
    },
  },
});
