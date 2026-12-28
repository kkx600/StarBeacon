import { defineConfig } from 'vite';
import vue from '@vitejs/plugin-vue';

// console 模式生成平台随附的远程管理页面，资源路径与平台自身页面分开。
export default defineConfig(({ mode }) => ({
  base: mode === 'console' ? '/console/' : '/',
  plugins: [vue()],
  server: {
    host: '127.0.0.1',
    port: 5175,
    strictPort: true,
    proxy: { '/api': { target: 'http://127.0.0.1:28081', changeOrigin: false } },
    fs: { deny: ['**/.env*', '**/.local/**', '**/.git/**', '**/.impeccable/**'] },
  },
  build: {
    target: 'es2022',
    license: { fileName: 'third-party-licenses.json' },
    ...(mode === 'console' ? { outDir: '../platform/dist/console', emptyOutDir: true } : {}),
  },
}));
