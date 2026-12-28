import { readFileSync, readdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { defineConfig, type Plugin } from 'vite';
import vue from '@vitejs/plugin-vue';

// 中文 PDF 常引用预置字符表，缺少时提取不出文字。随页面一起发布，不从外部地址下载。
function pdfCharacterMaps(): Plugin {
  const source = join(dirname(createRequire(import.meta.url).resolve('pdfjs-dist/package.json')), 'cmaps');
  const names = readdirSync(source).filter(name => /^[A-Za-z0-9-]+\.bcmap$/.test(name));
  return {
    name: 'pdf-character-maps',
    configureServer(server) {
      server.middlewares.use('/assets/cmaps/', (request, response, next) => {
        const name = (request.url ?? '').slice(1).split('?')[0] ?? '';
        if (!names.includes(name)) return next();
        response.setHeader('Content-Type', 'application/octet-stream');
        response.end(readFileSync(join(source, name)));
      });
    },
    generateBundle() {
      for (const name of names)
        this.emitFile({ type: 'asset', fileName: `assets/cmaps/${name}`, source: readFileSync(join(source, name)) });
    },
  };
}

export default defineConfig({
  plugins: [vue(), pdfCharacterMaps()],
  server: {
    host: '127.0.0.1',
    port: 5174,
    strictPort: true,
    proxy: { '/api': { target: 'http://127.0.0.1:28080', changeOrigin: false } },
    fs: { deny: ['**/.env*', '**/.local/**', '**/.git/**', '**/.impeccable/**'] },
  },
  build: { target: 'es2022', license: { fileName: 'third-party-licenses.json' } },
});
