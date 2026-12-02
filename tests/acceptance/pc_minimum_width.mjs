import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { chromium } from '../../prototype/node_modules/playwright-core/index.mjs';

const shared = new URL('../../web/packages/shared/src/', import.meta.url);
const [globalStyle, controls, shellSource] = await Promise.all([
  readFile(new URL('styles.css', shared), 'utf8'),
  readFile(new URL('controls.css', shared), 'utf8'),
  readFile(new URL('components/AppShell.vue', shared), 'utf8'),
]);
const shellStyle = /<style scoped>([\s\S]*?)<\/style>/.exec(shellSource)?.[1];
assert.ok(shellStyle, '缺少两端共用的工作区样式');

const executablePath = process.env.STARBEACON_CHROMIUM_EXECUTABLE;
const browser = await chromium.launch({
  headless: true,
  ignoreDefaultArgs: ['--hide-scrollbars'],
  ...(executablePath ? { executablePath } : { channel: 'chrome' }),
});
try {
  const page = await browser.newPage({ viewport: { width: 1024, height: 768 } });
  await page.setContent(`<!doctype html><style>${globalStyle}\n${controls}\n${shellStyle}</style>
    <div class="app-shell"><main style="min-height: 1200px">长列表工作区</main></div>`);

  const measure = () =>
    page.evaluate(() => {
      const root = document.documentElement;
      return { viewport: innerWidth, client: root.clientWidth, scroll: root.scrollWidth };
    });
  const minimum = await measure();
  assert.ok(minimum.client < minimum.viewport, '需启用占位式纵向滚动条');
  assert.equal(minimum.scroll, minimum.client, '1024 像素视口不得出现页面横向滚动');

  await page.setViewportSize({ width: 1023, height: 768 });
  assert.equal((await measure()).scroll, 1024, '低于 PC 下限时仍保留 1024 像素布局');
  console.log('PC 最小视口、纵向滚动条与宽度下限通过');
} finally {
  await browser.close();
}
