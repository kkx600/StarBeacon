import { getDocument, GlobalWorkerOptions, type PDFDocumentProxy } from 'pdfjs-dist';
import workerURL from 'pdfjs-dist/build/pdf.worker.min.mjs?url';

GlobalWorkerOptions.workerSrc = workerURL;
const pageLimit = 500;
const textLimit = 2_000_000;

async function pageText(document: PDFDocumentProxy, number: number) {
  const page = await document.getPage(number);
  const content = await page.getTextContent();
  let text = '';
  for (const item of content.items) if ('str' in item) text += item.str + (item.hasEOL ? '\n' : '');
  page.cleanup();
  return text.trim();
}

/** 在浏览器中提取 PDF 文字。扫描件没有文字层，由调用处提示改用图片。 */
export async function readPDF(data: ArrayBuffer) {
  const task = getDocument({
    data: new Uint8Array(data),
    cMapUrl: '/assets/cmaps/',
    cMapPacked: true,
    isEvalSupported: false,
    stopAtErrors: false,
  } as Parameters<typeof getDocument>[0]);
  try {
    const document = await task.promise;
    const pages: string[] = [];
    let size = 0;
    for (let number = 1; number <= Math.min(document.numPages, pageLimit) && size < textLimit; number++) {
      const text = await pageText(document, number);
      if (text) pages.push(`## 第 ${number} 页\n${text}`);
      size += text.length;
    }
    return { text: pages.join('\n\n'), pages: document.numPages };
  } finally {
    await task.destroy();
  }
}
