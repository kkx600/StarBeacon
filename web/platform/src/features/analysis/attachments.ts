import { onScopeDispose, shallowReadonly, shallowRef } from 'vue';
import { isRecord } from '@starbeacon/shared/utils/validate.ts';
import { session } from '../../session';

export type AttachmentKind = 'image' | 'text' | 'platform';
export type ReferenceKind = 'alert' | 'incident' | 'asset' | 'rule';
export interface AttachmentRecord {
  id: string;
  kind: AttachmentKind;
  name: string;
  size: number;
  tokens: number;
  truncated?: boolean;
  media_type?: string;
}
export interface PendingAttachment {
  key: string;
  name: string;
  state: 'uploading' | 'ready' | 'failed';
  error?: string;
  record?: AttachmentRecord;
  preview?: string;
}

export const maxAttachments = 10;
export const maxFileBytes = 20 * 1024 * 1024;
export const acceptedFiles =
  'image/*,.txt,.log,.md,.csv,.json,.jsonl,.xml,.yaml,.yml,.html,.conf,.ini,.sql,.rules,.py,.js,.sh,.pdf,.docx,.xlsx,.pptx,.pcap,.pcapng';
const longestSide = 2048;

export function validAttachment(value: unknown): value is AttachmentRecord {
  return (
    isRecord(value) &&
    typeof value.id === 'string' &&
    typeof value.name === 'string' &&
    ['image', 'text', 'platform'].includes(String(value.kind)) &&
    Number.isSafeInteger(value.tokens) &&
    Number.isSafeInteger(value.size)
  );
}

// 图片先在浏览器中缩小并转成通用格式，减少上传量和模型用量。
async function prepareImage(file: File): Promise<File> {
  let bitmap: ImageBitmap;
  try {
    bitmap = await createImageBitmap(file);
  } catch {
    throw new Error('浏览器无法读取这张图片，请转成 PNG 或 JPEG');
  }
  try {
    const scale = Math.min(1, longestSide / Math.max(bitmap.width, bitmap.height));
    if (scale === 1 && ['image/png', 'image/jpeg'].includes(file.type) && file.size <= 3 * 1024 * 1024) return file;
    const canvas = document.createElement('canvas');
    canvas.width = Math.max(1, Math.round(bitmap.width * scale));
    canvas.height = Math.max(1, Math.round(bitmap.height * scale));
    canvas.getContext('2d')!.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
    const type = file.type === 'image/jpeg' ? 'image/jpeg' : 'image/png';
    const blob = await new Promise<Blob | null>(resolve => canvas.toBlob(resolve, type, 0.9));
    if (!blob) throw new Error('图片处理失败，请换一张');
    return new File([blob], file.name, { type });
  } finally {
    bitmap.close();
  }
}

async function preparePDF(file: File): Promise<File> {
  const { readPDF } = await import('./pdfText');
  let result: Awaited<ReturnType<typeof readPDF>>;
  try {
    result = await readPDF(await file.arrayBuffer());
  } catch (cause) {
    throw new Error(
      cause instanceof Error && cause.name === 'PasswordException'
        ? 'PDF 有密码，请先解除密码'
        : 'PDF 已损坏或无法读取',
    );
  }
  if (!result.text) throw new Error('PDF 是扫描件，没有可提取的文字，请截图后作为图片上传');
  return new File([result.text], file.name, { type: 'text/plain' });
}

/** 上传前转换文件。返回值保留原文件名。 */
export async function prepareFile(file: File): Promise<File> {
  if (!file.size) throw new Error('文件是空的');
  if (file.size > maxFileBytes) throw new Error('单个文件不能超过 20 MB');
  if (file.type.startsWith('image/')) return prepareImage(file);
  if (file.type === 'application/pdf' || /\.pdf$/i.test(file.name)) return preparePDF(file);
  return file;
}

// 剪贴板图片没有名称，文件名中的控制字符也不能作为请求头发送。
const cleanName = (name: string) =>
  [...name.replace(/[\p{Cc}/\\]/gu, ' ').trim()].slice(-120).join('').trim() || '未命名文件';

/** 只取文件中的文字，不保留附件。用于把文档内容填入表单。 */
export async function extractText(file: File): Promise<string> {
  if (file.type.startsWith('image/')) throw new Error('这里需要文字内容，不支持图片');
  const prepared = await prepareFile(new File([file], cleanName(file.name), { type: file.type }));
  const record = await session.api.request<unknown>('/analysis/attachments', { method: 'POST', file: prepared });
  if (!validAttachment(record)) throw new Error('文档没有完整读取，请重试');
  const path = '/analysis/attachments/' + record.id;
  try {
    const { text } = await session.api.request<{ text?: string }>(path);
    if (!text) throw new Error('文档中没有可以读取的文字');
    return text;
  } finally {
    void session.api.request(path, { method: 'DELETE' }).catch(() => {});
  }
}

export function useAttachments() {
  const items = shallowRef<PendingAttachment[]>([]),
    note = shallowRef('');
  const controllers = new Map<string, AbortController>();
  const update = (key: string, change: Partial<PendingAttachment>) => {
    items.value = items.value.map(item => (item.key === key ? { ...item, ...change } : item));
  };
  function begin(name: string, preview?: string) {
    note.value = '';
    if (items.value.length >= maxAttachments) {
      note.value = `一次最多添加 ${maxAttachments} 个附件`;
      return;
    }
    const key = crypto.randomUUID();
    const controller = new AbortController();
    controllers.set(key, controller);
    items.value = [...items.value, { key, name, state: 'uploading', preview }];
    return { key, controller };
  }
  async function finish(key: string, controller: AbortController, work: () => Promise<unknown>) {
    try {
      const record = await work();
      if (controller.signal.aborted) return;
      if (!validAttachment(record)) throw new Error('附件没有完整保存，请重试');
      update(key, { state: 'ready', record, name: record.name });
    } catch (cause) {
      if (!controller.signal.aborted)
        update(key, { state: 'failed', error: cause instanceof Error ? cause.message : '上传失败，请重试' });
    } finally {
      controllers.delete(key);
    }
  }
  async function addFiles(files: Iterable<File>) {
    await Promise.all(
      [...files].map(async source => {
        const file = new File([source], cleanName(source.name), { type: source.type });
        const started = begin(file.name, file.type.startsWith('image/') ? URL.createObjectURL(file) : undefined);
        if (!started) return;
        await finish(started.key, started.controller, async () =>
          session.api.request('/analysis/attachments', {
            method: 'POST',
            file: await prepareFile(file),
            signal: started.controller.signal,
          }),
        );
      }),
    );
  }
  async function addReference(kind: ReferenceKind, id: string, name: string, sha256?: string) {
    const started = begin(name);
    if (!started) return;
    await finish(started.key, started.controller, () =>
      session.api.request('/analysis/references', {
        method: 'POST',
        body: { kind, id, ...(sha256 ? { sha256 } : {}) },
        signal: started.controller.signal,
      }),
    );
  }
  function forget(item: PendingAttachment) {
    controllers.get(item.key)?.abort();
    controllers.delete(item.key);
    if (item.preview) URL.revokeObjectURL(item.preview);
  }
  function remove(key: string) {
    const item = items.value.find(row => row.key === key);
    if (!item) return;
    forget(item);
    items.value = items.value.filter(row => row.key !== key);
    note.value = '';
    // 未发送的附件立即删除，失败时由平台按期清理。
    if (item.record)
      void session.api.request('/analysis/attachments/' + item.record.id, { method: 'DELETE' }).catch(() => {});
  }
  /** 发送成功后清空，附件已归入对话，不再删除。 */
  function clear() {
    items.value.forEach(forget);
    items.value = [];
    note.value = '';
  }
  onScopeDispose(() => items.value.forEach(forget));
  return { items: shallowReadonly(items), note: shallowReadonly(note), addFiles, addReference, remove, clear };
}
