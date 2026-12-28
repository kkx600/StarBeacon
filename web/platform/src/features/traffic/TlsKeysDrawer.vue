<script setup lang="ts">
import { computed, reactive, ref, shallowRef, watch } from 'vue';
import {
  Collapse as ACollapse,
  Drawer as ADrawer,
  Popconfirm as APopconfirm,
  Select as ASelect,
  Textarea as ATextarea,
} from 'ant-design-vue';
import type { ApiClient } from '@starbeacon/shared/api.ts';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';

type Batch = { id: string; name: string; keys: number; created_by: string; created_at: string; expires_at: string };
const props = defineProps<{ api: ApiClient; open: boolean }>();
const emit = defineEmits<{ close: []; changed: [] }>();
const ACollapsePanel = ACollapse.Panel;
const message = useFeedback();
const items = shallowRef<Batch[]>([]),
  pending = shallowRef(false),
  error = shallowRef(''),
  working = shallowRef(false),
  formError = shallowRef('');
const form = reactive({ name: '', content: '', days: 30 });
const file = ref<HTMLInputElement>();
const maxBytes = 1.5 * 1024 * 1024;
const columns = [
  { title: '名称', dataIndex: 'name', width: 200, ellipsis: true },
  { title: '密钥数', key: 'keys', width: 90 },
  { title: '导入人', dataIndex: 'created_by', width: 110, ellipsis: true },
  { title: '导入时间', key: 'created', width: 160 },
  { title: '到期时间', key: 'expires', width: 160 },
  { title: '操作', key: 'action', width: 80 },
];
const ready = computed(() => !!form.name.trim() && !!form.content.trim() && !working.value);

async function load() {
  pending.value = true;
  error.value = '';
  try {
    items.value = (await props.api.request<{ items: Batch[] }>('/tls-keys')).items;
  } catch (e) {
    error.value = e instanceof Error ? e.message : '会话密钥读取失败，请重试';
  } finally {
    pending.value = false;
  }
}
watch(
  () => props.open,
  open => open && void load(),
  { immediate: true },
);
async function choose(event: Event) {
  const input = event.target as HTMLInputElement,
    selected = input.files?.[0];
  input.value = '';
  if (!selected) return;
  formError.value = '';
  if (selected.size > maxBytes) {
    formError.value = '文件超过 1.5 MB，请分批导入';
    return;
  }
  form.content = await selected.text();
  form.name ||= selected.name.slice(0, 80);
}
async function save() {
  if (!ready.value) return;
  working.value = true;
  formError.value = '';
  try {
    const saved = await props.api.request<Batch & { skipped: number }>('/tls-keys', {
      method: 'POST',
      body: { name: form.name.trim(), content: form.content, days: form.days },
    });
    message.success(
      `已导入 ${formatNumber(saved.keys)} 条会话密钥${saved.skipped ? `，略过 ${formatNumber(saved.skipped)} 行无法识别的内容` : ''}`,
    );
    Object.assign(form, { name: '', content: '' });
    emit('changed');
    await load();
  } catch (e) {
    formError.value = e instanceof Error ? e.message : '导入失败，请重试';
  } finally {
    working.value = false;
  }
}
async function remove(batch: Batch) {
  working.value = true;
  try {
    await props.api.request(`/tls-keys/${encodeURIComponent(batch.id)}`, { method: 'DELETE' });
    message.success('会话密钥已删除');
    emit('changed');
    await load();
  } catch (e) {
    message.error(e instanceof Error ? e.message : '删除失败，请重试');
  } finally {
    working.value = false;
  }
}
</script>

<template>
  <a-drawer :open="open" title="TLS 解密" width="min(960px, 92vw)" @close="emit('close')">
    <a-alert
      type="info"
      show-icon
      class="section-gap"
      message="镜像流量中的 HTTPS 需要会话密钥才能解密"
      description="TLS 1.3 和 1.2 ECDHE 的密钥只存在于通信两端，仅凭镜像流量或服务器证书都无法还原。导入两端生成的会话密钥日志后，逐包查看会自动解密对应的会话，包括 HTTP/2 和 QUIC。"
    />
    <h3>导入会话密钥</h3>
    <form class="tls-form" @submit.prevent="save">
      <label
        ><span>名称</span
        ><a-input v-model:value="form.name" :maxlength="80" placeholder="例如：办公网浏览器 12 月 28 日"
      /></label>
      <label
        ><span>保存时间</span
        ><a-select
          v-model:value="form.days"
          :options="[7, 30, 90, 180].map(value => ({ value, label: `${value} 天` }))"
      /></label>
      <label class="tls-content"
        ><span>密钥日志内容</span
        ><a-textarea
          v-model:value="form.content"
          :rows="6"
          class="technical"
          spellcheck="false"
          placeholder="CLIENT_TRAFFIC_SECRET_0 客户端随机数 密钥"
      /></label>
      <div class="tls-actions">
        <a-button type="primary" html-type="submit" :loading="working" :disabled="!ready">导入</a-button>
        <a-button @click="file?.click()">选择文件</a-button>
        <input ref="file" type="file" hidden aria-label="会话密钥日志文件" @change="choose" />
        <span class="muted">内容加密保存，只有管理员可以使用，导入和删除写入审计</span>
      </div>
    </form>
    <a-alert v-if="formError" type="error" show-icon class="section-gap" :message="formError" />
    <a-collapse class="section-gap" ghost>
      <a-collapse-panel key="how" header="如何取得会话密钥">
        <ul class="tls-help">
          <li>
            <b>Chrome、Edge、Firefox：</b>设置环境变量
            <code>SSLKEYLOGFILE</code> 为一个文件路径后启动浏览器，访问产生的密钥写入该文件。
          </li>
          <li><b>curl 等使用 OpenSSL 或 NSS 的程序：</b>多数版本同样支持 <code>SSLKEYLOGFILE</code>。</li>
          <li>
            <b>自己的服务端：</b>在 TLS 库中开启密钥日志。Go 使用 <code>tls.Config.KeyLogWriter</code>，Java 可使用
            jSSLKeyLog。
          </li>
          <li><b>无法改动的 Linux 主机：</b>可用 eCapture 一类的 eBPF 工具从本机进程导出。</li>
          <li>密钥须在通信发生时记录，事后无法补取。平台不接收证书私钥。</li>
        </ul>
      </a-collapse-panel>
    </a-collapse>
    <h3>已导入的密钥</h3>
    <StatePanel
      :loading="pending && !items.length"
      :error="error"
      :empty="!items.length"
      description="还没有导入会话密钥"
      @retry="load"
    >
      <ListTable :columns="columns" :data-source="items" row-key="id" :scroll="{ x: 800 }">
        <template #bodyCell="{ column, record }">
          <template v-if="column.key === 'keys'">{{ formatNumber(record.keys) }}</template>
          <template v-else-if="column.key === 'created'">{{ formatTime(record.created_at) }}</template>
          <template v-else-if="column.key === 'expires'">{{ formatTime(record.expires_at) }}</template>
          <a-popconfirm
            v-else-if="column.key === 'action'"
            title="删除后，对应会话不能再解密"
            ok-text="删除"
            cancel-text="取消"
            @confirm="remove(record)"
            ><a-button type="link" size="small" danger :disabled="working">删除</a-button></a-popconfirm
          >
        </template>
      </ListTable>
    </StatePanel>
  </a-drawer>
</template>

<style scoped>
h3 {
  margin: 0 0 var(--related-gap);
}
.tls-form {
  display: grid;
  grid-template-columns: 1fr 160px;
  gap: 12px 16px;
  margin-bottom: var(--section-gap);
}
.tls-form label {
  display: grid;
  gap: 4px;
}
.tls-form label > span {
  color: var(--field-label);
}
.tls-content,
.tls-actions {
  grid-column: 1 / -1;
}
.tls-actions {
  display: flex;
  gap: 8px;
  align-items: center;
}
.tls-help {
  padding-left: 20px;
  margin: 0;
  line-height: 1.9;
}
</style>
