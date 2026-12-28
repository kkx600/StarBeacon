<script setup lang="ts">
import { computed, ref, shallowRef, watch } from 'vue';
import { Dropdown, Input, Menu, MenuItem, Select, Tooltip } from 'ant-design-vue';
import {
  ArrowUpOutlined,
  CloseOutlined,
  DatabaseOutlined,
  FileTextOutlined,
  GlobalOutlined,
  LoadingOutlined,
  PaperClipOutlined,
  PauseOutlined,
  PlusOutlined,
  UpOutlined,
} from '@ant-design/icons-vue';
import type { ModelProvider } from '../models/models';
import { tokenSize } from '../models/presets';
import { defaultContext } from '../models/models';
import { acceptedFiles, maxAttachments, type useAttachments } from './attachments';
import AttachmentPreview from './AttachmentPreview.vue';
import ReferencePicker, { type ReferenceChoice } from './ReferencePicker.vue';

const props = defineProps<{
  providers: readonly ModelProvider[];
  attachments: ReturnType<typeof useAttachments>;
  running: boolean;
  busy: boolean;
  locked: boolean;
  unconfirmed: boolean;
  ready: boolean;
  placeholder: string;
}>();
const emit = defineEmits<{ send: []; stop: [] }>();
const question = defineModel<string>('question', { required: true }),
  provider = defineModel<string | undefined>('provider', { required: true }),
  hours = defineModel<number>('hours', { required: true }),
  web = defineModel<boolean>('web', { required: true });
const ATextarea = Input.TextArea;
const ranges = [
  { value: 24, label: '最近 24 小时' },
  { value: 168, label: '最近 7 天' },
  { value: 720, label: '最近 30 天' },
];
const picker = ref<HTMLInputElement>(),
  referencing = shallowRef(false),
  dragging = shallowRef(false),
  viewing = shallowRef<{ id: string; name: string }>({ id: '', name: '' });
const items = computed(() => props.attachments.items.value),
  current = computed(() => props.providers.find(item => item.id === provider.value)),
  uploading = computed(() => items.value.some(item => item.state === 'uploading')),
  closed = computed(() => props.locked || props.unconfirmed || !props.providers.length),
  // 发送前就能判断的问题直接写在输入框上方，不等提交后再报错。
  problem = computed(() => {
    if (items.value.some(item => item.state === 'failed')) return '有附件没有添加成功，请移除后再发送';
    if (current.value && !current.value.vision && items.value.some(item => item.record?.kind === 'image'))
      return `${current.value.name} 没有开启图片识别，请更换模型或移除图片`;
    return '';
  }),
  canSend = computed(
    () =>
      !props.busy &&
      (props.unconfirmed ||
        (props.ready &&
          !closed.value &&
          !props.running &&
          !uploading.value &&
          !problem.value &&
          !!current.value &&
          !!question.value.trim())),
  ),
  used = computed(() => items.value.reduce((sum, item) => sum + (item.record?.tokens ?? 0), 0)),
  capacity = computed(() => current.value?.context_tokens || defaultContext);
// 换到不支持联网的模型时关闭联网，换到默认联网的模型时打开。
watch(
  () => current.value?.id,
  () => {
    web.value = !!current.value?.web_search && !!current.value.search_by_default;
  },
  { immediate: true },
);
function send() {
  if (canSend.value) emit('send');
}
function enter(event: KeyboardEvent) {
  // 输入法选词时的回车不发送。
  if (event.isComposing || event.keyCode === 229) return;
  event.preventDefault();
  send();
}
function pick(event: Event) {
  const input = event.target as HTMLInputElement;
  if (input.files?.length) void props.attachments.addFiles([...input.files]);
  input.value = '';
}
function paste(event: ClipboardEvent) {
  const files = [...(event.clipboardData?.files ?? [])];
  if (!files.length || closed.value) return;
  event.preventDefault();
  void props.attachments.addFiles(files);
}
function drop(event: DragEvent) {
  dragging.value = false;
  const files = [...(event.dataTransfer?.files ?? [])];
  if (files.length && !closed.value) void props.attachments.addFiles(files);
}
function refer(choices: ReferenceChoice[]) {
  for (const item of choices) void props.attachments.addReference(item.kind, item.id, item.name, item.sha256);
}
function traits(item: ModelProvider) {
  return [tokenSize(item.context_tokens || defaultContext), item.vision && '识图', item.web_search && '联网']
    .filter(Boolean)
    .join(' · ');
}
</script>

<template>
  <form class="chat-composer" @submit.prevent="send">
    <p v-if="problem || attachments.note.value" class="composer-problem" role="alert">
      {{ problem || attachments.note.value }}
    </p>
    <div
      class="composer-box"
      :data-dragging="dragging || undefined"
      @dragover.prevent="dragging = !closed"
      @dragleave.self="dragging = false"
      @drop.prevent="drop"
    >
      <ul v-if="items.length" class="composer-files" aria-label="附件">
        <li v-for="item in items" :key="item.key" :data-state="item.state">
          <img v-if="item.preview" :src="item.preview" alt="" />
          <DatabaseOutlined v-else-if="item.record?.kind === 'platform'" />
          <FileTextOutlined v-else />
          <button
            type="button"
            class="file-name"
            :disabled="!item.record"
            :title="item.record ? '查看发送内容' : item.name"
            @click="viewing = { id: item.record!.id, name: item.name }"
          >
            <span>{{ item.name }}</span>
            <small>
              <template v-if="item.state === 'uploading'"><LoadingOutlined /> 正在处理</template>
              <template v-else-if="item.state === 'failed'">{{ item.error }}</template>
              <template v-else>约 {{ tokenSize(item.record!.tokens) }} Token</template>
            </small>
          </button>
          <button
            type="button"
            class="file-remove"
            :aria-label="`移除 ${item.name}`"
            @click="attachments.remove(item.key)"
          >
            <CloseOutlined />
          </button>
        </li>
      </ul>
      <ATextarea
        v-model:value="question"
        aria-label="问题"
        :maxlength="20000"
        :bordered="false"
        :auto-size="{ minRows: 2, maxRows: 10 }"
        :disabled="closed"
        :placeholder="dragging ? '松开鼠标添加文件' : placeholder"
        @keydown.enter.exact="enter"
        @paste="paste"
      />
      <div class="composer-bar">
        <input ref="picker" type="file" multiple hidden :accept="acceptedFiles" aria-label="选择文件" @change="pick" />
        <Dropdown :trigger="['click']" placement="topLeft" :disabled="closed || items.length >= maxAttachments">
          <a-button type="text" aria-label="添加附件"><PlusOutlined /></a-button>
          <template #overlay>
            <Menu :selectable="false">
              <MenuItem key="file" @click="picker?.click()"
                ><PaperClipOutlined /> 上传文件或图片<small>日志、文档、表格、PCAP，单个 20 MB 以内</small></MenuItem
              >
              <MenuItem key="reference" @click="referencing = true"
                ><DatabaseOutlined /> 引用平台记录<small>告警、事件、资产、规则</small></MenuItem
              >
            </Menu>
          </template>
        </Dropdown>
        <Tooltip
          :title="
            current && !current.web_search ? '所选模型没有开启联网搜索，可在模型配置中开启' : '由模型提供方搜索网页'
          "
        >
          <button
            type="button"
            class="composer-toggle"
            :aria-pressed="web"
            :disabled="closed || !current?.web_search"
            @click="web = !web"
          >
            <GlobalOutlined />联网
          </button>
        </Tooltip>
        <Select
          v-model:value="provider"
          aria-label="模型"
          placeholder="选择模型"
          placement="topLeft"
          :bordered="false"
          :dropdown-match-select-width="false"
          :disabled="closed || running"
          option-label-prop="label"
          :options="providers.map(item => ({ value: item.id, label: item.name, traits: traits(item) }))"
        >
          <template #suffixIcon><UpOutlined /></template>
          <template #option="{ label, traits: note }"
            ><span class="model-option"
              ><span>{{ label }}</span
              ><small>{{ note }}</small></span
            ></template
          >
        </Select>
        <Select
          v-model:value="hours"
          aria-label="统计时间范围"
          placement="topLeft"
          :bordered="false"
          :dropdown-match-select-width="false"
          :disabled="closed || running"
          :options="ranges"
        >
          <template #suffixIcon><UpOutlined /></template>
        </Select>
        <span v-if="used" class="composer-usage" :data-full="used > capacity || undefined"
          >附件约 {{ tokenSize(used) }} / {{ tokenSize(capacity) }}</span
        >
        <a-button v-if="unconfirmed" type="primary" html-type="submit" :loading="busy">核对提交结果</a-button>
        <a-button v-else-if="running" danger :loading="busy" @click="emit('stop')"><PauseOutlined />停止</a-button>
        <a-button v-else type="primary" html-type="submit" :disabled="!canSend" :loading="busy"
          ><ArrowUpOutlined v-if="!busy" />发送</a-button
        >
      </div>
    </div>
    <ReferencePicker
      :open="referencing"
      :limit="maxAttachments - items.length"
      @close="referencing = false"
      @choose="refer"
    />
    <AttachmentPreview :id="viewing.id" :name="viewing.name" @close="viewing = { id: '', name: '' }" />
  </form>
</template>

<style scoped>
.chat-composer {
  display: grid;
  gap: 8px;
}
.composer-problem {
  margin: 0;
  font-size: 13px;
  color: var(--danger);
}
.composer-box {
  padding: 8px 10px 10px;
  background: var(--surface);
  border: 1px solid var(--control-border);
  border-radius: 12px;
  box-shadow: 0 2px 10px color-mix(in srgb, var(--text) 6%, transparent);
}
.composer-box:focus-within,
.composer-box[data-dragging] {
  border-color: var(--primary);
}
.composer-box[data-dragging] {
  background: var(--selection-surface);
}
.composer-files {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  max-height: 132px;
  padding: 2px 2px 8px;
  margin: 0;
  overflow-y: auto;
  list-style: none;
}
.composer-files li {
  display: flex;
  gap: 8px;
  align-items: center;
  max-width: 260px;
  padding: 6px 6px 6px 10px;
  color: var(--field-label);
  background: var(--table-header);
  border: 1px solid var(--line);
  border-radius: 8px;
}
.composer-files li[data-state='failed'] {
  color: var(--danger);
  background: var(--danger-surface);
}
.composer-files img {
  width: 32px;
  height: 32px;
  margin-left: -4px;
  object-fit: cover;
  border-radius: 5px;
}
.composer-files button {
  color: inherit;
  cursor: pointer;
  background: none;
  border: 0;
}
.file-name {
  display: grid;
  min-width: 0;
  padding: 0;
  font-size: 13px;
  text-align: left;
}
.file-name:disabled {
  cursor: default;
}
.file-name span {
  overflow: hidden;
  color: var(--text);
  white-space: nowrap;
  text-overflow: ellipsis;
}
.file-name small {
  font-size: 12px;
}
.file-remove {
  padding: 4px;
  font-size: 11px;
}
.composer-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
  align-items: center;
}
.composer-bar > :last-child {
  margin-left: auto;
}
.composer-toggle {
  display: inline-flex;
  gap: 6px;
  align-items: center;
  height: 32px;
  padding: 0 11px;
  color: var(--field-label);
  cursor: pointer;
  background: none;
  border: 1px solid transparent;
  border-radius: 6px;
}
.composer-toggle:hover:not(:disabled) {
  background: var(--row-hover);
}
.composer-toggle[aria-pressed='true'] {
  color: var(--link);
  background: var(--nav-selected);
}
.composer-toggle:disabled {
  color: var(--text-disabled);
  cursor: not-allowed;
}
.composer-usage {
  margin-left: auto;
  font-size: 12px;
  color: var(--muted);
}
.composer-usage[data-full] {
  color: var(--warning);
}
.composer-usage + * {
  margin-left: 8px !important;
}
.model-option {
  display: flex;
  gap: 24px;
  justify-content: space-between;
}
.model-option small,
.ant-dropdown-menu-item small {
  color: var(--muted);
}
.ant-dropdown-menu-item small {
  display: block;
  padding-left: 18px;
  font-size: 12px;
}
</style>
