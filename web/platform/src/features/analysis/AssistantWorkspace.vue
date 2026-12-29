<script setup lang="ts">
import { computed, nextTick, onMounted, ref, shallowRef, watch } from 'vue';
import { Dropdown, Input, Menu, MenuItem, Modal } from 'ant-design-vue';
import {
  CopyOutlined,
  DatabaseOutlined,
  EllipsisOutlined,
  FileImageOutlined,
  FileTextOutlined,
  GlobalOutlined,
  LoadingOutlined,
  PlusOutlined,
  RedoOutlined,
} from '@ant-design/icons-vue';
import { useRoute, useRouter } from 'vue-router';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { useConfirm, useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import { useFillHeight } from '@starbeacon/shared/composables/useFillHeight.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { usePageTitle } from '@starbeacon/shared/utils/usePageTitle.ts';
import { session } from '../../session';
import { useModels } from '../models/useModels';
import { generativeProvider, defaultProvider } from '../models/models';
import {
  analysisCodes,
  analysisFacts,
  blankRequest,
  stateNames,
  working,
  type AnalysisJob,
  type AnalysisThread,
} from './analysis';
import ActionCard from './ActionCard.vue';
import AnalysisDetail from './AnalysisDetail.vue';
import AnswerText from './AnswerText.vue';
import AttachmentPreview from './AttachmentPreview.vue';
import ChatComposer from './ChatComposer.vue';
import { useAttachments } from './attachments';
import { agreedProviders } from './consent';
import { useAnalysis } from './useAnalysis';

const pageTitle = usePageTitle('智能对话');
const message = useFeedback(),
  dialogs = useConfirm();
const router = useRouter(),
  route = useRoute(),
  models = useModels(),
  files = useAttachments(),
  state = useAnalysis('chat'),
  { conversation, loading, detailError, busy, actionError, unconfirmed, threads, next, cursors, pending, error } =
    state;
const examples = [
  { title: '梳理告警', text: '哪些规则触发最多，应该先核对哪几条？' },
  { title: '判断是否误报', text: '分析我引用的告警，说明攻击意图、是否像误报，以及下一步怎么核查。' },
  { title: '解读日志', text: '分析上传的日志，按时间列出可疑行为和涉及的地址。' },
  { title: '处理告警', text: '分析我引用的告警，如果是真实攻击，登记结论并给出处置建议。' },
];
const question = ref(''),
  provider = ref<string>(),
  hours = ref(24),
  web = ref(false),
  asking = ref(false),
  detail = shallowRef<AnalysisJob | null>(null),
  selectedThread = ref(''),
  renaming = shallowRef<{ id: string; title: string }>(),
  viewing = shallowRef({ id: '', name: '' });
const root = ref<HTMLElement>(),
  scroller = ref<HTMLElement>(),
  height = useFillHeight(root);

const providers = computed(() => models.items.value.filter(item => generativeProvider(item) && item.has_key)),
  current = computed(() => providers.value.find(item => item.id === provider.value)),
  latest = computed(() => conversation.value?.jobs.at(-1)),
  running = computed(
    () =>
      (!!latest.value && working(latest.value.state)) ||
      (!!state.selected.value && working(state.selected.value.state)),
  ),
  draftThread = computed(() => latest.value?.request.purpose === 'playbook_draft');
watch(
  () => defaultProvider(models.routes.value, 'chat', providers.value)?.id,
  id => {
    if (id && !current.value) provider.value = id;
  },
  { immediate: true },
);
const placeholder = computed(() =>
  draftThread.value
    ? '这是编排草稿的生成记录，不能继续提问。请新建对话'
    : '输入问题，可以粘贴截图或拖入文件。Enter 发送，Shift + Enter 换行',
);
const streaming = (job: AnalysisJob) =>
  working(job.state) && state.partial.value?.id === job.id
    ? // 操作建议在回答完成后以卡片显示。
      state.partial.value.text.split('```starbeacon-action')[0]!
    : '';

const agreement = () =>
  `${session.current.value?.id}/${current.value?.id}/${current.value?.revision}/${web.value ? 'web' : ''}`;
// 每个模型首次使用时确认一次发送范围，模型配置变化或首次联网时重新确认。
async function send() {
  if (!unconfirmed.value && !agreedProviders.has(agreement())) {
    asking.value = true;
    return;
  }
  await submit();
}
async function agree() {
  agreedProviders.add(agreement());
  asking.value = false;
  await submit();
}
async function submit() {
  let job: AnalysisJob | undefined;
  if (unconfirmed.value) job = await state.confirm();
  else {
    if (!current.value) return;
    const request = blankRequest('chat'),
      end = new Date(Math.floor(Date.now() / 60000) * 60000),
      attached = files.items.value.flatMap(item => item.record?.id ?? []);
    request.provider_id = current.value.id;
    request.provider_revision = current.value.revision;
    request.allow_context = true;
    request.question = question.value.trim();
    request.window = { start: new Date(end.getTime() - hours.value * 3600000).toISOString(), end: end.toISOString() };
    request.thread_id = conversation.value?.id ?? '';
    request.parent_id = latest.value?.id ?? '';
    if (attached.length) request.attachments = attached;
    if (web.value) request.web_search = true;
    job = await state.submit(request);
  }
  if (job) {
    selectedThread.value = job.request.thread_id;
    question.value = '';
    files.clear();
  }
}
async function choose(id: string) {
  if (busy.value || unconfirmed.value) return;
  state.clear();
  selectedThread.value = id;
  await state.loadThread(id);
}
function fresh() {
  if (busy.value || unconfirmed.value) return;
  state.clear();
  selectedThread.value = '';
  question.value = '';
}
async function cancel(id?: string) {
  if (!id) return;
  const job = await state.cancel(id);
  if (job?.cancel_requested) message.info('正在停止，已生成的内容会保留');
}
async function rename() {
  const target = renaming.value;
  if (!target?.title.trim()) return;
  if (await state.changeThread(target.id, 'PATCH', { title: target.title.trim() })) {
    renaming.value = undefined;
    message.success('对话已改名');
  }
}
function remove(thread: AnalysisThread) {
  dialogs.confirm({
    title: '删除这个对话？',
    content: '问答和附件会一起删除，不能恢复。',
    okText: '删除',
    okType: 'danger',
    cancelText: '取消',
    onOk: async () => {
      if (!(await state.changeThread(thread.id, 'DELETE'))) return;
      if (selectedThread.value === thread.id) fresh();
      message.success('对话已删除');
    },
  });
}
async function copy(text: string) {
  try {
    await navigator.clipboard.writeText(text.replace(/\s*\[\[[^\]\n]+\]\]/g, ''));
    message.success('回答已复制');
  } catch {
    message.error('浏览器不允许复制，请手动选择文字');
  }
}
// 从告警等页面带入的记录直接作为附件。
onMounted(() => {
  const { alert, sha256, name } = route.query;
  if (typeof alert === 'string' && typeof sha256 === 'string') {
    void files.addReference('alert', alert, typeof name === 'string' ? name : '告警', sha256);
    question.value = '分析这条告警：攻击意图是什么，是否像误报，下一步怎么核查？';
    void router.replace({ query: {} });
  }
});
// 打开对话、提出问题或得到回答后，停在最新内容处。逐字显示时只在原本位于底部时跟随。
watch(
  () => [conversation.value?.id, latest.value?.id, latest.value?.state],
  async () => {
    await nextTick();
    if (scroller.value) scroller.value.scrollTop = scroller.value.scrollHeight;
  },
);
watch(
  () => state.partial.value?.text,
  async () => {
    const box = scroller.value;
    if (!box || box.scrollHeight - box.scrollTop - box.clientHeight > 120) return;
    await nextTick();
    box.scrollTop = box.scrollHeight;
  },
);
function outcome(job: AnalysisJob) {
  if (job.cancel_requested) return job.answer ? '已停止生成，以上为停止前的内容。' : '已停止，没有生成内容。';
  if (job.state === 'uncertain') return '连接中断，回答可能不完整。提供方可能已经计费，平台不会自动重试。';
  if (job.state === 'incomplete') return '达到输出上限，回答不完整。可以继续追问，或在模型配置中调高最大输出。';
  if (job.state === 'refused') return '模型拒绝回答这个问题，可以换一种问法或更换模型。';
  return analysisCodes[job.result.code] ?? '模型没有返回可用的回答，可以重新提问。';
}
// 实际带入的内容与用户预期不同时才提示。
function notes(job: AnalysisJob) {
  const sent = job.evidence.chat;
  if (!sent) return [];
  return [
    ...sent.attachments
      .filter(item => item.sent_tokens < item.tokens)
      .map(item => `${item.name} 过长，只发送了前 ${Math.max(1, Math.floor((item.sent_tokens / item.tokens) * 100))}%`),
    ...(sent.dropped_turns ? [`较早的 ${sent.dropped_turns} 轮对话超出上下文，没有发送`] : []),
    ...(job.answer?.rejected_actions
      ? [`去掉了 ${job.answer.rejected_actions} 条不完整、或引用了材料以外对象的操作建议`]
      : []),
    ...(job.answer?.unverified ? [`去掉了 ${job.answer.unverified} 处无法对应平台数据的引用`] : []),
  ];
}
const host = (url: string) => {
  try {
    return new URL(url).hostname;
  } catch {
    return url;
  }
};
</script>

<template>
  <PageHeader
    :title="pageTitle"
    description="结合平台统计、上传的文件和引用的记录回答问题。结论须结合原始证据复核。"
    notice="模型会收到所选时间范围的告警统计、资产与探针数量、本次对话，以及你主动添加的附件和引用。凭据和设备管理信息不会发送。关闭页面不会停止已提交的问题。"
  />
  <div ref="root" class="assistant" :style="{ height: `${height}px` }">
    <aside class="assistant-history" aria-label="对话记录">
      <a-button type="primary" block :disabled="busy || unconfirmed" @click="fresh"><PlusOutlined />新建对话</a-button>
      <p v-if="error" class="history-note">
        {{ error }} <a-button type="link" size="small" @click="state.refresh">重试</a-button>
      </p>
      <p v-else-if="!threads.length" class="history-note">{{ pending ? '正在读取' : '暂无对话记录' }}</p>
      <nav v-else>
        <div v-for="thread in threads" :key="thread.id" :data-current="thread.id === selectedThread || undefined">
          <button
            type="button"
            :title="thread.title"
            :aria-current="thread.id === selectedThread || undefined"
            :disabled="busy || unconfirmed"
            @click="choose(thread.id)"
          >
            <span>{{ thread.title }}</span>
            <small
              >{{ formatTime(thread.updated_at)
              }}<template v-if="working(thread.state)"> · {{ stateNames[thread.state] }}</template></small
            >
          </button>
          <Dropdown :trigger="['click']" placement="bottomRight">
            <button type="button" class="history-more" :aria-label="`${thread.title} 的更多操作`">
              <EllipsisOutlined />
            </button>
            <template #overlay>
              <Menu :selectable="false">
                <MenuItem key="rename" @click="renaming = { id: thread.id, title: thread.title }">改名</MenuItem>
                <MenuItem key="remove" danger :disabled="busy || unconfirmed" @click="remove(thread)">删除</MenuItem>
              </Menu>
            </template>
          </Dropdown>
        </div>
      </nav>
      <div v-if="cursors.length > 1 || next" class="history-pages">
        <a-button size="small" :disabled="pending || cursors.length <= 1" @click="state.previousPage">较新</a-button>
        <a-button size="small" :disabled="pending || !next" @click="state.nextPage">较早</a-button>
      </div>
    </aside>

    <section class="assistant-main" aria-label="对话">
      <div ref="scroller" class="assistant-scroll">
        <a-alert
          v-if="models.error.value || (!pending && !error && !state.available.value)"
          type="warning"
          show-icon
          :message="models.error.value || '模型执行服务没有运行，暂时不能提问。请联系管理员检查平台运行状态。'"
        />
        <StatePanel
          v-if="selectedThread && !conversation"
          :loading="loading"
          :error="detailError"
          empty
          @retry="state.loadThread(selectedThread)"
        />
        <template v-else-if="conversation">
          <a-alert v-if="detailError" type="error" show-icon :message="`${detailError}。当前显示上次读取的对话。`" />
          <a-button
            v-if="conversation.next_cursor"
            type="link"
            class="assistant-earlier"
            :loading="loading"
            @click="state.loadThread(conversation.id, conversation.next_cursor)"
            >查看更早的内容</a-button
          >
          <article v-for="job in conversation.jobs" :key="job.id" class="assistant-turn">
            <div class="assistant-question">
              <ul v-if="job.evidence.chat?.attachments.length" class="question-files" aria-label="本次附件">
                <li v-for="item in job.evidence.chat.attachments" :key="item.id">
                  <button
                    type="button"
                    :title="`查看 ${item.name}`"
                    @click="viewing = { id: item.id, name: item.name }"
                  >
                    <FileImageOutlined v-if="item.kind === 'image'" /><DatabaseOutlined
                      v-else-if="item.kind === 'platform'"
                    /><FileTextOutlined v-else /><span>{{ item.name }}</span>
                  </button>
                </li>
              </ul>
              <p>{{ job.request.question }}</p>
            </div>
            <div class="assistant-answer">
              <template v-if="job.answer">
                <AnswerText v-if="job.answer.text" :text="job.answer.text" :sources="analysisFacts(job)" />
                <template v-else>
                  <p class="answer-summary">{{ job.answer.summary }}</p>
                  <template
                    v-for="group in [job.answer.observations, job.answer.recommendations]"
                    :key="group === job.answer.observations ? 'facts' : 'advice'"
                  >
                    <template v-if="group.length">
                      <h3>{{ group === job.answer.observations ? '观察' : '建议' }}</h3>
                      <ul>
                        <li v-for="(item, index) in group" :key="index">{{ item.text }}</li>
                      </ul>
                    </template>
                  </template>
                </template>
                <ActionCard
                  v-for="(action, index) in job.answer.actions"
                  :key="index"
                  :job="job"
                  :action="action"
                  :ordinal="index"
                />
                <ul v-if="job.answer.links?.length" class="answer-links" aria-label="网页来源">
                  <li v-for="link in job.answer.links" :key="link.url">
                    <a :href="link.url" target="_blank" rel="noopener noreferrer nofollow" :title="link.url"
                      ><GlobalOutlined />{{ link.title }}<small>{{ host(link.url) }}</small></a
                    >
                  </li>
                </ul>
              </template>
              <AnswerText v-else-if="streaming(job)" :text="streaming(job)" :sources="analysisFacts(job)" streaming />
              <p v-else-if="working(job.state)" class="answer-working" role="status">
                <LoadingOutlined />{{
                  job.cancel_requested ? '正在停止' : job.request.web_search ? '正在联网查找并思考' : '正在思考'
                }}
              </p>
              <p v-if="!working(job.state) && job.state !== 'succeeded'" class="answer-failed">{{ outcome(job) }}</p>
              <p v-for="note in notes(job)" :key="note" class="answer-note">{{ note }}</p>
              <footer v-if="!working(job.state)">
                <span>{{ formatTime(job.created_at) }}</span>
                <button v-if="job.answer?.text" type="button" class="record-link" @click="copy(job.answer.text)">
                  <CopyOutlined /> 复制
                </button>
                <button v-if="!draftThread" type="button" class="record-link" @click="question = job.request.question">
                  <RedoOutlined /> 重新提问
                </button>
                <button type="button" class="record-link" @click="detail = job">查看依据</button>
              </footer>
            </div>
          </article>
        </template>
        <div v-else-if="!models.pending.value && !models.error.value && !providers.length" class="assistant-empty">
          <h2>还没有可用的模型</h2>
          <p>添加一个模型并启用后，就可以在这里提问。</p>
          <a-button type="primary" @click="router.push('/ai/models')">配置模型</a-button>
        </div>
        <div v-else class="assistant-empty">
          <h2>想了解什么？</h2>
          <p>可以直接提问，也可以上传日志、截图、PCAP，或引用告警和事件一起分析。</p>
          <div class="assistant-examples">
            <button v-for="item in examples" :key="item.title" type="button" @click="question = item.text">
              <strong>{{ item.title }}</strong><span>{{ item.text }}</span>
            </button>
          </div>
        </div>
      </div>

      <div class="assistant-composer">
        <a-alert v-if="actionError && !unconfirmed" type="error" show-icon :message="actionError" />
        <a-alert
          v-if="unconfirmed"
          type="warning"
          show-icon
          message="上次提交没有收到结果。请先核对，避免重复提问和计费。"
        />
        <ChatComposer
          v-model:question="question"
          v-model:provider="provider"
          v-model:hours="hours"
          v-model:web="web"
          :providers="providers"
          :attachments="files"
          :running="running"
          :busy="busy"
          :locked="draftThread"
          :unconfirmed="unconfirmed"
          :ready="state.available.value"
          :placeholder="placeholder"
          @send="send"
          @stop="cancel(latest?.id ?? state.selected.value?.id)"
        />
      </div>
    </section>
  </div>

  <Modal
    v-model:open="asking"
    :title="`使用 ${current?.name ?? '所选模型'} 回答`"
    :width="480"
    ok-text="同意并发送"
    cancel-text="取消"
    @ok="agree"
  >
    <p>以下内容会发送给 {{ current?.name }}（{{ current?.model }}）：</p>
    <ul>
      <li>所选时间范围的告警统计，以及资产和探针数量</li>
      <li>你的问题和本次对话</li>
      <li>你添加的附件和引用的平台记录，引用告警时包含通信内容</li>
      <li v-if="web">联网时，提供方可能用问题中的内容搜索网页</li>
    </ul>
    <p class="muted">凭据不会发送。提供方可能按用量计费。同意后，刷新页面前使用该模型不再询问。</p>
  </Modal>
  <Modal
    :open="!!renaming"
    title="对话改名"
    :width="420"
    ok-text="保存"
    cancel-text="取消"
    :confirm-loading="busy"
    :ok-button-props="{ disabled: !renaming?.title.trim() }"
    @ok="rename"
    @cancel="renaming = undefined"
  >
    <a-alert v-if="actionError" class="section-gap" type="error" show-icon :message="actionError" />
    <Input
      v-if="renaming"
      :value="renaming.title"
      aria-label="对话名称"
      :maxlength="80"
      @update:value="value => (renaming = { ...renaming!, title: String(value ?? '') })"
      @press-enter="rename"
    />
  </Modal>
  <AttachmentPreview :id="viewing.id" :name="viewing.name" @close="viewing = { id: '', name: '' }" />
  <AnalysisDetail
    :open="!!detail"
    :job="detail"
    :loading="false"
    error=""
    :busy="busy"
    @close="detail = null"
    @cancel="cancel"
  />
</template>

<style scoped>
.assistant {
  display: grid;
  grid-template-columns: 240px minmax(0, 1fr);
  overflow: hidden;
  background: var(--surface);
  border: 1px solid var(--line);
  border-radius: 8px;
}
.assistant-history {
  display: flex;
  flex-direction: column;
  gap: var(--related-gap);
  min-height: 0;
  padding: 12px;
  background: var(--table-header);
  border-right: 1px solid var(--line);
}
.assistant-history nav {
  display: grid;
  flex: 1;
  gap: 2px;
  align-content: start;
  min-height: 0;
  overflow-y: auto;
}
.assistant-history nav > div {
  display: flex;
  align-items: center;
  border-radius: 6px;
}
.assistant-history nav > div:hover {
  background: var(--row-hover);
}
.assistant-history nav > div[data-current] {
  background: var(--nav-selected);
}
.assistant-history nav button {
  color: var(--text);
  cursor: pointer;
  background: none;
  border: 0;
}
.assistant-history nav button:first-child {
  display: grid;
  flex: 1;
  gap: 2px;
  min-width: 0;
  padding: 8px 4px 8px 10px;
  text-align: left;
}
.assistant-history nav .history-more {
  padding: 6px 8px;
  color: var(--muted);
  opacity: 0;
}
.assistant-history nav > div:is(:hover, :focus-within, [data-current]) .history-more {
  opacity: 1;
}
.assistant-history nav span {
  overflow: hidden;
  font-size: 13px;
  white-space: nowrap;
  text-overflow: ellipsis;
}
.assistant-history nav small,
.history-note {
  font-size: 12px;
  color: var(--muted);
}
.history-note {
  flex: 1;
  margin: 8px 10px;
}
.history-pages {
  display: flex;
  gap: 8px;
  justify-content: space-between;
}
.assistant-main {
  display: flex;
  flex-direction: column;
  min-width: 0;
  min-height: 0;
}
.assistant-scroll {
  display: flex;
  flex: 1;
  flex-direction: column;
  gap: 24px;
  min-height: 0;
  padding: 24px max(24px, calc((100% - 820px) / 2));
  overflow-y: auto;
}
.assistant-earlier {
  align-self: center;
}
.assistant-turn {
  display: grid;
  gap: 16px;
}
.assistant-question {
  justify-self: end;
  max-width: 80%;
  padding: 10px 14px;
  overflow-wrap: anywhere;
  background: var(--tab-selected);
  border-radius: 12px 12px 2px;
}
.assistant-question p {
  max-height: 320px;
  margin: 0;
  overflow-y: auto;
  white-space: pre-wrap;
}
.question-files,
.answer-links {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  padding: 0;
  margin: 0 0 8px;
  list-style: none;
}
.question-files button,
.answer-links a {
  display: inline-flex;
  gap: 6px;
  align-items: center;
  max-width: 260px;
  padding: 3px 10px;
  font-size: 12px;
  line-height: 20px;
  color: var(--field-label);
  cursor: pointer;
  background: var(--surface);
  border: 1px solid var(--line);
  border-radius: 6px;
}
.question-files span,
.answer-links a {
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
}
.answer-links {
  margin: 12px 0 0;
}
.answer-links small {
  color: var(--muted);
}
.assistant-answer {
  font-size: 14px;
  line-height: 1.75;
  overflow-wrap: anywhere;
}
.assistant-answer > p {
  margin: 0;
  white-space: pre-wrap;
}
.assistant-answer h3 {
  margin: 12px 0 4px;
  font-size: 14px;
}
.assistant-answer > ul:not(.answer-links) {
  padding-left: 20px;
  margin: 0;
}
.answer-working {
  display: flex;
  gap: 8px;
  align-items: center;
  color: var(--muted);
}
.assistant-answer > .answer-failed {
  margin-top: 8px;
  color: var(--warning);
}
.assistant-answer > .answer-note {
  margin-top: 6px;
  font-size: 12px;
  color: var(--muted);
}
.assistant-answer footer {
  display: flex;
  gap: 14px;
  margin-top: 10px;
  font-size: 12px;
  color: var(--muted);
}
.assistant-empty {
  display: grid;
  gap: 8px;
  justify-items: center;
  margin: auto;
  text-align: center;
}
.assistant-empty h2,
.assistant-empty p {
  margin: 0;
}
.assistant-empty h2 {
  font-size: 20px;
}
.assistant-empty p {
  color: var(--muted);
}
.assistant-examples {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
  max-width: 680px;
  margin-top: 16px;
}
.assistant-examples button {
  display: grid;
  gap: 4px;
  align-content: start;
  padding: 12px 14px;
  color: var(--record-text);
  text-align: left;
  cursor: pointer;
  background: var(--surface);
  border: 1px solid var(--line);
  border-radius: 8px;
}
.assistant-examples span {
  font-size: 13px;
  color: var(--field-label);
}
.assistant-examples button:hover {
  background: var(--row-hover);
  border-color: var(--primary);
}
.assistant-composer {
  display: grid;
  gap: 8px;
  padding: 0 max(24px, calc((100% - 820px) / 2)) 16px;
}
@media (max-width: 960px) {
  .assistant {
    grid-template-rows: auto minmax(0, 1fr);
    grid-template-columns: minmax(0, 1fr);
  }
  .assistant-history {
    max-height: 180px;
    border-right: 0;
    border-bottom: 1px solid var(--line);
  }
  .assistant-examples {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
