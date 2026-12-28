<script setup lang="ts">
import { computed, nextTick, ref, shallowRef, watch } from 'vue';
import { Input, Modal, Select } from 'ant-design-vue';
import { ArrowUpOutlined, LoadingOutlined, PlusOutlined } from '@ant-design/icons-vue';
import { useRouter } from 'vue-router';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import { useFillHeight } from '@starbeacon/shared/composables/useFillHeight.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { usePageTitle } from '@starbeacon/shared/utils/usePageTitle.ts';
import { session } from '../../session';
import { useModels } from '../models/useModels';
import { generativeProvider, routedProvider } from '../models/models';
import { analysisCodes, blankRequest, stateNames, working, type AnalysisJob } from './analysis';
import AnalysisDetail from './AnalysisDetail.vue';
import { agreedProviders } from './consent';
import { useAnalysis } from './useAnalysis';

const pageTitle = usePageTitle('智能对话');
const message = useFeedback();
const router = useRouter(),
  models = useModels(),
  state = useAnalysis('chat'),
  { conversation, loading, detailError, busy, actionError, unconfirmed, threads, next, cursors, pending, error } =
    state;
const ATextarea = Input.TextArea;
const ranges = [
  { value: 24, label: '最近 24 小时' },
  { value: 168, label: '最近 7 天' },
  { value: 720, label: '最近 30 天' },
];
const examples = [
  '哪些规则触发最多，应该先核对哪几条？',
  '告警集中在什么时段，可能是什么原因？',
  '严重和高危告警占多少，和平时相比是否异常？',
  '各探针的告警分布如何，有没有需要检查的探针？',
];
const question = ref(''),
  provider = ref<string>(),
  hours = ref(24),
  asking = ref(false),
  detail = shallowRef<AnalysisJob | null>(null),
  selectedThread = ref('');
const root = ref<HTMLElement>(),
  scroller = ref<HTMLElement>(),
  height = useFillHeight(root);

const providers = computed(() => models.items.value.filter(generativeProvider)),
  current = computed(() => providers.value.find(item => item.id === provider.value)),
  latest = computed(() => conversation.value?.jobs.at(-1)),
  blocked = computed(
    () =>
      busy.value ||
      (!!latest.value && working(latest.value.state)) ||
      (!!state.selected.value && working(state.selected.value.state)),
  ),
  draftThread = computed(() => latest.value?.request.purpose === 'playbook_draft');
// 优先使用为对话指定的模型，没有指定时取第一个可用的。
watch(
  () => routedProvider(models.routes.value, 'chat', providers.value)?.id ?? providers.value[0]?.id,
  id => {
    if (id && !current.value) provider.value = id;
  },
  { immediate: true },
);
const canSend = computed(
  () =>
    !busy.value &&
    (unconfirmed.value ||
      (!blocked.value && !draftThread.value && state.available.value && !!current.value && !!question.value.trim())),
);
const placeholder = computed(() =>
  draftThread.value
    ? '这是编排草稿的生成记录，不能继续提问。请新建对话'
    : blocked.value
      ? '正在回答上一个问题'
      : '输入问题，按 Enter 发送，Shift + Enter 换行',
);

const agreement = () => `${session.current.value?.id}/${current.value?.id}/${current.value?.revision}`;
// 每个模型首次使用时确认一次发送范围，模型配置变化后重新确认。
async function send() {
  if (!canSend.value) return;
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
      end = new Date(Math.floor(Date.now() / 60000) * 60000);
    request.provider_id = current.value.id;
    request.provider_revision = current.value.revision;
    request.allow_context = true;
    request.question = question.value.trim();
    request.window = { start: new Date(end.getTime() - hours.value * 3600000).toISOString(), end: end.toISOString() };
    request.thread_id = conversation.value?.id ?? '';
    request.parent_id = latest.value?.id ?? '';
    job = await state.submit(request);
  }
  if (job) {
    selectedThread.value = job.request.thread_id;
    question.value = '';
  }
}
function enter(event: KeyboardEvent) {
  // 输入法选词时的回车不发送。
  if (event.isComposing || event.keyCode === 229) return;
  event.preventDefault();
  void send();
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
async function cancel(id: string) {
  const job = await state.cancel(id);
  if (job?.cancel_requested) message.info('取消请求已提交，请以运行结果为准');
}
// 打开对话、提出问题或得到回答后，停在最新内容处。
watch(
  () => [conversation.value?.id, latest.value?.id, latest.value?.state],
  async () => {
    await nextTick();
    if (scroller.value) scroller.value.scrollTop = scroller.value.scrollHeight;
  },
);
const outcome = (job: AnalysisJob) =>
  job.state === 'uncertain'
    ? '请求可能已执行，结果未知。平台不会自动重试。'
    : (analysisCodes[job.result.code] ?? '模型没有返回可用的回答，可在依据中查看运行结果。');
</script>

<template>
  <PageHeader
    :title="pageTitle"
    description="依据告警统计回答问题并提出调查建议，结论须结合原始证据复核。"
    notice="模型只收到所选时间范围的告警统计、资产与探针数量和本次对话，不会收到原始载荷、原包、凭据或设备管理信息。提供方可能按调用计费。关闭页面不会停止已提交的问题。"
  />
  <div ref="root" class="assistant" :style="{ height: `${height}px` }">
    <aside class="assistant-history" aria-label="对话记录">
      <a-button block :disabled="busy || unconfirmed" @click="fresh"><PlusOutlined />新建对话</a-button>
      <p v-if="error" class="history-note">
        {{ error }} <a-button type="link" size="small" @click="state.refresh">重试</a-button>
      </p>
      <p v-else-if="!threads.length" class="history-note">{{ pending ? '正在读取' : '暂无对话记录' }}</p>
      <nav v-else>
        <button
          v-for="thread in threads"
          :key="thread.id"
          type="button"
          :title="thread.title"
          :aria-current="thread.id === selectedThread || undefined"
          :disabled="busy || unconfirmed"
          @click="choose(thread.id)"
        >
          <span>{{ thread.title }}</span>
          <small
            >{{ formatTime(thread.updated_at)
            }}<template v-if="thread.state !== 'succeeded'"> · {{ stateNames[thread.state] }}</template></small
          >
        </button>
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
            <p class="assistant-question">{{ job.request.question }}</p>
            <div class="assistant-answer">
              <template v-if="job.answer">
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
              <p v-else-if="working(job.state)" class="answer-working">
                <LoadingOutlined />{{ job.cancel_requested ? '正在取消' : '正在分析，通常需要几十秒' }}
              </p>
              <p v-else class="answer-failed">{{ outcome(job) }}</p>
              <footer>
                <span>{{ formatTime(job.created_at) }}</span>
                <button type="button" class="record-link" @click="detail = job">查看依据</button>
                <button
                  v-if="!job.answer && !working(job.state) && !draftThread"
                  type="button"
                  class="record-link"
                  @click="question = job.request.question"
                >
                  重新提问
                </button>
                <button
                  v-if="working(job.state) && !job.cancel_requested"
                  type="button"
                  class="record-link"
                  :disabled="busy"
                  @click="cancel(job.id)"
                >
                  取消
                </button>
              </footer>
            </div>
          </article>
        </template>
        <div v-else-if="!models.pending.value && !models.error.value && !providers.length" class="assistant-empty">
          <h2>还没有可用的模型</h2>
          <p>添加一个模型提供方并启用后，就可以在这里提问。</p>
          <a-button type="primary" @click="router.push('/ai/models')">配置模型</a-button>
        </div>
        <div v-else class="assistant-empty">
          <h2>想了解什么？</h2>
          <p>根据告警统计回答问题，并给出下一步核查建议。</p>
          <div class="assistant-examples">
            <button v-for="item in examples" :key="item" type="button" @click="question = item">{{ item }}</button>
          </div>
        </div>
      </div>

      <form class="assistant-composer" @submit.prevent="send">
        <a-alert v-if="actionError && !unconfirmed" type="error" show-icon :message="actionError" />
        <a-alert
          v-if="unconfirmed"
          type="warning"
          show-icon
          message="上次提交没有收到结果。请先核对，避免重复提问和计费。"
        />
        <div class="composer-box">
          <ATextarea
            v-model:value="question"
            aria-label="问题"
            :maxlength="4000"
            :bordered="false"
            :auto-size="{ minRows: 2, maxRows: 8 }"
            :disabled="blocked || unconfirmed || draftThread || !providers.length"
            :placeholder="placeholder"
            @keydown.enter.exact="enter"
          />
          <div class="composer-bar">
            <Select
              v-model:value="provider"
              size="small"
              aria-label="模型"
              placeholder="选择模型"
              :bordered="false"
              :dropdown-match-select-width="false"
              :disabled="blocked || unconfirmed"
              :options="providers.map(item => ({ value: item.id, label: `${item.name} · ${item.model}` }))"
            />
            <Select
              v-model:value="hours"
              size="small"
              aria-label="统计时间范围"
              :bordered="false"
              :dropdown-match-select-width="false"
              :disabled="blocked || unconfirmed"
              :options="ranges"
            />
            <a-button v-if="unconfirmed" type="primary" html-type="submit" :loading="busy">核对提交结果</a-button>
            <a-button v-else type="primary" html-type="submit" :disabled="!canSend" :loading="busy"
              ><ArrowUpOutlined v-if="!busy" />发送</a-button
            >
          </div>
        </div>
      </form>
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
    </ul>
    <p class="muted">不包含原始载荷、原包和凭据。提供方可能按调用计费。同意后，刷新页面前使用该模型不再询问。</p>
  </Modal>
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
.assistant-history nav button {
  display: grid;
  gap: 2px;
  padding: 8px 10px;
  color: var(--text);
  text-align: left;
  cursor: pointer;
  background: none;
  border: 0;
  border-radius: 6px;
}
.assistant-history nav button:hover {
  background: var(--row-hover);
}
.assistant-history nav button[aria-current] {
  background: var(--nav-selected);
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
  margin: 0;
  overflow-wrap: anywhere;
  white-space: pre-wrap;
  background: var(--tab-selected);
  border-radius: 12px 12px 2px;
}
.assistant-answer {
  font-size: 14px;
  line-height: 1.75;
  overflow-wrap: anywhere;
}
.assistant-answer p {
  margin: 0;
  white-space: pre-wrap;
}
.assistant-answer h3 {
  margin: 12px 0 4px;
  font-size: 14px;
}
.assistant-answer ul {
  padding-left: 20px;
  margin: 0;
}
.assistant-answer li + li {
  margin-top: 4px;
}
.answer-working {
  display: flex;
  gap: 8px;
  align-items: center;
  color: var(--muted);
}
.answer-failed {
  color: var(--field-label);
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
  padding: 12px 14px;
  color: var(--record-text);
  text-align: left;
  cursor: pointer;
  background: var(--surface);
  border: 1px solid var(--line);
  border-radius: 8px;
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
.composer-box {
  padding: 6px 8px 8px;
  border: 1px solid var(--line);
  border-radius: 10px;
}
.composer-box:focus-within {
  border-color: var(--primary);
}
.composer-bar {
  display: flex;
  gap: 4px;
  align-items: center;
}
.composer-bar > :last-child {
  margin-left: auto;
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
