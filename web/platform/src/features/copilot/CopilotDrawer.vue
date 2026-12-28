<script setup lang="ts">
import { computed, onScopeDispose, shallowRef } from 'vue';
import { Alert, Button, Drawer, Input, type DrawerProps } from 'ant-design-vue';
import { RouterLink } from 'vue-router';
import {
  formatTime,
  type Alert as AlertRecord,
  type SearchRequest,
  type SearchResult,
} from '@starbeacon/shared/types.ts';
import { session } from '../../session';
import { readMetrics, type PlanMetrics } from '../decisions/automation';
import { countText, type Overview } from '../overview/overview';
import { alertLink } from '../alerts/alertLink';
import CopilotAlertTriage from './CopilotAlertTriage.vue';
import CopilotAnalysis from './CopilotAnalysis.vue';
import type { CopilotAlert } from './context';
import { naturalAlertQuery } from './search';

const props = defineProps<{
  context: string;
  workspace: string;
  alert?: CopilotAlert;
  chatPath?: string;
  overview?: Overview;
}>();
const emit = defineEmits<{ close: [] }>();
// 抽屉只放随手要用的三件事：看懂当前告警或页面、查找告警、转到智能对话。编排与插件的生成在各自页面。
const opened = shallowRef<'triage' | 'explain'>();
const examples = ['最近 24 小时的高危告警', '最近 7 天的严重告警', '最近 24 小时 应用协议是 http'];
const input = shallowRef('');
const rows = shallowRef<AlertRecord[]>([]);
const result = shallowRef<{ query: SearchRequest; total: number }>();
const stats = shallowRef<PlanMetrics>();
interface Explanation {
  event_id: string;
  raw_sha256: string;
  observed_at: string;
  facts: { domain: string; label: string; value: string }[];
  unavailable: string[];
}
const explanation = shallowRef<Explanation>();
const evidenceDomains: Record<string, string> = {
  rule: '检测规则',
  traffic: '通信观测',
  intel: '名单情报',
  packet: '原包取证',
};
const busy = shallowRef(false),
  searching = shallowRef(false);
const error = shallowRef(''),
  searchError = shallowRef('');
let controller: AbortController | undefined, searchController: AbortController | undefined;
const width: DrawerProps['width'] = 'min(100vw, 440px)';
const searchLabels: Record<string, string> = {
  critical: '严重',
  high: '高危',
  medium: '中危',
  low: '低危',
  unknown: '未知',
};
const isOverview = computed(() => props.workspace === 'overview');
const isOps = computed(() => props.workspace === 'ai-ops');
function open(value: 'triage' | 'explain') {
  opened.value = value;
  if (value === 'explain' && (isOps.value || props.alert)) void explain();
}
function searchFor(text: string) {
  input.value = text;
  void search();
}
async function search() {
  if (!input.value.trim() || searching.value) return;
  searchController?.abort();
  const request = new AbortController();
  searchController = request;
  searching.value = true;
  searchError.value = '';
  result.value = undefined;
  rows.value = [];
  try {
    const query = naturalAlertQuery(input.value);
    const data = await session.api.request<SearchResult>('/alerts/search', {
      method: 'POST',
      body: query,
      signal: request.signal,
    });
    if (request.signal.aborted) return;
    if (!Array.isArray(data.items) || !Number.isSafeInteger(data.total) || data.total < 0)
      throw new Error('告警检索结果未完整返回。');
    rows.value = data.items;
    result.value = { query, total: data.total };
  } catch (cause) {
    if (!request.signal.aborted) searchError.value = cause instanceof Error ? cause.message : '检索失败。';
  } finally {
    if (searchController === request) searching.value = false;
  }
}
async function explain() {
  controller?.abort();
  const request = new AbortController();
  controller = request;
  busy.value = true;
  error.value = '';
  stats.value = undefined;
  explanation.value = undefined;
  try {
    if (props.alert) {
      const { eventID, digest } = props.alert;
      const data = await session.api.request<Explanation>(
        `/alerts/${encodeURIComponent(eventID)}/explanation?sha256=${encodeURIComponent(digest)}`,
        { signal: request.signal },
      );
      if (request.signal.aborted) return;
      if (
        data.event_id !== eventID ||
        data.raw_sha256 !== digest ||
        !Array.isArray(data.facts) ||
        !Array.isArray(data.unavailable)
      ) {
        throw new Error('告警证据未能完整返回。');
      }
      explanation.value = data;
      return;
    }
    const data = await readMetrics(request.signal);
    if (!request.signal.aborted) stats.value = data;
  } catch (cause) {
    if (!request.signal.aborted) error.value = cause instanceof Error ? cause.message : '读取页面统计失败。';
  } finally {
    if (controller === request) busy.value = false;
  }
}
onScopeDispose(() => {
  controller?.abort();
  searchController?.abort();
});
</script>

<template>
  <Drawer :open="true" title="AI 助手" placement="right" :width="width" :z-index="1100" @close="emit('close')">
    <div class="copilot">
      <section>
        <h3>{{ alert ? '当前告警' : '当前页面' }}</h3>
        <p class="copilot-subject">{{ alert ? alert.title : context }}</p>
        <div class="copilot-buttons">
          <Button v-if="alert && chatPath" type="primary" @click="open('triage')">研判这条告警</Button>
          <Button :loading="busy" @click="open('explain')">{{ alert ? '查看研判依据' : '解释本页数据' }}</Button>
        </div>
        <Alert v-if="error" show-icon type="error" :message="error">
          <template #action><Button size="small" @click="explain">重试</Button></template>
        </Alert>
        <CopilotAlertTriage
          v-if="opened === 'triage' && alert && chatPath"
          :key="alert.eventID + '/' + alert.digest"
          :alert="alert"
        />
        <div v-else-if="opened === 'explain' && !error" class="copilot-answer" aria-live="polite">
          <p v-if="busy" class="muted">正在读取页面数据</p>
          <template v-else-if="stats">
            <p>
              待确认 {{ stats.pending }} 项。按 {{ stats.timezone }} 自然日，已完成研判 {{ stats.triage_count }} 条。
            </p>
            <p>设备收到并回读 {{ stats.executed }} 次，自动处置 {{ stats.automatic }} 次。流水单独记录解除回读。</p>
          </template>
          <template v-else-if="isOverview && overview">
            <p>
              页面所选时段已索引告警 {{ countText(overview.events.total) }} 条。探针在线和资产数量按统计生成时间读取。
            </p>
            <p>{{ formatTime(overview.window.start) }} 至 {{ formatTime(overview.window.end) }}</p>
          </template>
          <p v-else-if="isOverview">当前页面的统计尚未加载。</p>
          <template v-else-if="alert">
            <template v-if="explanation">
              <p>{{ formatTime(explanation.observed_at) }} 观察到当前告警。</p>
              <dl class="copilot-evidence">
                <template v-for="(fact, index) in explanation.facts" :key="`${fact.domain}/${index}`">
                  <dt>{{ fact.label }}</dt>
                  <dd>{{ fact.value }}</dd>
                </template>
              </dl>
              <p v-if="explanation.unavailable.length" class="muted">
                {{
                  explanation.unavailable
                    .map(domain => evidenceDomains[domain])
                    .filter(Boolean)
                    .join('、')
                }}
                暂无法读取。
              </p>
              <p class="muted">当前证据适用于告警复核，处置结果需结合独立回执。</p>
            </template>
          </template>
          <CopilotAnalysis
            v-else-if="chatPath"
            :draft="false"
            :context="context"
            :question="'解释与「' + context + '」相关的告警统计口径和当前可核对的数据。'"
          />
          <p v-else>通过本页列表和当前筛选条件核对数据。告警指标可在态势总览查看。</p>
        </div>
      </section>
      <section>
        <h3>查找告警</h3>
        <form class="copilot-search" @submit.prevent="search">
          <Input
            v-model:value="input"
            aria-label="检索描述"
            placeholder="用一句话描述，例如最近 24 小时的高危告警"
            :maxlength="256"
            allow-clear
          />
          <Button type="primary" html-type="submit" :loading="searching" :disabled="!input.trim()">查找</Button>
        </form>
        <div v-if="!result" class="copilot-examples">
          <button v-for="item in examples" :key="item" type="button" @click="searchFor(item)">{{ item }}</button>
        </div>
        <Alert v-if="searchError" show-icon type="error" :message="searchError" />
        <div v-if="result" class="copilot-result" aria-live="polite">
          <p>
            <strong>{{ result.total }} 条匹配告警</strong>
            <span class="muted"> · {{ formatTime(result.query.start) }} 至 {{ formatTime(result.query.end) }}</span>
          </p>
          <p v-if="result.query.severity || result.query.keyword || result.query.filter" class="muted">
            条件：{{
              [searchLabels[result.query.severity], result.query.keyword, result.query.filter]
                .filter(Boolean)
                .join(' · ')
            }}
          </p>
          <ul v-if="rows.length">
            <li v-for="row in rows" :key="row.event_id">
              <RouterLink :to="alertLink(row.event_id, row['@timestamp'])" @click="emit('close')">{{
                row.rule.name || '未命名规则'
              }}</RouterLink>
              <small>{{ searchLabels[row.severity] }} · {{ formatTime(row['@timestamp']) }}</small>
            </li>
          </ul>
          <p v-if="result.total > rows.length" class="muted">显示最近 {{ rows.length }} 条。</p>
        </div>
      </section>
      <section v-if="chatPath">
        <h3>连续提问</h3>
        <p class="muted">需要追问或对比一段时间的统计时，使用智能对话。</p>
        <RouterLink :to="chatPath" @click="emit('close')">打开智能对话</RouterLink>
      </section>
    </div>
  </Drawer>
</template>

<style scoped>
.copilot {
  display: grid;
  gap: 24px;
  overflow-wrap: anywhere;
}
.copilot section,
.copilot-answer,
.copilot-result {
  display: grid;
  gap: var(--related-gap);
}
.copilot section + section {
  padding-top: 20px;
  border-top: 1px solid var(--line);
}
.copilot :is(h3, p, ul, dd) {
  margin: 0;
}
.copilot h3 {
  font-size: 14px;
}
.copilot-subject {
  color: var(--record-text);
}
.copilot-buttons,
.copilot-search,
.copilot-examples {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
.copilot-search > :first-child {
  flex: 1;
  min-width: 200px;
}
.copilot-examples button {
  padding: 4px 10px;
  font-size: 13px;
  color: var(--field-label);
  cursor: pointer;
  background: var(--table-header);
  border: 1px solid var(--line);
  border-radius: 14px;
}
.copilot-examples button:hover {
  color: var(--link);
  border-color: var(--primary);
}
.copilot-evidence {
  display: grid;
  grid-template-columns: max-content minmax(0, 1fr);
  gap: var(--field-gap);
}
.copilot-result ul {
  display: grid;
  gap: 10px;
  padding: 0;
  list-style: none;
}
.copilot-result li {
  display: grid;
}
.copilot-result small {
  color: var(--muted);
}
</style>
