<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref, shallowRef, watch } from 'vue';
import { RouterLink } from 'vue-router';
import { Select } from 'ant-design-vue';
import { FullscreenExitOutlined, FullscreenOutlined } from '@ant-design/icons-vue';
import { useAutoRefresh } from '@starbeacon/shared/composables/useAutoRefresh.ts';
import { formatNumber } from '@starbeacon/shared/utils/format.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { session } from '../../session';
import { alertLink } from '../alerts/alertLink';
import {
  flightOf,
  homePlaces,
  homePosition,
  placeName,
  readAttacks,
  saveHome,
  savedHome,
  type AttackEndpoint,
  type AttackView,
} from './attacks';
import AttackMap from './AttackMap.vue';
import { severityName } from './overview';

const props = withDefaults(defineProps<{ hours?: number }>(), { hours: 24 });
const root = ref<HTMLElement>(),
  data = shallowRef<AttackView>(),
  error = shallowRef(''),
  latest = shallowRef<ReadonlySet<string>>(new Set()),
  expanded = shallowRef(false),
  homeName = shallowRef(savedHome());
let controller: AbortController | undefined;

async function refresh() {
  controller?.abort();
  const request = new AbortController();
  controller = request;
  const end = new Date();
  try {
    const value = readAttacks(
      await session.api.request<unknown>('/overview/attacks', {
        method: 'POST',
        signal: request.signal,
        body: { start: new Date(end.getTime() - props.hours * 3600_000).toISOString(), end: end.toISOString() },
      }),
    );
    if (request.signal.aborted) return;
    const known = new Set(data.value?.events.map(item => item.event_id));
    latest.value = new Set(
      known.size ? value.events.flatMap(item => (known.has(item.event_id) ? [] : item.event_id)) : [],
    );
    data.value = value;
    error.value = '';
  } catch (cause) {
    if (!request.signal.aborted) error.value = cause instanceof Error ? cause.message : '攻击态势读取失败';
  } finally {
    if (controller === request) controller = undefined;
  }
}
useAutoRefresh(refresh, { seconds: () => 10, blocked: () => controller !== undefined });
watch(() => props.hours, refresh);
const measure = () => (expanded.value = !!root.value && document.fullscreenElement === root.value);
onMounted(() => {
  document.addEventListener('fullscreenchange', measure);
  void refresh();
});
onScopeDispose(() => {
  controller?.abort();
  document.removeEventListener('fullscreenchange', measure);
});
function settle(value: unknown) {
  homeName.value = String(value);
  saveHome(homeName.value);
}
async function toggle() {
  await (expanded.value ? document.exitFullscreen() : root.value?.requestFullscreen?.())?.catch(() => {});
}
const home = computed(() => homePosition(homeName.value)),
  flights = computed(() => data.value?.events.flatMap(item => flightOf(item, home.value) ?? []) ?? []),
  events = computed(() => data.value?.events.slice(0, 20) ?? []),
  origins = computed(() => data.value?.origins ?? []),
  strongest = computed(() => origins.value.slice(0, 5)),
  peak = computed(() => Math.max(1, strongest.value[0]?.count ?? 1)),
  domestic = shallowRef(false);
const place = (end: AttackEndpoint) => (end.location ? placeName(end.location) : end.public ? '外部地址' : '本网络');
</script>

<template>
  <section ref="root" class="attack-situation" aria-label="攻击态势">
    <header>
      <h2>攻击态势</h2>
      <span class="attack-live" :data-stale="!!error || undefined">{{ error ? '更新中断' : '实时' }}</span>
      <span class="attack-hint">外部地址参与的告警，位置为地区级</span>
      <div class="attack-views" role="group" aria-label="地图范围">
        <button type="button" :aria-pressed="!domestic" @click="domestic = false">全球</button>
        <button type="button" :aria-pressed="domestic" @click="domestic = true">国内</button>
      </div>
      <label class="attack-home"
        >本网络位置
        <Select
          :value="homeName"
          size="small"
          aria-label="本网络在地图上的位置"
          :bordered="false"
          show-search
          :get-popup-container="() => root!"
          :options="homePlaces.map(item => ({ value: item.name, label: item.name }))"
          @update:value="settle"
        />
      </label>
      <button type="button" class="attack-expand" :aria-label="expanded ? '退出全屏' : '全屏显示'" @click="toggle">
        <FullscreenExitOutlined v-if="expanded" /><FullscreenOutlined v-else />
      </button>
    </header>
    <div class="attack-body">
      <div class="attack-stage">
        <AttackMap :origins="origins" :flights="flights" :home="home" :home-name="homeName" :domestic="domestic" />
        <ul class="attack-legend" aria-label="图例">
          <li data-level="high">高危</li>
          <li data-level="medium">中危</li>
          <li data-level="low">低危</li>
          <li data-level="home">本网络</li>
        </ul>
        <p v-if="data && !data.located" class="attack-note">平台没有安装归属地库，无法标出来源地区。</p>
        <p v-else-if="error && !data" class="attack-note">{{ error }}</p>
        <p v-else-if="data && !data.events.length" class="attack-note">所选时间内没有外部地址参与的告警。</p>
      </div>
      <aside>
        <dl>
          <div>
            <dt>涉及地区</dt>
            <dd>{{ data ? formatNumber(origins.length) : '—' }}</dd>
          </div>
          <div>
            <dt>外部进入</dt>
            <dd>{{ data ? formatNumber(data.inbound) : '—' }}</dd>
          </div>
          <div>
            <dt>向外连接</dt>
            <dd>{{ data ? formatNumber(data.outbound) : '—' }}</dd>
          </div>
        </dl>
        <h3>涉及最多的地区</h3>
        <ol class="attack-ranks">
          <li v-for="item in strongest" :key="placeName(item)">
            <span :title="placeName(item)">{{ placeName(item) }}</span>
            <i :style="{ width: `${Math.max(3, (100 * item.count) / peak)}%` }" aria-hidden="true"></i>
            <strong>{{ formatNumber(item.count) }}</strong>
          </li>
          <li v-if="data && !strongest.length" class="attack-none">暂无</li>
        </ol>
        <h3>最近的外部告警</h3>
        <TransitionGroup tag="ol" name="attack-feed" class="attack-feed">
          <li v-for="item in events" :key="item.event_id" :data-new="latest.has(item.event_id) || undefined">
            <RouterLink :to="alertLink(item.event_id, item.at)" :title="item.rule">
              <span class="attack-level" :data-level="item.severity" :title="severityName[item.severity]"></span>
              <span class="attack-route">{{ place(item.source) }} → {{ place(item.target) }}</span>
              <time :datetime="item.at">{{ formatTime(item.at).slice(11, 19) }}</time>
              <small>{{ item.rule || '未命名规则' }}</small>
            </RouterLink>
          </li>
        </TransitionGroup>
      </aside>
    </div>
  </section>
</template>

<style scoped>
.attack-situation {
  margin-bottom: var(--section-gap);
  overflow: hidden;
  color: var(--screen-text);
  background:
    radial-gradient(70% 90% at 36% 46%, color-mix(in srgb, var(--screen-chart-blue) 24%, transparent), transparent 72%),
    var(--screen-workspace);
  border-radius: 10px;
}
.attack-situation:fullscreen {
  display: flex;
  flex-direction: column;
  border-radius: 0;
}
.attack-situation > header {
  display: flex;
  gap: 10px;
  align-items: center;
  padding: 14px 18px 0;
}
.attack-situation h2 {
  color: var(--screen-text);
}
.attack-live {
  display: inline-flex;
  gap: 6px;
  align-items: center;
  padding: 1px 9px;
  font-size: 12px;
  line-height: 20px;
  color: var(--screen-teal);
  border: 1px solid color-mix(in srgb, var(--screen-teal) 45%, transparent);
  border-radius: 11px;
}
.attack-live::before {
  width: 6px;
  height: 6px;
  content: '';
  background: currentColor;
  border-radius: 50%;
  animation: attack-beat 1.6s ease-in-out infinite;
}
.attack-live[data-stale] {
  color: var(--screen-amber);
  border-color: color-mix(in srgb, var(--screen-amber) 45%, transparent);
}
.attack-hint,
.attack-home {
  font-size: 12px;
  color: var(--screen-muted);
}
.attack-home {
  display: flex;
  align-items: center;
}
.attack-views {
  display: flex;
  margin-left: auto;
  overflow: hidden;
  border: 1px solid var(--screen-line);
  border-radius: 6px;
}
.attack-views button {
  padding: 3px 12px;
  font-size: 12px;
  line-height: 20px;
  color: var(--screen-muted);
  cursor: pointer;
  background: none;
  border: 0;
}
.attack-views button[aria-pressed='true'] {
  color: var(--surface);
  background: var(--action);
}
.attack-home :deep(.ant-select-selector),
.attack-home :deep(.ant-select-arrow) {
  color: var(--screen-text);
}
.attack-home :deep(.ant-select) {
  width: 92px;
}
.attack-expand {
  padding: 4px 8px;
  font-size: 16px;
  color: var(--screen-text);
  cursor: pointer;
  background: none;
  border: 0;
  border-radius: 6px;
}
.attack-expand:hover {
  background: var(--screen-metric);
}
.attack-body {
  display: grid;
  flex: 1;
  grid-template-columns: minmax(0, 1fr) 300px;
  gap: 18px;
  align-items: center;
  min-height: 0;
  padding: 8px 18px 16px;
}
.attack-stage {
  position: relative;
  min-width: 0;
}
.attack-legend {
  position: absolute;
  bottom: 0;
  left: 0;
  display: flex;
  gap: 16px;
  padding: 0;
  margin: 0;
  font-size: 12px;
  color: var(--screen-muted);
  list-style: none;
}
.attack-legend li {
  display: flex;
  gap: 6px;
  align-items: center;
}
.attack-legend li::before,
.attack-level {
  width: 8px;
  height: 8px;
  content: '';
  background: var(--screen-blue);
  border-radius: 50%;
}
.attack-legend li[data-level='high']::before,
.attack-level:is([data-level='high'], [data-level='critical']) {
  background: var(--screen-danger);
}
.attack-legend li[data-level='medium']::before,
.attack-level[data-level='medium'] {
  background: var(--screen-amber);
}
.attack-legend li[data-level='low']::before,
.attack-level[data-level='low'] {
  background: var(--screen-number);
}
.attack-legend li[data-level='home']::before {
  background: var(--screen-teal);
}
.attack-note {
  position: absolute;
  inset: 0;
  display: grid;
  place-items: center;
  margin: 0;
  color: var(--screen-muted);
  pointer-events: none;
}
/* 右栏高度跟随地图，放不下的告警不显示，不把面板撑高。 */
.attack-body aside {
  display: flex;
  flex-direction: column;
  gap: 10px;
  align-self: stretch;
  min-width: 0;
  overflow: hidden;
  contain: size;
}
.attack-body dl {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 8px;
  margin: 0;
}
.attack-body dl > div {
  padding: 8px 10px;
  background: color-mix(in srgb, var(--screen-metric) 80%, transparent);
  border-radius: 8px;
}
.attack-body dt {
  font-size: 12px;
  color: var(--screen-muted);
}
.attack-body dd {
  margin: 0;
  font-size: 20px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
  line-height: 1.35;
  color: var(--screen-number);
}
.attack-body h3 {
  margin: 4px 0 0;
  font-size: 13px;
  font-weight: 600;
  color: var(--screen-text);
}
.attack-ranks,
.attack-feed {
  padding: 0;
  margin: 0;
  list-style: none;
}
.attack-ranks {
  display: grid;
  gap: 4px;
}
.attack-ranks li {
  display: grid;
  grid-template-columns: 60px minmax(0, 1fr) 56px;
  gap: 10px;
  align-items: center;
  font-size: 12px;
  line-height: 18px;
}
.attack-ranks li:not(.attack-none) span {
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
}
.attack-ranks strong {
  font-variant-numeric: tabular-nums;
  text-align: right;
}
.attack-ranks i {
  display: block;
  height: 5px;
  background: linear-gradient(90deg, var(--screen-chart-blue), var(--screen-amber));
  border-radius: 2px;
}
.attack-ranks .attack-none {
  display: block;
  color: var(--screen-muted);
}
.attack-feed {
  position: relative;
  flex: 1;
  min-height: 0;
  overflow: hidden;
}
.attack-feed a {
  display: grid;
  grid-template-columns: 8px minmax(0, 1fr) auto;
  gap: 0 8px;
  align-items: center;
  padding: 5px 6px;
  font-size: 12px;
  line-height: 18px;
  color: var(--screen-text);
  text-decoration: none;
  border-radius: 6px;
}
.attack-feed a:hover {
  background: var(--screen-metric);
}
.attack-feed li[data-new] a {
  animation: attack-arrive 2.4s ease-out;
}
.attack-route,
.attack-feed small {
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
}
.attack-feed :is(small, time) {
  font-variant-numeric: tabular-nums;
  color: var(--screen-muted);
}
.attack-feed small {
  grid-column: 2 / -1;
  font-size: 12px;
}
.attack-feed-enter-active,
.attack-feed-move {
  transition: all 0.45s ease;
}
.attack-feed-enter-from {
  opacity: 0;
  transform: translateY(-14px);
}
@keyframes attack-beat {
  50% {
    opacity: 0.35;
  }
}
@keyframes attack-arrive {
  from {
    background: color-mix(in srgb, var(--screen-chart-blue) 55%, transparent);
  }
}
</style>
