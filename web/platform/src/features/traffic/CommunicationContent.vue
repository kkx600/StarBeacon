<script setup lang="ts">
import { computed, nextTick, ref, shallowRef, watch } from 'vue';
import { Radio } from 'ant-design-vue';
import { RouterLink } from 'vue-router';
import ByteViewer from '@starbeacon/shared/components/ByteViewer.vue';
import { eveBytes } from '@starbeacon/shared/evidence.ts';
import { session } from '../../session';
import { locateRule, type LocatedCondition, type RuleReading } from '../alerts/ruleMatch';
import PacketPanes from './PacketPanes.vue';
import SessionContent from './SessionContent.vue';
import { packetViewerLink, type PacketTarget } from './packetView';
import { usePacketViewer } from './usePacketViewer';

// 告警和流量记录共用的通信内容。优先还原整条会话，另可查看协议解析、记录携带的载荷和触发数据包。
type View = 'session' | 'decode' | 'payload' | 'packet';
const props = defineProps<{
  target: PacketTarget;
  original: string;
  at: string;
  transport?: string;
  source?: string;
  destination?: string;
  rule?: RuleReading;
}>();
const emit = defineEmits<{ located: [conditions: LocatedCondition[], settled: boolean] }>();
const RadioGroup = Radio.Group,
  RadioButton = Radio.Button;
const viewer = usePacketViewer();
const event = computed<Record<string, unknown>>(() => {
  try {
    const value: unknown = JSON.parse(props.original);
    return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
  } catch {
    return {};
  }
});
const path = computed(() => {
  const http = event.value.http as { url?: unknown } | undefined;
  return typeof http?.url === 'string' ? http.url : undefined;
});
const available = (kind: 'payload' | 'packet') => {
  if (!event.value[kind]) return;
  const value = eveBytes(props.original, kind);
  return value.state === 'available' && value.kind === kind ? value.bytes : undefined;
};
const payload = computed(() => available('payload')),
  packet = computed(() => available('packet'));
const flow = computed(() => ({ source: props.source ?? '', destination: props.destination ?? '' }));
const own = computed<LocatedCondition[]>(() =>
  props.rule ? locateRule(props.rule, { payload: payload.value, packet: packet.value }, flow.value) : [],
);
const restorable = computed(() => viewer.value && ['tcp', 'udp'].includes(props.transport?.toLowerCase() ?? ''));
const options = computed(() => [
  ...(restorable.value ? [{ value: 'session', label: '会话内容' }] : []),
  ...(viewer.value && (restorable.value || packet.value) ? [{ value: 'decode', label: '协议解析' }] : []),
  ...(payload.value ? [{ value: 'payload', label: '告警载荷' }] : []),
  ...(packet.value ? [{ value: 'packet', label: '触发数据包' }] : []),
]);
const chosen = shallowRef<View>(),
  sessionHits = shallowRef<LocatedCondition[]>(),
  settled = shallowRef(false),
  note = shallowRef('');
const identity = computed(() => [props.target.kind, props.target.id, props.target.digest].join('/'));
watch(identity, () => {
  chosen.value = undefined;
  sessionHits.value = undefined;
  settled.value = false;
  note.value = '';
});
const view = computed<View | undefined>(() => {
  if (chosen.value && options.value.some(item => item.value === chosen.value)) return chosen.value;
  return options.value.find(item => item.value !== 'decode' || options.value.length === 1)?.value as View | undefined;
});
// 会话里找到的位置更完整，其余条件沿用告警携带内容中的结果。
const conditions = computed(() =>
  own.value.map((condition, index) => {
    const found = sessionHits.value?.[index];
    return found?.place === 'payload' && found.ranges.length ? { ...found, place: 'session' as const } : condition;
  }),
);
watch([conditions, settled, restorable], () => emit('located', conditions.value, settled.value || !restorable.value), {
  immediate: true,
});
function located(hits: LocatedCondition[] | undefined) {
  sessionHits.value = hits;
  settled.value = true;
}
function failed(message: string) {
  settled.value = true;
  // 没有原包时改看记录自带的内容，并说明原因。
  if (view.value === 'session' && !chosen.value && (payload.value || packet.value)) {
    note.value = message;
    chosen.value = payload.value ? 'payload' : 'packet';
  }
}
const highlights = computed(() =>
  own.value.filter(item => item.place === view.value && !item.negated).flatMap(item => item.ranges),
);
const bytes = ref<InstanceType<typeof ByteViewer>>(),
  conversation = ref<InstanceType<typeof SessionContent>>();
async function reveal(condition: LocatedCondition) {
  chosen.value = condition.place;
  await nextTick();
  if (condition.place === 'session') await conversation.value?.reveal();
  else if (condition.ranges[0]) await bytes.value?.reveal(condition.ranges[0].offset);
}
defineExpose({ reveal });
// 会话在其他视图下载入时无法定位，显示时再滚动到命中处。
watch(view, value => value === 'session' && void conversation.value?.align());
const filter = shallowRef('');
watch(identity, () => (filter.value = ''));
</script>

<template>
  <section class="communication" aria-label="通信内容">
    <header>
      <h2>通信内容</h2>
      <RadioGroup
        button-style="solid"
        v-if="options.length > 1"
        :value="view"
        size="small"
        aria-label="查看方式"
        @update:value="(value: View) => (chosen = value)"
      >
        <RadioButton v-for="item in options" :key="item.value" :value="item.value">{{ item.label }}</RadioButton>
      </RadioGroup>
      <RouterLink
        v-if="viewer && (restorable || packet)"
        class="record-link"
        target="_blank"
        :to="packetViewerLink(target.kind, target.id, '', target.digest)"
        >在新窗口逐包查看</RouterLink
      >
    </header>
    <a-alert v-if="note" type="info" show-icon :message="note" />
    <SessionContent
      v-if="restorable"
      v-show="view === 'session'"
      ref="conversation"
      :api="session.api"
      :target="target"
      :at="at"
      :rule="rule"
      :flow="flow"
      :path="path"
      @located="located"
      @failed="failed"
    />
    <div v-if="view === 'decode'" class="communication-panes">
      <PacketPanes
        :api="session.api"
        :target="target"
        :filter="filter"
        :initial="conversation?.packet"
        :upper="34"
        @apply="value => (filter = value)"
      />
    </div>
    <ByteViewer
      v-if="view === 'payload' || view === 'packet'"
      ref="bytes"
      :original="original"
      :kind="view"
      :highlights="highlights"
      title=""
    />
    <a-empty
      v-if="!view"
      :description="
        session.current.value?.role === 'admin'
          ? '这条记录没有携带通信内容，也没有可用的离线解析环境'
          : '通信内容仅管理员可以查看'
      "
    />
  </section>
</template>

<style scoped>
.communication {
  display: grid;
  gap: var(--related-gap);
  min-width: 0;
}
.communication > * {
  min-width: 0;
}
.communication > header {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 14px;
  align-items: center;
}
.communication h2 {
  margin: 0;
  font-size: 15px;
}
.communication .record-link {
  margin-left: auto;
  font-size: 13px;
}
.communication-panes {
  display: flex;
  height: min(620px, 66vh);
  overflow: hidden;
  border: 1px solid var(--line);
  border-radius: 8px;
}
</style>
