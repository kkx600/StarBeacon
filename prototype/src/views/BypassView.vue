<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { tablePagination } from '../../../web/packages/shared/src/pagination';
import { statusTerms, type StatusTerm } from '../../../web/packages/shared/src/terms';
import type { PageSpec, PreviewState } from '../models';
import PageHeader from '../../../web/packages/shared/src/components/PageHeader.vue';
import ListTable from '../../../web/packages/shared/src/components/ListTable.vue';
import StatusTag from '../../../web/packages/shared/src/components/StatusTag.vue';
import StatePanel from '../../../web/packages/shared/src/components/StatePanel.vue';
import { helpEntries } from '../composables/pageHelp';
import {
  blockingChannels,
  blockingChannelOptions,
  blockingSettings,
  type BlockingChannel,
} from '../composables/connectionBlocking';

const props = defineProps<{ page: PageSpec; state: PreviewState }>();
const emit = defineEmits<{ state: [value: PreviewState] }>();

interface BlockingRecord {
  id: string;
  channel: BlockingChannel;
  time: string;
  session: string;
  receipt: StatusTerm;
  receiptNote: string;
  effect: StatusTerm;
  observation: string;
  followUp: string;
  policy: string;
  alert: string;
}

const records: BlockingRecord[] = [
  {
    id: 'BLK-004',
    channel: 'gateway',
    time: '11-29 10:08:42',
    session: '外部访问 → 业务应用',
    receipt: '已验证',
    receiptNote: '设备回读确认限时条目有效；租约至 10:23。',
    effect: '已生效',
    observation: '独立出侧观察显示，此连接在观察窗内无后续流量。',
    followUp: '按示例策略通知值班组。',
    policy: 'BP-001',
    alert: 'ALT-038',
  },
  {
    id: 'BLK-003',
    channel: 'bypass',
    time: '11-29 10:06:15',
    session: '办公应用 → 外部服务',
    receipt: '已完成',
    receiptNote: '执行网关回读到有效限时条目。',
    effect: '结果未知',
    observation: '观察采样不完整，无法确认连接是否中止。',
    followUp: '已通知值班组复核，后续动作未执行。',
    policy: 'BP-002',
    alert: 'ALT-036',
  },
  {
    id: 'BLK-002',
    channel: 'gateway',
    time: '11-29 09:52:03',
    session: '外部访问 → 管理网络',
    receipt: '未执行',
    receiptNote: '连接涉及保护名单中的对象，未授权执行。',
    effect: '未执行',
    observation: '未安排效果观察。',
    followUp: '已记录保护名单核对结果。',
    policy: 'BP-001',
    alert: 'ALT-029',
  },
  {
    id: 'BLK-001',
    channel: 'bypass',
    time: '11-29 09:41:09',
    session: '外部访问 → 办公应用',
    receipt: '已完成',
    receiptNote: '执行网关回读到有效限时条目。',
    effect: '失败',
    observation: '观察窗内仍有该连接的流量。',
    followUp: '已通知值班组；后续动作待人工确认。',
    policy: 'BP-002',
    alert: 'ALT-024',
  },
];

const columns = [
  { title: '编号', dataIndex: 'id', key: 'id', width: 86 },
  { title: '通道', key: 'channel', width: 126 },
  { title: '连接', dataIndex: 'session', key: 'session', ellipsis: true },
  { title: '执行回执', key: 'receipt', width: 86 },
  { title: '观察结果', key: 'effect', width: 94 },
  { title: '记录时间', dataIndex: 'time', key: 'time', width: 119 },
  { title: '操作', key: 'action', width: 60, fixed: 'right' as const },
];

const channel = ref<'all' | BlockingChannel>('all');
const available = computed(() => (props.state === 'empty' ? [] : records));
const visible = computed(() =>
  channel.value === 'all' ? available.value : available.value.filter(row => row.channel === channel.value),
);
const summary = computed(() =>
  blockingChannelOptions.map(option => {
    const rows = available.value.filter(row => row.channel === option.value);
    return {
      ...option,
      status: blockingSettings.enabled ? ('启用' as const) : ('停用' as const),
      total: rows.length,
      effective: rows.filter(row => row.effect === '已生效').length,
      attention: rows.filter(row => row.effect === '结果未知' || row.effect === '失败').length,
    };
  }),
);
const selected = ref<BlockingRecord>();
const settingsLink = { path: '/page/system-settings', query: { section: 'bypass' } };
watch(
  () => props.state,
  state => {
    selected.value = state === 'detail' || state === 'action' ? records[1] : undefined;
  },
  { immediate: true },
);
function close() {
  selected.value = undefined;
  if (props.state === 'detail' || props.state === 'action') emit('state', 'data');
}
</script>

<template>
  <PageHeader
    :help-entries="helpEntries"
    :title="page.title"
    :description="page.description"
    notice="执行回执和流量观察各自记录。通道状态显示当前设置，以下为合成历史记录。"
  >
    <router-link :to="settingsLink"><a-button>连接阻断设置</a-button></router-link>
  </PageHeader>

  <StatePanel
    v-if="state === 'loading' || state === 'error'"
    :loading="state === 'loading'"
    :error="state === 'error'"
    @retry="emit('state', 'data')"
  />
  <template v-else>
    <section class="panel channels" aria-label="通道概况">
      <div v-for="item in summary" :key="item.value" class="channel-summary">
        <div class="channel-name">
          <h2>{{ item.label }}</h2>
          <StatusTag :value="item.status" :tone="statusTerms[item.status]" />
        </div>
        <dl class="channel-counts">
          <div>
            <dt>阻断记录</dt>
            <dd>{{ item.total }}</dd>
          </div>
          <div>
            <dt>已生效</dt>
            <dd>{{ item.effective }}</dd>
          </div>
          <div>
            <dt>待复核</dt>
            <dd>{{ item.attention }}</dd>
          </div>
        </dl>
      </div>
    </section>

    <section class="panel table-panel">
      <header class="panel-heading">
        <h2>阻断记录</h2>
        <a-radio-group v-model:value="channel" aria-label="筛选通道">
          <a-radio-button value="all">全部通道</a-radio-button>
          <a-radio-button v-for="item in blockingChannelOptions" :key="item.value" :value="item.value">
            {{ item.label }}
          </a-radio-button>
        </a-radio-group>
      </header>
      <ListTable v-if="visible.length" :columns="columns" :data-source="visible" :pagination="tablePagination()">
        <template #bodyCell="{ column, record, text }">
          <span v-if="column.key === 'id' || column.key === 'time'" class="tabular">{{ text }}</span>
          <template v-else-if="column.key === 'channel'">{{ blockingChannels[record.channel].label }}</template>
          <StatusTag v-else-if="column.key === 'receipt'" :value="record.receipt" :tone="statusTerms[record.receipt]" />
          <StatusTag v-else-if="column.key === 'effect'" :value="record.effect" :tone="statusTerms[record.effect]" />
          <a-button v-else-if="column.key === 'action'" type="link" size="small" @click="selected = record">
            详情
          </a-button>
        </template>
      </ListTable>
      <StatePanel v-else empty title="暂无阻断记录" description="当前通道没有可查看的合成记录。" />
    </section>
  </template>

  <a-modal :open="!!selected" title="连接阻断详情" :width="610" :footer="null" @cancel="close">
    <div v-if="selected" class="record-detail">
      <p class="muted">{{ selected.id }} · {{ blockingChannels[selected.channel].label }} · {{ selected.time }}</p>
      <p>{{ selected.session }} · 告警 {{ selected.alert }} · 策略 {{ selected.policy }}</p>
      <p v-if="selected.channel === 'bypass'">观测采集器 办公镜像 01 · 执行网关 办公网关 01</p>
      <section>
        <h3>执行回执 <StatusTag :value="selected.receipt" :tone="statusTerms[selected.receipt]" /></h3>
        <p>{{ selected.receiptNote }}</p>
      </section>
      <section>
        <h3>流量观察 <StatusTag :value="selected.effect" :tone="statusTerms[selected.effect]" /></h3>
        <p>{{ selected.observation }}</p>
      </section>
      <section>
        <h3>后续处理</h3>
        <p>{{ selected.followUp }}</p>
      </section>
    </div>
  </a-modal>
</template>

<style scoped>
.channels {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  margin-bottom: var(--section-gap);
}
.channel-summary {
  padding: var(--panel-inset);
}
.channel-summary + .channel-summary {
  border-inline-start: 1px solid var(--line);
}
.channel-name,
.record-detail h3 {
  display: flex;
  align-items: center;
  gap: var(--related-gap);
}
.channel-name h2 {
  margin: 0;
  font-size: 15px;
}
.channel-counts {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: var(--field-gap);
  margin: var(--related-gap) 0 0;
}
.channel-counts dt {
  color: var(--muted);
  font-size: 12px;
}
.channel-counts dd {
  margin: 2px 0 0;
  font-size: 22px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}
.record-detail section {
  border-top: 1px solid var(--line);
  padding-top: var(--related-gap);
  margin-top: var(--related-gap);
}
.record-detail p {
  margin: 0;
}
.record-detail > p + p {
  margin-top: var(--related-gap);
}
.record-detail h3 {
  font-size: 14px;
  margin-bottom: 4px;
}
</style>
