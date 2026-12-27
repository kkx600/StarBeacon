<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref, shallowRef } from 'vue';
import { Checkbox, Input, Modal, Select } from 'ant-design-vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import { defaultPageSize } from '@starbeacon/shared/pagination.ts';
import { readSensorDirectory } from '@starbeacon/shared/sensors.ts';
import { formatTime, type Sensor } from '@starbeacon/shared/types.ts';
import { session } from '../../session';
import { validMeteringDomain, type MeteringDomain } from '../applications/applicationMetrics';

const message = useFeedback();
const domains = shallowRef<MeteringDomain[]>([]),
  sensors = shallowRef<Sensor[]>([]);
const pending = ref(false),
  busy = ref(false),
  error = ref('');
const page = ref(1),
  pageSize = ref(defaultPageSize);
const open = ref(false),
  editing = shallowRef<MeteringDomain>();
const name = ref(''),
  sensor = ref(''),
  iface = ref(''),
  enabled = ref(true);
const sensorOptions = computed(() =>
  sensors.value.filter(row => row.active).map(row => ({ value: row.id, label: row.name + ' · ' + row.id })),
);
const disabled = computed(
  () =>
    !name.value.trim() || (enabled.value && (!sensor.value || !/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}$/.test(iface.value))),
);
const columns = [
  { title: '计量域', dataIndex: 'network_domain', width: 160, ellipsis: true },
  { title: '探针编号', key: 'sensor', width: 150, className: 'technical', ellipsis: true },
  { title: '主观测接口', key: 'interface', width: 105 },
  { title: '修订', dataIndex: 'revision', width: 54 },
  { title: '生效时间', key: 'effective', width: 157 },
  { title: '操作', key: 'action', width: 58, fixed: 'right' as const },
];
const read = new AbortController();
let mutation: AbortController | undefined;
onMounted(refresh);
onScopeDispose(() => {
  read.abort();
  mutation?.abort();
});
async function refresh() {
  if (pending.value || read.signal.aborted) return;
  pending.value = true;
  error.value = '';
  try {
    const [result, directory] = await Promise.all([
      session.api.request<{ items: unknown }>('/traffic/metering-domains', { signal: read.signal }),
      readSensorDirectory(session.api, read.signal),
    ]);
    if (read.signal.aborted) return;
    if (!Array.isArray(result.items) || !result.items.every(validMeteringDomain))
      throw new Error('计量域列表未能完整返回。');
    domains.value = result.items;
    sensors.value = directory;
    page.value = Math.min(page.value, Math.max(1, Math.ceil(domains.value.length / pageSize.value)));
  } catch (cause) {
    if (!read.signal.aborted) error.value = cause instanceof Error ? cause.message : '无法读取计量域。';
  } finally {
    pending.value = false;
  }
}
function edit(row?: MeteringDomain) {
  editing.value = row;
  name.value = row?.network_domain ?? '';
  sensor.value = row?.sensor_id ?? '';
  iface.value = row?.interface ?? '';
  enabled.value = row === undefined || row.sensor_id !== '';
  open.value = true;
}
async function save() {
  if (busy.value || disabled.value) return;
  const active = new AbortController();
  mutation = active;
  busy.value = true;
  try {
    const result = await session.api.request<unknown>('/traffic/metering-domains', {
      method: 'POST',
      signal: active.signal,
      body: {
        network_domain: name.value.trim(),
        sensor_id: enabled.value ? sensor.value : '',
        interface: enabled.value ? iface.value : '',
        expected_revision: editing.value?.revision ?? 0,
      },
    });
    if (active.signal.aborted) return;
    if (!validMeteringDomain(result)) throw new Error('保存结果未能完整返回，请刷新核对。');
    domains.value = [...domains.value.filter(row => row.network_domain !== result.network_domain), result].sort(
      (a, b) => a.network_domain.localeCompare(b.network_domain, 'zh-CN'),
    );
    open.value = false;
  } catch (cause) {
    if (!active.signal.aborted) message.error(cause instanceof Error ? cause.message : '计量域保存失败。');
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <section class="panel table-panel">
    <div class="table-toolbar">
      <h2>计量域</h2>
      <div class="filter-actions">
        <a-button :loading="pending" @click="refresh">刷新</a-button>
        <a-button type="primary" :disabled="pending" @click="edit()">新增计量域</a-button>
      </div>
    </div>
    <p class="muted metering-note">同一网段只选一个主观测点。切换在下一个五秒窗口生效。</p>
    <a-alert v-if="error && domains.length" class="section-gap" type="warning" show-icon :message="error" />
    <StatePanel
      :loading="pending && !domains.length"
      :error="domains.length ? '' : error"
      :empty="!domains.length"
      description="暂无计量域。"
      @retry="refresh"
    >
      <ListTable
        :columns="columns"
        :scroll="{ x: 644 }"
        row-key="network_domain"
        :data-source="domains.slice((page - 1) * pageSize, page * pageSize)"
      >
        <template #bodyCell="{ column, record }">
          <template v-if="column.key === 'sensor'">{{ record.sensor_id || '停用' }}</template>
          <template v-else-if="column.key === 'interface'">{{ record.interface || '—' }}</template>
          <template v-else-if="column.key === 'effective'">{{ formatTime(record.effective_at) }}</template>
          <a-button v-else-if="column.key === 'action'" type="link" size="small" @click="edit(record)">编辑</a-button>
        </template>
      </ListTable>
      <ListPager v-model:page="page" v-model:page-size="pageSize" :total="domains.length" />
    </StatePanel>
  </section>
  <Modal
    :open="open"
    :title="editing ? '编辑计量域' : '新增计量域'"
    ok-text="保存"
    cancel-text="取消"
    :ok-button-props="{ disabled }"
    :confirm-loading="busy"
    :mask-closable="!busy"
    @ok="save"
    @cancel="!busy && (open = false)"
  >
    <div class="metering-form">
      <label for="metering-name" class="required">计量域名称</label>
      <Input
        id="metering-name"
        v-model:value="name"
        :maxlength="128"
        :disabled="!!editing || busy"
        placeholder="与资产网域名称一致"
      />
      <Checkbox v-if="editing" v-model:checked="enabled" :disabled="busy">启用主观测点</Checkbox>
      <label for="metering-sensor" class="required">主探针</label>
      <Select
        id="metering-sensor"
        v-model:value="sensor"
        :disabled="!enabled || busy"
        :options="sensorOptions"
        show-search
        option-filter-prop="label"
      />
      <label for="metering-interface" class="required">主观测接口</label>
      <Input
        id="metering-interface"
        v-model:value="iface"
        :disabled="!enabled || busy"
        :maxlength="15"
        placeholder="例如 eth0"
      />
    </div>
  </Modal>
</template>

<style scoped>
@media (min-width: 1024px) {
  :global(body:has(.metering-note)),
  :global(.app-shell:has(.metering-note)) {
    min-width: 0;
  }
}

.metering-note {
  margin: 0 var(--panel-inset) var(--related-gap);
}
.metering-form {
  display: grid;
  gap: var(--field-gap);
}
</style>
