<script setup lang="ts">
import { computed, onScopeDispose, reactive, shallowRef, watch } from 'vue';
import { Modal as AModal, Select as ASelect } from 'ant-design-vue';
import { readSensorDirectory } from '@starbeacon/shared/sensors.ts';
import type { Sensor } from '@starbeacon/shared/types.ts';
import {
  readDiscovery,
  type DiscoveryQuery,
  type DiscoveryResult,
  type DiscoveryAddress,
} from '@starbeacon/shared/discovery.ts';
import DiscoveryPanel from '@starbeacon/shared/components/DiscoveryPanel.vue';
import ListFilters from '@starbeacon/shared/components/ListFilters.vue';
import TimeRangeField from '@starbeacon/shared/components/TimeRangeField.vue';
import { session } from '../../session';
import type { InventoryRecord, InventoryPage } from './inventory';

const networks = shallowRef<InventoryRecord[]>([]),
  sensors = shallowRef<Sensor[]>([]),
  directoryPending = shallowRef(false),
  directoryError = shallowRef('');
const result = shallowRef<DiscoveryResult | null>(null),
  pending = shallowRef(false),
  error = shallowRef(''),
  attempted = shallowRef(false);
const localTime = (date: Date) =>
  new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 19);
const form = reactive({
  network: '',
  sensor: '',
  prefix: '',
  start: localTime(new Date(Date.now() - 3600000)),
  end: localTime(new Date()),
});
const claim = shallowRef<{ row: DiscoveryAddress; result: DiscoveryResult } | null>(null),
  saving = shallowRef(false),
  saveError = shallowRef(''),
  saved = shallowRef('');
const claimForm = reactive({ name: '' });
let directoryController: AbortController | undefined,
  queryController: AbortController | undefined,
  saveController: AbortController | undefined;
const network = computed(() => networks.value.find(row => row.id === form.network));
const sensor = computed(() => sensors.value.find(row => row.id === form.sensor));
const networkOptions = computed(() =>
  networks.value.map(row => ({
    value: row.id,
    label: `${row.data.name} · ${row.data.prefix} · ${row.data.network_domain}`,
  })),
);
const sensorOptions = computed(() => sensors.value.map(row => ({ value: row.id, label: `${row.name} · ${row.id}` })));
watch(
  () => form.network,
  () => {
    form.prefix = network.value?.data.prefix ?? '';
  },
  { flush: 'sync' },
);
function invalidate() {
  queryController?.abort();
  pending.value = false;
  result.value = null;
  error.value = '';
  attempted.value = false;
}
watch(form, invalidate, { flush: 'sync' });
async function loadDirectory() {
  directoryController?.abort();
  invalidate();
  networks.value = [];
  sensors.value = [];
  directoryPending.value = true;
  directoryError.value = '';
  const controller = new AbortController();
  directoryController = controller;
  const timer = setTimeout(() => controller.abort('timeout'), 12000);
  try {
    const networkRequest = async () => {
      const rows: InventoryRecord[] = [],
        seen = new Set<string>();
      let cursor = '';
      for (let round = 0; round < 101; round++) {
        const page = await session.api.request<InventoryPage>(
          '/inventory/networks?' + new URLSearchParams({ limit: '100', cursor }),
          { signal: controller.signal },
        );
        if (controller.signal.aborted) throw new DOMException('目录读取已取消', 'AbortError');
        if (
          !Array.isArray(page.items) ||
          page.items.length > 100 ||
          typeof page.next_cursor !== 'string' ||
          (page.next_cursor &&
            (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(page.next_cursor) ||
              page.items.at(-1)?.id !== page.next_cursor ||
              page.next_cursor <= cursor))
        )
          throw new Error('网段目录分页不完整，请刷新后重试。');
        for (const row of page.items) {
          if (
            !row ||
            row.kind !== 'networks' ||
            !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(row.id) ||
            seen.has(row.id) ||
            !Number.isSafeInteger(row.revision) ||
            row.revision < 1 ||
            !row.data ||
            typeof row.data.active !== 'boolean' ||
            typeof row.data.name !== 'string' ||
            !row.data.name ||
            typeof row.data.prefix !== 'string' ||
            !row.data.prefix ||
            typeof row.data.network_domain !== 'string' ||
            !row.data.network_domain
          )
            throw new Error('网段目录内容不完整，请核对配置。');
          seen.add(row.id);
          rows.push(row);
        }
        if (rows.length > 10000) throw new Error('网段超过单次目录读取上限，请缩小管理范围。');
        if (!page.next_cursor) return rows;
        cursor = page.next_cursor;
      }
      throw new Error('网段目录分页未结束，请刷新后重试。');
    };
    const [nets, probes] = await Promise.all([networkRequest(), readSensorDirectory(session.api, controller.signal)]);
    if (!controller.signal.aborted) {
      networks.value = nets.filter(row => row.data.active);
      sensors.value = probes;
      form.network = '';
      form.sensor = '';
      form.prefix = '';
    }
  } catch (e) {
    if (directoryController === controller)
      directoryError.value =
        controller.signal.reason === 'timeout'
          ? '探针或网段目录读取超时，请重试。'
          : e instanceof Error
            ? e.message
            : '目录读取失败。';
    if (!controller.signal.aborted) controller.abort();
  } finally {
    clearTimeout(timer);
    if (directoryController === controller) directoryPending.value = false;
  }
}
async function discover() {
  if (pending.value || directoryPending.value) return;
  result.value = null;
  error.value = '';
  attempted.value = true;
  const selectedNetwork = network.value,
    selectedSensor = sensor.value,
    start = new Date(form.start),
    end = new Date(form.end);
  if (
    !selectedNetwork ||
    !selectedSensor ||
    !form.prefix ||
    !Number.isFinite(start.getTime()) ||
    !Number.isFinite(end.getTime()) ||
    end.getTime() <= start.getTime() ||
    end.getTime() - start.getTime() > 86400000
  ) {
    error.value = '请选择探针、使用中的网段和有效前缀，时间窗口须大于 0 且不超过 24 小时。';
    return;
  }
  const query: DiscoveryQuery = {
    network_id: selectedNetwork.id,
    network_revision: selectedNetwork.revision,
    sensor_id: selectedSensor.id,
    registration_id: selectedSensor.registration_id,
    prefix: form.prefix.trim(),
    start: start.toISOString(),
    end: end.toISOString(),
  };
  const controller = new AbortController();
  queryController = controller;
  pending.value = true;
  const timer = setTimeout(() => controller.abort('timeout'), 12000);
  try {
    const response = await session.api.request<unknown>('/inventory/discovery', {
      method: 'POST',
      body: query,
      signal: controller.signal,
    });
    if (!controller.signal.aborted) result.value = readDiscovery(response, query);
  } catch (e) {
    if (!controller.signal.aborted || controller.signal.reason === 'timeout')
      error.value =
        controller.signal.reason === 'timeout'
          ? '发现查询超时，本次未交付结果。请缩小范围后重试。'
          : e instanceof Error
            ? e.message
            : '发现查询失败。';
  } finally {
    clearTimeout(timer);
    if (queryController === controller) pending.value = false;
  }
}
function cancel() {
  queryController?.abort();
  pending.value = false;
  error.value = '查询已取消，本次未交付结果。';
}
function register(row: DiscoveryAddress, observed: DiscoveryResult) {
  saved.value = '';
  saveError.value = '';
  claim.value = { row, result: observed };
  claimForm.name = '';
}
async function save() {
  const selected = claim.value;
  const name = claimForm.name.trim();
  if (saving.value || !selected || !name) return;
  saving.value = true;
  saveError.value = '';
  const controller = new AbortController();
  saveController = controller;
  const timer = setTimeout(() => controller.abort('timeout'), 12000);
  try {
    await session.api.request('/inventory/discovery/claim', {
      method: 'POST',
      body: {
        name,
        ip: selected.row.ip,
        query: selected.result.query,
        event_id: selected.row.last.event_id,
        raw_sha256: selected.row.last.raw_sha256,
      },
      signal: controller.signal,
    });
    if (!controller.signal.aborted) {
      saved.value = `资产“${name}”已认领，可在资产目录查看。`;
      claim.value = null;
    }
  } catch (e) {
    saveError.value =
      controller.signal.reason === 'timeout'
        ? '认领结果尚未确认，请先在资产目录核对。'
        : e instanceof Error
          ? e.message
          : '认领结果尚未确认，请先在资产目录核对。';
  } finally {
    clearTimeout(timer);
    saving.value = false;
  }
}
onScopeDispose(() => {
  directoryController?.abort();
  queryController?.abort();
  saveController?.abort();
});
void loadDirectory();
</script>
<template>
  <a-alert v-if="saved" type="success" show-icon :message="saved" class="section-gap" />
  <a-alert v-if="directoryError" type="error" show-icon :message="directoryError" class="section-gap"
    ><template #action
      ><a-button size="small" :loading="directoryPending" @click="loadDirectory">刷新目录</a-button></template
    ></a-alert
  >
  <a-form :model="form" layout="horizontal" @finish="discover">
    <ListFilters label="被动发现筛选" :columns="4">
      <a-form-item label="探针" html-for="discovery-sensor" required
        ><a-select
          id="discovery-sensor"
          aria-label="发现探针"
          :value="form.sensor || undefined"
          @update:value="value => (form.sensor = String(value ?? ''))"
          show-search
          option-filter-prop="label"
          :loading="directoryPending"
          :disabled="directoryPending || !!directoryError"
          placeholder="选择流量观测探针"
          :options="sensorOptions"
      /></a-form-item>
      <a-form-item label="网段" html-for="discovery-network" required
        ><a-select
          id="discovery-network"
          aria-label="发现网段"
          :value="form.network || undefined"
          @update:value="value => (form.network = String(value ?? ''))"
          show-search
          option-filter-prop="label"
          :loading="directoryPending"
          :disabled="directoryPending || !!directoryError"
          placeholder="选择使用中的网段"
          :options="networkOptions"
      /></a-form-item>
      <TimeRangeField
        id-prefix="discovery"
        v-model:start="form.start"
        v-model:end="form.end"
        required
        :max-hours="24"
        end-hint="结束时刻不包含在查询内，窗口最多 24 小时。"
      />
      <a-form-item label="查询前缀" html-for="discovery-prefix" required title="默认为所选网段，可缩小到其中的子网段。"
        ><a-input id="discovery-prefix" v-model:value="form.prefix" :maxlength="49" placeholder="192.0.2.0/24"
      /></a-form-item>
      <template #actions>
        <a-button type="primary" html-type="submit" :loading="pending" :disabled="directoryPending || !!directoryError"
          >开始发现</a-button
        ><a-button v-if="pending" @click="cancel">取消查询</a-button
        ><a-button :loading="directoryPending" :disabled="pending || saving" @click="loadDirectory">刷新目录</a-button>
      </template>
    </ListFilters>
  </a-form>
  <DiscoveryPanel
    :result="result"
    :pending="pending"
    :error="error"
    :attempted="attempted"
    can-register
    @retry="discover"
    @register="register"
  />
  <a-modal
    :open="!!claim"
    title="认领资产"
    :width="560"
    :footer="null"
    :closable="!saving"
    :mask-closable="!saving"
    @cancel="claim = null"
  >
    <a-form v-if="claim" :model="claimForm" layout="vertical" @finish="save">
      <p class="page-description">{{ claim.row.ip }} · {{ claim.result.scope.network_domain }}</p>
      <a-alert v-if="saveError" type="error" show-icon :message="saveError" class="section-gap" />
      <a-form-item label="资产名称" html-for="discovery-claim-name">
        <a-input id="discovery-claim-name" v-model:value="claimForm.name" :maxlength="128" :disabled="saving" />
      </a-form-item>
      <div class="dialog-actions">
        <a-button :disabled="saving" @click="claim = null">取消</a-button>
        <a-button type="primary" html-type="submit" :disabled="!claimForm.name.trim()" :loading="saving">认领</a-button>
      </div>
    </a-form>
  </a-modal>
</template>
