<script setup lang="ts">
import { shallowRef, watch, computed, onScopeDispose } from 'vue';
import {
  Modal as AModal,
  Descriptions as ADescriptions,
  Select as ASelect,
  Popconfirm as APopconfirm,
} from 'ant-design-vue';
import { formatTime } from '@starbeacon/shared/types.ts';
import { session } from '../../session';
import { assetPhase, details, inventoryNames, type InventoryRecord } from './inventory';
import HostIsolationDialog from './HostIsolationDialog.vue';
import AssetConflicts from './AssetConflicts.vue';
const ADescriptionsItem = ADescriptions.Item;
const props = defineProps<{ record: InventoryRecord | null }>();
const emit = defineEmits<{ close: []; changed: [record: InventoryRecord] }>();
const records = shallowRef<InventoryRecord[]>([]),
  selectedRevision = shallowRef<number | undefined>(),
  pending = shallowRef(false),
  error = shallowRef(''),
  tick = shallowRef(0),
  isolating = shallowRef(false),
  conflicts = shallowRef(false),
  changing = shallowRef(false),
  changeError = shallowRef('');
let changeRequest: AbortController | undefined;
const selected = computed(
  () => records.value.find(record => record.revision === selectedRevision.value) ?? props.record,
);
const canIsolate = computed(
  () =>
    session.current.value?.role === 'admin' &&
    props.record?.kind === 'assets' &&
    selected.value?.revision === props.record.revision &&
    props.record.data.active &&
    props.record.data.edr &&
    !props.record.data.edr.protected &&
    props.record.data.criticality !== 'critical',
);
const editableAsset = computed(() =>
  session.current.value?.role === 'admin' &&
  props.record?.kind === 'assets' &&
  selected.value?.revision === props.record.revision
    ? props.record
    : undefined,
);
const phase = computed(() => editableAsset.value && assetPhase(editableAsset.value.data));
async function changePhase(action: 'maintain' | 'retire' | 'restore') {
  const record = editableAsset.value;
  if (!record || changing.value) return;
  const controller = new AbortController();
  changeRequest = controller;
  changing.value = true;
  changeError.value = '';
  try {
    const next = await session.api.request<InventoryRecord>(`/inventory/assets/${record.id}/lifecycle`, {
      method: 'POST',
      body: { action, expected_revision: record.revision },
      signal: controller.signal,
    });
    if (!controller.signal.aborted && props.record?.id === record.id) emit('changed', next);
  } catch (cause) {
    if (!controller.signal.aborted) changeError.value = cause instanceof Error ? cause.message : '资产状态更新失败';
  } finally {
    if (changeRequest === controller) changing.value = false;
  }
}
onScopeDispose(() => changeRequest?.abort());
watch(
  () => props.record?.id,
  () => {
    changeRequest?.abort();
    changing.value = false;
    conflicts.value = false;
    changeError.value = '';
  },
);
watch(
  () => ({ id: props.record?.id, kind: props.record?.kind, revision: props.record?.revision, tick: tick.value }),
  async (value, _old, onCleanup) => {
    records.value = [];
    isolating.value = false;
    selectedRevision.value = props.record?.revision;
    error.value = '';
    pending.value = false;
    if (!value.id || !value.kind) return;
    const controller = new AbortController();
    onCleanup(() => controller.abort());
    pending.value = true;
    try {
      const result = await session.api.request<{ items: InventoryRecord[] }>(
        `/inventory/${value.kind}/${value.id}/history`,
        { signal: controller.signal },
      );
      if (!controller.signal.aborted) records.value = result.items;
    } catch (e) {
      if (!controller.signal.aborted) error.value = e instanceof Error ? e.message : '历史修订读取失败';
    } finally {
      if (!controller.signal.aborted) pending.value = false;
    }
  },
  { immediate: true },
);
</script>
<template>
  <a-modal
    :title="record ? `${inventoryNames[record.kind]}详情` : '对象详情'"
    :open="record !== null && !isolating && !conflicts"
    :width="760"
    :footer="null"
    @cancel="emit('close')"
  >
    <div v-if="record && selected" class="detail-content">
      <a-alert v-if="error" type="error" :message="error" show-icon class="section-gap"
        ><template #action><a-button size="small" @click="tick++">重试</a-button></template></a-alert
      >
      <a-alert v-if="changeError" type="error" :message="changeError" show-icon class="section-gap" />
      <div
        v-if="record.kind === 'assets' && !session.current.value?.access?.asset_group_id"
        class="filter-actions section-gap"
      >
        <a-button @click="conflicts = true">地址冲突</a-button>
        <a-button v-if="phase === 'in_use'" :loading="changing" @click="changePhase('maintain')">维护</a-button>
        <a-button
          v-if="phase === 'maintenance' || phase === 'retired'"
          :loading="changing"
          @click="changePhase('restore')"
          >恢复</a-button
        >
        <a-popconfirm
          v-if="phase === 'in_use' || phase === 'maintenance'"
          title="确认将资产退役？"
          ok-text="退役"
          cancel-text="取消"
          @confirm="changePhase('retire')"
        >
          <a-button danger :loading="changing">退役</a-button>
        </a-popconfirm>
        <a-button v-if="canIsolate" danger @click="isolating = true">隔离主机</a-button>
      </div>
      <div class="revision-picker">
        <label for="inventory-revision">历史修订</label
        ><a-select
          id="inventory-revision"
          v-model:value="selectedRevision"
          :loading="pending"
          :options="
            (records.length ? records : [record]).map(row => ({
              value: row.revision,
              label: `修订 ${row.revision} · ${formatTime(row.updated_at)}`,
            }))
          "
        />
      </div>
      <p class="page-description section-gap">
        历史快照默认保留 180 天，每次最多读取 100 个修订；当前有效配置持续保留。
      </p>
      <a-descriptions bordered :column="1" size="small"
        ><a-descriptions-item v-for="field in details(selected)" :key="field.label" :label="field.label"
          ><span class="inventory-value">{{ field.value }}</span></a-descriptions-item
        ><a-descriptions-item label="生效时间">{{ formatTime(selected.updated_at) }}</a-descriptions-item
        ><a-descriptions-item v-if="selected.valid_until" label="结束时间">{{
          formatTime(selected.valid_until)
        }}</a-descriptions-item
        ><a-descriptions-item label="对象标识"
          ><span class="technical">{{ record.id }}</span></a-descriptions-item
        ></a-descriptions
      >
    </div>
  </a-modal>
  <AssetConflicts v-if="conflicts && record" :asset="record" @close="conflicts = false" />
  <HostIsolationDialog
    v-if="isolating && record?.data.edr"
    :record="record"
    :binding="record.data.edr"
    @close="isolating = false"
  />
</template>
<style scoped>
.revision-picker {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr);
  align-items: center;
  gap: var(--field-gap);
  margin-bottom: var(--related-gap);
}
.inventory-value {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
</style>
