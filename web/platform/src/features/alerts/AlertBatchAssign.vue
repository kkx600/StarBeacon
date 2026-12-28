<script setup lang="ts">
import { computed, ref, shallowRef, watch } from 'vue';
import { Modal as AModal, Select as ASelect } from 'ant-design-vue';
import { ApiError } from '@starbeacon/shared/api.ts';
import type { Alert } from '@starbeacon/shared/types.ts';
import { session } from '../../session';
import type { IncidentAssignee } from '../incidents/incident';
import { validAssessment } from './assessment';

const props = defineProps<{ items: Alert[] }>();
const emit = defineEmits<{ close: []; assigned: [] }>();
const owners = shallowRef<IncidentAssignee[]>([]),
  owner = ref(''),
  pending = ref(true),
  busy = ref(false),
  error = ref('');
const request = shallowRef<{ key: string; owner_id: string }>();
const options = computed(() => owners.value.map(item => ({ value: item.id, label: item.name })));
watch(
  () => props.items,
  async (_, __, onCleanup) => {
    const controller = new AbortController();
    onCleanup(() => controller.abort());
    try {
      const page = await session.api.request<{ items: IncidentAssignee[] }>('/incidents/assignees', {
        signal: controller.signal,
      });
      if (!controller.signal.aborted) owners.value = page.items;
    } catch (e) {
      if (!controller.signal.aborted) error.value = e instanceof Error ? e.message : '责任人读取失败';
    } finally {
      if (!controller.signal.aborted) pending.value = false;
    }
  },
  { immediate: true },
);
async function assign() {
  if (!owner.value || busy.value) return;
  request.value ??= { key: crypto.randomUUID(), owner_id: owner.value };
  const attempt = request.value;
  const items = props.items.map(row => ({
    event_id: row.event_id,
    raw_sha256: row.raw_sha256,
    expected_revision: row.workflow!.revision,
  }));
  busy.value = true;
  error.value = '';
  try {
    const result = await session.api.request<{ items: unknown[] }>('/alerts/assign', {
      method: 'POST',
      body: { owner_id: attempt.owner_id, items },
      headers: { 'Idempotency-Key': attempt.key },
    });
    if (
      !Array.isArray(result.items) ||
      result.items.length !== items.length ||
      !result.items.every(
        (record, i) =>
          validAssessment(record) &&
          record.basis === 'assignment' &&
          record.owner_id === attempt.owner_id &&
          record.event_id === items[i]!.event_id &&
          record.raw_sha256 === items[i]!.raw_sha256 &&
          record.revision === items[i]!.expected_revision + 1,
      )
    )
      throw new Error('分派回执不完整，请核对原提交。');
    request.value = undefined;
    emit('assigned');
  } catch (e) {
    error.value = e instanceof Error ? e.message : '分派结果尚未确认';
    if (e instanceof ApiError && e.status >= 400 && e.status < 500 && e.status !== 408) request.value = undefined;
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <a-modal
    :open="true"
    title="批量分派"
    :footer="null"
    :width="520"
    :closable="!busy && !request"
    :mask-closable="false"
    :keyboard="!busy && !request"
    @cancel="emit('close')"
  >
    <p>将当前选中的 {{ items.length }} 条告警分派给同一责任人。</p>
    <a-alert v-if="error" type="error" show-icon :message="error" class="section-gap" />
    <a-form layout="vertical" @finish="assign">
      <a-form-item label="责任人" html-for="alert-assignee" required>
        <a-select
          id="alert-assignee"
          :value="owner || undefined"
          @update:value="value => (owner = String(value ?? ''))"
          show-search
          option-filter-prop="label"
          :disabled="pending || busy || !!request"
          :loading="pending"
          :options="options"
          placeholder="请选择责任人"
        />
      </a-form-item>
      <div class="dialog-actions">
        <a-button :disabled="busy || !!request" @click="emit('close')">取消</a-button>
        <a-button type="primary" html-type="submit" :disabled="!owner || pending" :loading="busy">{{
          request ? '核对原提交' : '分派'
        }}</a-button>
      </div>
    </a-form>
  </a-modal>
</template>
