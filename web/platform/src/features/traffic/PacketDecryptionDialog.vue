<script setup lang="ts">
import { onScopeDispose, ref, shallowRef } from 'vue';
import { Modal as AModal } from 'ant-design-vue';
import type { ApiClient } from '@starbeacon/shared/api.ts';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import { tablePagination } from '@starbeacon/shared/pagination.ts';
import { formatTime } from '@starbeacon/shared/types.ts';

interface Finding {
  ordinal: number;
  protocol: 'http' | 'http2' | 'http3';
}
interface Result {
  engine_version: string;
  observed_at: string;
  source_sha256: string;
  findings: Finding[];
}
const props = defineProps<{ api: ApiClient; sourceKind: 'archive' | 'sample'; sourceId: string }>();
const emit = defineEmits<{ close: [] }>();
const caseID = ref(''),
  reference = ref(''),
  pending = ref(false),
  error = ref(''),
  result = shallowRef<Result>();
const controller = new AbortController();
onScopeDispose(() => controller.abort());
const columns = [
  { title: '原包序号', dataIndex: 'ordinal', width: 150, className: 'technical' },
  { title: '识别到的应用协议', dataIndex: 'protocol' },
];
const protocols = { http: 'HTTP', http2: 'HTTP/2', http3: 'HTTP/3' };
const rowKey = (row: Finding) => `${row.ordinal}/${row.protocol}`;

async function verify() {
  if (pending.value || !caseID.value.trim() || !reference.value.trim()) return;
  pending.value = true;
  error.value = '';
  result.value = undefined;
  try {
    const source = props.sourceKind === 'archive' ? { archive_id: props.sourceId } : { sample_id: props.sourceId };
    const report = await props.api.request<Result>('/packet-analysis/decryption/verify', {
      method: 'POST',
      body: { ...source, case_id: caseID.value.trim(), key_reference: reference.value.trim() },
      signal: controller.signal,
    });
    if (!controller.signal.aborted) result.value = report;
  } catch (cause) {
    if (!controller.signal.aborted) error.value = cause instanceof Error ? cause.message : '授权解密核验失败';
  } finally {
    if (!controller.signal.aborted) pending.value = false;
  }
}
</script>

<template>
  <a-modal title="授权解密核验" :open="true" :width="680" :footer="null" :mask-closable="false" @cancel="emit('close')">
    <p class="page-description">
      核验 {{ sourceKind === 'archive' ? '原包归档' : '样本' }} <span class="technical">{{ sourceId }}</span>，上限 16
      MiB。填写案件及已登记的短期授权引用。
    </p>
    <a-form layout="vertical" :model="{ caseID, reference }" @finish="verify">
      <a-form-item label="案件编号" required
        ><a-input v-model:value="caseID" :maxlength="64" :disabled="pending" aria-label="案件编号"
      /></a-form-item>
      <a-form-item label="密钥引用" required
        ><a-input
          v-model:value="reference"
          :maxlength="64"
          :disabled="pending"
          autocomplete="off"
          aria-label="密钥引用"
      /></a-form-item>
      <a-button type="primary" html-type="submit" :loading="pending" :disabled="!caseID.trim() || !reference.trim()"
        >开始核验</a-button
      >
    </a-form>
    <a-alert v-if="error" type="error" :message="error" show-icon class="section-gap" />
    <template v-if="result">
      <p class="page-description section-gap">
        TShark {{ result.engine_version }} · {{ formatTime(result.observed_at) }}
      </p>
      <a-alert v-if="!result.findings.length" type="info" message="本次未观察到因授权材料新增的应用协议" show-icon />
      <ListTable
        v-else
        :columns="columns"
        :data-source="result.findings"
        :row-key="rowKey"
        :pagination="tablePagination()"
      >
        <template #bodyCell="{ column, record }">
          <span v-if="column.dataIndex === 'protocol'">{{ protocols[record.protocol as keyof typeof protocols] }}</span>
        </template>
      </ListTable>
    </template>
  </a-modal>
</template>
