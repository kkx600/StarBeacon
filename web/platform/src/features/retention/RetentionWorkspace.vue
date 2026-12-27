<script setup lang="ts">
import RefreshControl from '@starbeacon/shared/components/RefreshControl.vue';
import { statusTerms } from '@starbeacon/shared/terms.ts';
import { useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import { computed, ref, watch } from 'vue';
import { Checkbox, InputNumber, Modal } from 'ant-design-vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { formatTime } from '@starbeacon/shared/types.ts';
import { scopeName, type RetentionPolicy } from './retention';
import { useRetention } from './useRetention';
const message = useFeedback();
const state = useRetention(),
  { data, pending, error, actionError, busy, checking, preview, unconfirmed } = state;
const selected = ref<RetentionPolicy | null>(null),
  days = ref<number>(),
  confirmed = ref(false),
  open = ref(false);
const rows = computed(
  () =>
    data.value?.items.map(policy => ({
      ...policy,
      ...data.value!.catalog.find(category => category.id === policy.category),
    })) ?? [],
);
const validDays = computed(() => Number.isInteger(days.value) && Number(days.value) >= 1 && Number(days.value) <= 3650);
const label = computed(() => data.value?.catalog.find(c => c.id === selected.value?.category)?.name ?? '留存策略');
const columns = [
  { title: '类别编号', dataIndex: 'category', width: 156, className: 'technical', ellipsis: true },
  { title: '数据类别', dataIndex: 'name', width: 160 },
  { title: '保留期', key: 'days', width: 110 },
  { title: '生效范围', key: 'scope', width: 160 },
  { title: '策略修订', dataIndex: 'revision', width: 100 },
  { title: '业务边界', dataIndex: 'boundary', width: 310, ellipsis: true },
  { title: '操作', key: 'action', width: 100, fixed: 'right' as const },
];
function choose(category: string) {
  const policy = data.value?.items.find(item => item.category === category);
  if (!policy) return;
  if (unconfirmed.value) {
    open.value = true;
    return;
  }
  state.invalidate();
  selected.value = policy;
  days.value = policy.days;
  confirmed.value = false;
  open.value = true;
}
function changed() {
  confirmed.value = false;
  state.invalidate();
}
watch(data, page => {
  if (!selected.value || busy.value || unconfirmed.value) return;
  const current = page?.items.find(p => p.category === selected.value!.category);
  if (current && current.revision !== selected.value.revision) {
    selected.value = current;
    changed();
  }
});
async function inspect() {
  if (selected.value && validDays.value)
    await state.inspect({
      category: selected.value.category,
      days: Number(days.value),
      expected_revision: selected.value.revision,
      apply_mode: 'future',
    });
}
async function publish() {
  const policy = await state.save();
  if (policy) {
    open.value = false;
    selected.value = null;
    confirmed.value = false;
    message.success('留存策略已发布');
  }
}
</script>
<template>
  <PageHeader
    title="数据留存"
    :description="`${data ? `默认保留 ${data.default_days} 天，` : ''}按数据类别设置未来对象的保留期并复核生效范围。`"
    notice="策略只适用于未来对象。已删除的数据无法恢复，现有对象维持原期限。活动配置和传输缓存使用独立生命周期。"
  >
    <a-button v-if="unconfirmed && !open" @click="open = true">确认原提交</a-button
    ><RefreshControl :loading="pending" @refresh="state.refresh" />
  </PageHeader>
  <a-alert v-if="actionError && !open" type="warning" :message="actionError" class="section-gap" />
  <section class="panel section-gap">
    <div class="panel-header">
      <h2>分类保留策略</h2>
      <span class="muted">{{ data ? data.items.length : '—' }} 类</span>
    </div>
    <StatePanel
      :loading="pending && !data"
      :error="error"
      :empty="!!data && !rows.length"
      description="暂无分类留存策略。"
      @retry="state.refresh"
      ><ListTable :data-source="rows" :columns="columns" row-key="category" :scroll="{ x: 1096 }"
        ><template #bodyCell="{ column, record }"
          ><template v-if="column.key === 'days'">{{ record.days }} 天</template
          ><StatusTag
            v-else-if="column.key === 'scope'"
            :value="scopeName(record.scope)"
            :tone="
              record.scope === 'pending_pipeline' || scopeName(record.scope) === '未提供' ? statusTerms.未提供 : 'info'
            "
          />
          <a-button
            v-else-if="column.key === 'action'"
            type="link"
            size="small"
            :disabled="busy || unconfirmed"
            @click="choose(record.category)"
            >配置</a-button
          ></template
        ></ListTable
      >
    </StatePanel>
  </section>
  <Modal
    :open="open"
    :title="label"
    :width="600"
    :footer="null"
    :closable="!busy"
    :keyboard="!busy"
    :mask-closable="false"
    @cancel="open = false"
    ><template v-if="selected"
      ><a-alert v-if="actionError" type="error" :message="actionError" class="section-gap" />
      <p class="muted">当前策略：{{ selected.days }} 天 · 修订 {{ selected.revision }}</p>
      <a-form layout="vertical"
        ><a-form-item label="未来对象保留期" required help="1–3650 天，0 不表示永久保留。"
          ><InputNumber
            v-model:value="days"
            aria-label="未来对象保留期"
            :min="1"
            :max="3650"
            :precision="0"
            :disabled="busy || unconfirmed"
            addon-after="天"
            class="retention-days"
            @change="changed" /></a-form-item></a-form
      ><a-button :loading="checking" :disabled="!validDays || busy || unconfirmed" @click="inspect"
        >计算影响预览</a-button
      >
      <section v-if="preview" class="retention-preview section-gap">
        <h3>影响预览</h3>
        <p>{{ preview.current_days }} 天 → {{ preview.candidate.days }} 天</p>
        <p>生效范围：{{ scopeName(preview.scope) }}</p>
        <p>{{ preview.boundary }}</p>
        <p>既有对象期限保持原值；不承诺立即释放存储空间。未来成本需要结合实测数据量核算。</p>
        <p class="muted">预览有效至 {{ formatTime(preview.expires_at) }}</p>
        <Checkbox v-model:checked="confirmed" :disabled="busy || unconfirmed"
          >已核对未来数据的保留期与生效范围</Checkbox
        >
      </section>
      <div class="dialog-actions">
        <a-button :disabled="busy" @click="open = false">关闭</a-button
        ><a-button
          type="primary"
          :loading="busy"
          :disabled="!unconfirmed && (!preview || !confirmed)"
          @click="publish"
          >{{ unconfirmed ? '确认原提交' : '发布策略' }}</a-button
        >
      </div></template
    ></Modal
  >
</template>
<style scoped>
.retention-days {
  width: 100%;
}
.retention-preview {
  padding: 12px;
  background: var(--workspace);
  border: 1px solid var(--line);
  border-radius: 8px;
  overflow-wrap: anywhere;
}
.retention-preview h3 {
  margin-top: 0;
}
.retention-preview p {
  line-height: 1.6;
}
</style>
