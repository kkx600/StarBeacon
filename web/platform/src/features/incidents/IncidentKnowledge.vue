<script setup lang="ts">
import { shallowRef } from 'vue';
import { Modal as AModal } from 'ant-design-vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import { formatTime } from '@starbeacon/shared/types.ts';
import { useInvestigationPages } from './useInvestigationPages';

interface Lesson {
  id: string;
  content: { title: string; lesson: string; actions: string };
  published_at: string;
}
const emit = defineEmits<{ close: [] }>();
const { page, size, pending, error, index, reload, previous, next, changeSize } = useInvestigationPages<Lesson>(
  shallowRef('/incidents/knowledge'),
);
const selected = shallowRef<Lesson>();
const columns = [
  { title: '知识编号', dataIndex: 'id', width: 130, ellipsis: true, className: 'technical' },
  { title: '标题', key: 'title', ellipsis: true },
  { title: '审核时间', key: 'time', width: 174 },
];
</script>

<template>
  <a-modal
    :open="true"
    title="脱敏知识"
    :width="760"
    :footer="null"
    @cancel="selected ? (selected = undefined) : emit('close')"
  >
    <template v-if="selected">
      <a-button size="small" @click="selected = undefined">返回列表</a-button>
      <h3>{{ selected.content.title }}</h3>
      <p class="muted">{{ formatTime(selected.published_at) }}</p>
      <h4>复盘经验</h4>
      <p class="lesson">{{ selected.content.lesson }}</p>
      <h4>改进建议</h4>
      <p class="lesson">{{ selected.content.actions }}</p>
    </template>
    <template v-else>
      <StatePanel
        :loading="pending"
        :error="error"
        :empty="!page.items.length"
        description="暂无已通过独立审核的知识条目。"
        @retry="reload"
      >
        <ListTable :columns="columns" :data-source="page.items">
          <template #bodyCell="{ column, record }">
            <button
              v-if="column.key === 'title'"
              class="record-link"
              :title="record.content.title"
              @click="selected = record"
            >
              {{ record.content.title }}
            </button>
            <template v-else-if="column.key === 'time'">{{ formatTime(record.published_at) }}</template>
          </template>
        </ListTable>
      </StatePanel>
      <ListPager
        mode="cursor"
        :page="index"
        :page-size="size"
        :count="pending || error ? undefined : page.items.length"
        :has-previous="index > 1"
        :has-next="!error && !!page.next_cursor"
        :disabled="pending"
        @previous="previous"
        @next="next"
        @update:page-size="changeSize"
      />
    </template>
  </a-modal>
</template>

<style scoped>
.lesson {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
</style>
