<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { Empty } from 'ant-design-vue';
import { refreshing } from '../refresh';

const props = defineProps<{
  loading?: boolean;
  error?: string | boolean;
  empty?: boolean;
  // 标题和说明只用于空状态，读取失败时不能显示成“没有记录”。
  title?: string;
  description?: string;
  // 空状态下的下一步操作，读取失败时始终提供重试。
  action?: string;
}>();
// 外层样式只用于加载、错误和空状态，正文由调用方自行布局。
defineOptions({ inheritAttrs: false });
const emit = defineEmits<{ retry: []; action: [] }>();
// 刷新已有内容时不闪回加载占位；首次加载、翻页和改变条件仍显示加载状态。
const settled = ref(false);
watch(
  () => [props.loading, props.error] as const,
  ([loading, error]) => {
    if (!loading) settled.value = !error;
  },
  { immediate: true },
);
const waiting = computed(() => props.loading && !(refreshing.value && settled.value));
</script>
<template>
  <div v-if="waiting" v-bind="$attrs" class="state-panel" role="status">
    <a-spin />
    <p>正在读取数据</p>
  </div>
  <div v-else-if="error" v-bind="$attrs" class="state-panel" role="alert">
    <h3>暂时无法读取数据</h3>
    <p>{{ typeof error === 'string' ? error : '服务异常，请稍后重试。' }}</p>
    <a-button @click="emit('retry')">重试</a-button>
  </div>
  <div v-else-if="empty" v-bind="$attrs" class="state-panel">
    <a-empty :image="Empty.PRESENTED_IMAGE_SIMPLE" :description="title ? undefined : (description ?? '暂无记录')">
      <template v-if="title" #description>
        <strong class="empty-heading" role="heading" aria-level="3">{{ title }}</strong>
        <span v-if="description">{{ description }}</span>
      </template>
      <template v-if="action" #default>
        <a-button type="primary" @click="emit('action')">{{ action }}</a-button>
      </template>
    </a-empty>
  </div>
  <slot v-else />
</template>

<style scoped>
.state-panel {
  min-height: 220px;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: var(--related-gap);
  padding: var(--panel-inset);
  text-align: center;
  color: var(--muted);
}
.state-panel h3,
.state-panel p {
  margin: 0;
  line-height: 1.6;
  max-width: 65ch;
}
.state-panel :deep(.ant-empty) {
  margin-block: 0;
  color: var(--muted);
}
.empty-heading {
  display: block;
  line-height: 1.6;
}
</style>
