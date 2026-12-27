<script setup lang="ts">
import { nextTick, onScopeDispose, watch } from 'vue';
import { Dropdown as ADropdown, Menu as AMenu } from 'ant-design-vue';
import { DownOutlined, ReloadOutlined } from '@ant-design/icons-vue';
import { useAutoRefresh } from '../composables/useAutoRefresh';
import { interacting, refreshIntervals, refreshing, refreshSeconds, setRefreshSeconds } from '../refresh';

// 列表页统一的刷新入口：手动刷新和自动刷新都保留当前内容，直到新数据到达。
const props = defineProps<{ loading?: boolean; disabled?: boolean; paused?: boolean }>();
const emit = defineEmits<{ refresh: [] }>();
const AMenuItem = AMenu.Item;

async function run() {
  refreshing.value = true;
  emit('refresh');
  await nextTick();
  if (!props.loading) refreshing.value = false;
}
const timer = useAutoRefresh(run, {
  seconds: () => refreshSeconds.value,
  blocked: () => !!props.loading || !!props.disabled || !!props.paused || interacting(),
});
function manual() {
  timer.touch();
  void run();
}
watch(
  () => props.loading,
  loading => {
    if (loading) return;
    refreshing.value = false;
    timer.touch();
  },
);
onScopeDispose(() => (refreshing.value = false));
const label = () => refreshIntervals.find(item => item.value === refreshSeconds.value)?.label ?? '';
</script>

<template>
  <div class="refresh-control">
    <a-button :loading="loading" :disabled="disabled" @click="manual"
      ><template #icon><ReloadOutlined /></template>刷新</a-button
    >
    <a-dropdown :trigger="['click']" placement="bottomRight">
      <a-button class="refresh-interval" :title="label()" :aria-label="'自动刷新间隔：' + label()"
        >{{ refreshSeconds ? (refreshSeconds < 60 ? refreshSeconds + ' 秒' : refreshSeconds / 60 + ' 分钟') : '手动'
        }}<DownOutlined
      /></a-button>
      <template #overlay>
        <a-menu :selected-keys="[String(refreshSeconds)]" @click="event => setRefreshSeconds(Number(event.key))">
          <a-menu-item v-for="item in refreshIntervals" :key="String(item.value)">{{ item.label }}</a-menu-item>
        </a-menu>
      </template>
    </a-dropdown>
  </div>
</template>

<style scoped>
.refresh-control {
  display: inline-flex;
}
.refresh-control > :first-child {
  border-start-end-radius: 0;
  border-end-end-radius: 0;
}
.refresh-interval {
  margin-inline-start: -1px;
  padding-inline: 10px;
  border-start-start-radius: 0;
  border-end-start-radius: 0;
  color: var(--muted);
}
.refresh-interval :deep(.anticon) {
  margin-inline-start: 6px;
  font-size: 10px;
}
</style>
