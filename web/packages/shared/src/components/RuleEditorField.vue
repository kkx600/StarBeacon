<script setup lang="ts">
import { onMounted, shallowRef } from 'vue';
import type RuleEditor from './RuleEditor.vue';

const props = defineProps<{ disabled?: boolean; readonly?: boolean; label?: string }>();
const model = defineModel<string>({ required: true });
const editor = shallowRef<typeof RuleEditor>();
const failed = shallowRef(false);

async function load() {
  failed.value = false;
  try {
    editor.value = (await import('./RuleEditor.vue')).default;
  } catch {
    failed.value = true;
  }
}
onMounted(load);
</script>

<template>
  <component :is="editor" v-if="editor" v-bind="props" v-model="model" />
  <div v-else-if="failed" role="alert">
    规则编辑器加载失败。<a-button type="link" @click="load">重新加载编辑器</a-button>
  </div>
  <p v-else role="status">正在加载规则编辑器</p>
</template>
