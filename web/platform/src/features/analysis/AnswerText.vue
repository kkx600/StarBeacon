<script setup lang="ts">
import { computed } from 'vue';
import { renderAnswer, type AnswerSource } from './markdown';

const props = defineProps<{ text: string; sources?: readonly AnswerSource[]; streaming?: boolean }>();
const answer = computed(() => renderAnswer(props.text, props.sources));
</script>

<template>
  <!-- 内容由 markdown-it 生成，禁止 HTML 与图片。 -->
  <!-- eslint-disable-next-line vue/no-v-html -->
  <div class="answer-text" :data-streaming="streaming || undefined" v-html="answer.html" />
</template>

<style scoped>
.answer-text {
  min-width: 0;
  overflow-wrap: anywhere;
}
.answer-text :deep(> :first-child) {
  margin-top: 0;
}
.answer-text :deep(> :last-child) {
  margin-bottom: 0;
}
.answer-text :deep(:is(p, ul, ol, pre, blockquote, .answer-table)) {
  margin: 0 0 12px;
}
.answer-text :deep(:is(h1, h2, h3, h4, h5, h6)) {
  margin: 20px 0 8px;
  font-size: 15px;
  font-weight: 600;
  line-height: 1.6;
}
.answer-text :deep(:is(h1, h2)) {
  font-size: 17px;
}
.answer-text :deep(:is(ul, ol)) {
  padding-left: 22px;
}
.answer-text :deep(li + li) {
  margin-top: 4px;
}
.answer-text :deep(li > :is(p, ul, ol)) {
  margin-bottom: 4px;
}
.answer-text :deep(a) {
  color: var(--link);
  text-underline-offset: 3px;
}
.answer-text :deep(code) {
  padding: 1px 5px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 13px;
  background: var(--status-surface);
  border-radius: 4px;
}
.answer-text :deep(pre) {
  padding: 12px 14px;
  overflow-x: auto;
  line-height: 1.6;
  background: var(--table-header);
  border: 1px solid var(--line);
  border-radius: 8px;
}
.answer-text :deep(pre code) {
  padding: 0;
  overflow-wrap: normal;
  background: none;
}
.answer-text :deep(blockquote) {
  padding: 2px 14px;
  color: var(--field-label);
  border-left: 3px solid var(--control-border);
}
.answer-text :deep(.answer-table) {
  overflow-x: auto;
}
.answer-text :deep(table) {
  min-width: 50%;
  font-size: 13px;
  border-collapse: collapse;
}
.answer-text :deep(:is(th, td)) {
  padding: 6px 12px;
  text-align: left;
  border: 1px solid var(--line);
}
.answer-text :deep(th) {
  font-weight: 600;
  background: var(--table-header);
}
.answer-text :deep(hr) {
  margin: 16px 0;
  border: 0;
  border-top: 1px solid var(--line);
}
.answer-text :deep(.answer-source) {
  display: inline-grid;
  place-items: center;
  min-width: 16px;
  height: 16px;
  padding: 0 4px;
  margin: 0 2px;
  font-size: 11px;
  line-height: 1;
  vertical-align: 3px;
  color: var(--link);
  cursor: help;
  background: var(--nav-selected);
  border-radius: 8px;
}
.answer-text[data-streaming] :deep(> :last-child)::after {
  display: inline-block;
  width: 7px;
  height: 15px;
  margin-left: 3px;
  vertical-align: -2px;
  content: '';
  background: var(--primary);
  border-radius: 1px;
  animation: answer-caret 1s steps(2) infinite;
}
@keyframes answer-caret {
  50% {
    opacity: 0;
  }
}
</style>
