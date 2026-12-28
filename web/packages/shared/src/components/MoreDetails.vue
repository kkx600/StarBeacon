<script setup lang="ts">
// 编号、摘要等核对用信息默认收起，不与常看的内容混在一起。
withDefaults(defineProps<{ title?: string }>(), { title: '技术标识与校验信息' });
</script>

<template>
  <details class="more-details">
    <summary>{{ title }}</summary>
    <slot />
  </details>
</template>

<style scoped>
.more-details {
  margin-top: var(--section-gap);
}
.more-details > summary {
  padding: 4px 0;
  font-size: 13px;
  color: var(--field-label);
  cursor: pointer;
}
.more-details > summary:hover {
  color: var(--link);
}
.more-details > :not(summary) {
  margin-top: var(--related-gap);
}
</style>
