<script setup lang="ts">
import { usePageBar } from '../pageBar';

const { actions } = usePageBar();
</script>

<template>
  <Teleport :to="actions" :disabled="!actions"><slot /></Teleport>
</template>
