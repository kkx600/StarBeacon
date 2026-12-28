<script setup lang="ts">
import MoreDetails from './MoreDetails.vue';
import { computed } from 'vue';
import { Descriptions as ADescriptions } from 'ant-design-vue';
import type { ResponseAction } from '../response';
import { validResponseProtection, type ResponseProtection } from '../responseProtection';
import { formatTime } from '../types';

const ADescriptionsItem = ADescriptions.Item;

const props = defineProps<{ action: ResponseAction; proof?: ResponseProtection }>();
const valid = computed(() =>
  validResponseProtection(
    props.proof,
    props.action.host ? 'response.isolate' : 'response.block',
    props.action.requested_at,
    props.action.expires_at,
  ),
);
</script>
<template>
  <section class="section-gap" :aria-label="action.host ? '隔离授权的名单核对' : '封禁授权的名单核对'">
    <a-alert
      v-if="!proof"
      type="error"
      show-icon
      message="缺少名单核对记录，不能确认授权时已核对保护名单，请刷新任务详情核对。"
    />
    <a-alert v-else-if="!valid" type="error" show-icon message="名单核对记录不完整，请刷新任务详情核对。" />
    <template v-else>
      <a-alert
        type="info"
        show-icon
        message="平台授权时未命中有效保护名单"
        description="按下发任务时的名单核对。之后修改名单不会撤销已经生效的封禁。"
      />
      <MoreDetails title="名单核对记录">
        <a-descriptions bordered :column="1" size="small">
          <a-descriptions-item label="名单核对时间">{{ formatTime(proof.check.checked_at) }}</a-descriptions-item>
          <a-descriptions-item label="名单状态 SHA-256"
            ><span class="technical">{{ proof.check.state_sha256 }}</span></a-descriptions-item
          >
          <a-descriptions-item label="原命令 SHA-256"
            ><span class="technical">{{ proof.command_sha256 }}</span></a-descriptions-item
          >
          <a-descriptions-item label="核对记录 SHA-256"
            ><span class="technical">{{ proof.check_sha256 }}</span></a-descriptions-item
          >
        </a-descriptions>
      </MoreDetails>
    </template>
  </section>
</template>
<style scoped>
.technical {
  overflow-wrap: anywhere;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
</style>
