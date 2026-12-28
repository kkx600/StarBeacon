<script setup lang="ts">
import { Descriptions as ADescriptions, DescriptionsItem as ADescriptionsItem } from 'ant-design-vue';
import { formatTime } from '../types';
import { packageKinds, type UpgradePackage } from '../upgrades';
import { formatBytes } from '../utils/format';

// schema 是当前版本的数据库编号，用来提示这次升级是否会调整数据库结构。
defineProps<{ item: UpgradePackage; schema?: number }>();
</script>

<template>
  <a-descriptions :column="{ xs: 1, sm: 2, lg: 3 }" size="small">
    <a-descriptions-item label="目标版本"
      ><strong>{{ item.version }}</strong></a-descriptions-item
    >
    <a-descriptions-item label="类型"
      >{{ packageKinds[item.kind]
      }}<template v-if="item.base_version">，只能用于 {{ item.base_version }}</template></a-descriptions-item
    >
    <a-descriptions-item label="大小"
      >{{ formatBytes(item.size)
      }}<template v-if="item.kind === 'update'">，{{ item.changed }} 个文件有变化</template></a-descriptions-item
    >
    <a-descriptions-item label="构建时间">{{ formatTime(item.built_at) }}</a-descriptions-item>
    <a-descriptions-item label="提交"
      ><span class="technical">{{ item.commit.slice(0, 12) }}</span></a-descriptions-item
    >
    <a-descriptions-item v-if="item.database_schema && schema !== undefined" label="数据库">{{
      item.database_schema === schema ? '不需要调整' : `需要调整（${schema} → ${item.database_schema}）`
    }}</a-descriptions-item>
  </a-descriptions>
</template>
