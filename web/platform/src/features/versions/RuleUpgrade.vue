<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { RouterLink } from 'vue-router';
import ListFilters from '@starbeacon/shared/components/ListFilters.vue';
import ListPager from '@starbeacon/shared/components/ListPager.vue';
import ListTable from '@starbeacon/shared/components/ListTable.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { readEngineHealth } from '@starbeacon/shared/engineHealth.ts';
import { sensorConnectionTones } from '@starbeacon/shared/statusTones.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { session } from '../../session';
import RulePublicationsDialog from '../rules/RulePublicationsDialog.vue';
import { useSensors } from '../sensors/useSensors';

const keyword = ref('');
const showPublications = ref(false);
const { items, pending, error, cursors, pageSize, nextCursor, refresh, search, previous, next, changePageSize } =
  useSensors();
const labels = { online: '在线', offline: '离线', disabled: '停用' } as const;
const rows = computed(() =>
  items.value.map(sensor => {
    const { health } = sensor;
    const engine = readEngineHealth(health.engine_health);
    const protocol = health.protocol_capabilities;
    const application = health.application_rules;
    const capture = health.capture;
    return {
      id: sensor.id,
      name: sensor.name,
      status: sensor.status,
      agent: health.version || '—',
      engine:
        protocol?.state === 'observed' && protocol.source === 'managed_configuration' && protocol.capture_active
          ? protocol.engine_version || '—'
          : '—',
      rule: engine?.state === 'observed' ? engine.rules_sha256 || '—' : '—',
      capture: capture?.applied_revision ?? '—',
      application: application?.deployment_id || '—',
      observed: formatTime(health.observed_at),
    };
  }),
);
const columns = [
  { title: '探针编号', dataIndex: 'id', width: 138, className: 'technical', ellipsis: true },
  { title: '探针名称', dataIndex: 'name', width: 128, ellipsis: true },
  { title: '连接状态', key: 'status', width: 82 },
  { title: '采集器', dataIndex: 'agent', width: 92, className: 'technical', ellipsis: true },
  { title: '检测引擎', dataIndex: 'engine', width: 91, className: 'technical', ellipsis: true },
  { title: '采集修订', dataIndex: 'capture', width: 83, className: 'technical' },
  { title: '规则摘要', dataIndex: 'rule', width: 131, className: 'technical', ellipsis: true },
  { title: '应用识别发布', dataIndex: 'application', width: 111, className: 'technical', ellipsis: true },
  { title: '最近心跳观测', dataIndex: 'observed', width: 158 },
];

watch(
  () => [session.current.value?.tenant_id, session.current.value?.id].join('/'),
  () => {
    showPublications.value = false;
    keyword.value = '';
  },
);
defineExpose({ refresh });
</script>

<template>
  <section class="panel">
    <div class="panel-header">
      <h2>规则发布</h2>
      <div class="rule-actions">
        <RouterLink class="record-link" to="/detection/rules/packages">上传规则包</RouterLink>
        <RouterLink class="record-link" to="/detection/rules/sync">自动同步</RouterLink>
        <a-button @click="showPublications = true">发布记录</a-button>
        <RouterLink v-slot="{ navigate, href }" to="/detection/rules/rollouts" custom
          ><a-button type="primary" :href="href" @click="navigate">分批发布</a-button></RouterLink
        >
      </div>
    </div>
    <p class="panel-body page-description rule-note">
      规则包先在少量探针上生效，核对回执后再扩大范围。下表是各探针最近上报的版本，离线探针显示最后一次上报的内容。
    </p>
  </section>
  <a-form :model="{ keyword }" layout="horizontal" @finish="search(keyword, '', '')">
    <ListFilters label="版本筛选" :columns="3">
      <a-form-item label="探针" html-for="release-keyword">
        <a-input id="release-keyword" v-model:value="keyword" :maxlength="128" placeholder="名称、编号或站点" />
      </a-form-item>
      <template #actions>
        <a-button type="primary" html-type="submit" :loading="pending">查询</a-button>
        <a-button
          @click="
            keyword = '';
            search('', '', '');
          "
          >重置</a-button
        >
      </template>
    </ListFilters>
  </a-form>
  <section class="panel table-panel">
    <StatePanel :loading="pending" :error="error" :empty="!rows.length" description="没有匹配的探针。" @retry="refresh">
      <ListTable :columns="columns" :data-source="rows" :scroll="{ x: 1014 }">
        <template #bodyCell="{ column, record }">
          <StatusTag
            v-if="column.key === 'status'"
            :value="labels[record.status]"
            :tone="sensorConnectionTones[record.status]"
          />
        </template>
      </ListTable>
      <ListPager
        mode="cursor"
        :page="cursors.length"
        :page-size="pageSize"
        :count="rows.length"
        :has-previous="cursors.length > 1"
        :has-next="!!nextCursor"
        :disabled="pending"
        @previous="previous"
        @next="next"
        @update:page-size="changePageSize"
      />
    </StatePanel>
  </section>
  <RulePublicationsDialog
    v-if="showPublications"
    @close="showPublications = false"
    @single="showPublications = false"
  />
</template>

<style scoped>
.rule-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--field-gap);
}
.rule-note {
  margin: 0;
}
</style>
