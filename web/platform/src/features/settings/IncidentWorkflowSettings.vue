<script setup lang="ts">
import { computed, onScopeDispose, ref, shallowRef, watch } from 'vue';
import { Select as ASelect, Switch as ASwitch } from 'ant-design-vue';
import { useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import UnitNumber from '@starbeacon/shared/components/UnitNumber.vue';
import { session } from '../../session';
import IncidentAssetSelect from '../incidents/IncidentAssetSelect.vue';
import type { IncidentAssignee } from '../incidents/incident';

interface Rule {
  id: string;
  enabled: boolean;
  severity: string[];
  asset_ids: string[];
  owner_id: string;
}
interface Settings {
  revision: number;
  rules: Rule[];
  targets: { triage_seconds: number; close_seconds: number };
}
const settings = ref<Settings>(),
  assignees = shallowRef<IncidentAssignee[]>([]),
  loading = ref(false),
  busy = ref(false),
  error = ref(''),
  actionError = ref(''),
  reload = ref(0);
const feedback = useFeedback();
const durations = [
  { label: '分钟', factor: 60 },
  { label: '小时', factor: 3600 },
  { label: '天', factor: 86400 },
];
const levels = [
  { value: 'low', label: '低危' },
  { value: 'medium', label: '中危' },
  { value: 'high', label: '高危' },
  { value: 'critical', label: '严重' },
];
const owners = computed(() => assignees.value.map(user => ({ value: user.id, label: user.name })));
watch(
  reload,
  async (_, __, onCleanup) => {
    const controller = new AbortController();
    onCleanup(() => controller.abort());
    loading.value = true;
    error.value = '';
    actionError.value = '';
    try {
      const [current, people] = await Promise.all([
        session.api.request<Settings>('/incidents/workflow-settings', { signal: controller.signal }),
        session.api.request<{ items: IncidentAssignee[] }>('/incidents/assignees', { signal: controller.signal }),
      ]);
      if (!controller.signal.aborted) {
        settings.value = current;
        assignees.value = people.items;
      }
    } catch (e) {
      if (!controller.signal.aborted) error.value = e instanceof Error ? e.message : '事件调查设置读取失败';
    } finally {
      if (!controller.signal.aborted) loading.value = false;
    }
  },
  { immediate: true },
);
function add() {
  if (!settings.value || settings.value.rules.length >= 16) return;
  settings.value.rules.push({
    id: 'rule_' + crypto.randomUUID(),
    enabled: false,
    severity: ['high', 'critical'],
    asset_ids: [],
    owner_id: '',
  });
}
function move(index: number, to: number) {
  const rules = settings.value?.rules;
  if (!rules || to < 0 || to >= rules.length) return;
  const [rule] = rules.splice(index, 1);
  rules.splice(to, 0, rule!);
}
let mutation: AbortController | undefined;
onScopeDispose(() => mutation?.abort());
async function save() {
  if (!settings.value || busy.value) return;
  const value = settings.value;
  if (
    value.rules.some(
      rule => !rule.owner_id || !rule.severity.length || !rule.asset_ids.length || rule.asset_ids.length > 16,
    )
  ) {
    actionError.value = '每条规则需选择严重级别、1 至 16 项资产及一位责任人。';
    return;
  }
  if (!Number.isInteger(value.targets.triage_seconds) || !Number.isInteger(value.targets.close_seconds)) {
    actionError.value = '请填写首次研判与结案的目标时间。';
    return;
  }
  const controller = new AbortController();
  mutation = controller;
  busy.value = true;
  actionError.value = '';
  try {
    const result = await session.api.request<Settings>('/incidents/workflow-settings', {
      method: 'PUT',
      body: value,
      signal: controller.signal,
    });
    if (!controller.signal.aborted) {
      settings.value = result;
      feedback.success('事件调查设置已保存');
    }
  } catch (e) {
    if (!controller.signal.aborted) actionError.value = e instanceof Error ? e.message : '事件调查设置保存失败';
  } finally {
    if (!controller.signal.aborted) busy.value = false;
  }
}
</script>

<template>
  <section class="panel incident-settings">
    <StatePanel :loading="loading" :error="error" @retry="reload++">
      <a-form v-if="settings" layout="vertical" :disabled="busy" @finish="save">
        <h2>响应效能目标</h2>
        <div class="settings-grid">
          <a-form-item label="告警产生后多久内完成首次研判" required html-for="triage-target">
            <UnitNumber
              id="triage-target"
              v-model="settings.targets.triage_seconds"
              :units="durations"
              :min="60"
              :max="604800"
              :disabled="busy"
            />
          </a-form-item>
          <a-form-item label="事件建立后多久内结案" required html-for="close-target">
            <UnitNumber
              id="close-target"
              v-model="settings.targets.close_seconds"
              :units="durations"
              :min="60"
              :max="2678400"
              :disabled="busy"
            />
          </a-form-item>
        </div>
        <div class="section-title">
          <h2>自动建案规则</h2>
          <a-button size="small" :disabled="settings.rules.length >= 16" @click="add">添加规则</a-button>
        </div>
        <p class="muted">人工确认为威胁的告警，按下面的顺序找到第一条匹配的规则，自动建立事件并分派责任人。</p>
        <p v-if="!settings.rules.length" class="muted">还没有规则，事件需要手动建立。</p>
        <fieldset v-for="(rule, index) in settings.rules" :key="rule.id" class="rule-settings">
          <legend>匹配顺序 {{ index + 1 }}</legend>
          <div class="rule-actions">
            <a-switch
              v-model:checked="rule.enabled"
              checked-children="启用"
              un-checked-children="停用"
              aria-label="规则启用状态"
            />
            <a-button size="small" :disabled="index === 0" @click="move(index, index - 1)">上移</a-button>
            <a-button size="small" :disabled="index === settings.rules.length - 1" @click="move(index, index + 1)"
              >下移</a-button
            >
            <a-button size="small" @click="settings.rules.splice(index, 1)">移除</a-button>
          </div>
          <div class="settings-grid">
            <a-form-item label="严重级别" :html-for="'rule-level-' + index" required>
              <a-select :id="'rule-level-' + index" v-model:value="rule.severity" mode="multiple" :options="levels" />
            </a-form-item>
            <a-form-item label="责任人" :html-for="'rule-owner-' + index" required>
              <a-select
                :id="'rule-owner-' + index"
                v-model:value="rule.owner_id"
                show-search
                option-filter-prop="label"
                :options="owners"
              />
            </a-form-item>
          </div>
          <a-form-item label="登记资产" :html-for="'rule-assets-' + index" required>
            <IncidentAssetSelect :id="'rule-assets-' + index" v-model="rule.asset_ids" :disabled="busy" />
          </a-form-item>
        </fieldset>
        <a-alert v-if="actionError" class="section-gap" type="error" show-icon :message="actionError" />
        <div class="filter-actions">
          <a-button :disabled="busy" @click="reload++">重新加载</a-button>
          <a-button type="primary" html-type="submit" :loading="busy">保存设置</a-button>
        </div>
      </a-form>
    </StatePanel>
  </section>
</template>

<style scoped>
.incident-settings {
  padding: var(--panel-inset);
}
.incident-settings h2 {
  margin: 0 0 var(--related-gap);
  font-size: 15px;
  font-weight: 600;
}
.settings-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: var(--field-gap);
}
.section-title,
.rule-actions {
  display: flex;
  gap: var(--related-gap);
  align-items: center;
  flex-wrap: wrap;
}
.section-title {
  justify-content: space-between;
}
.section-title h2 {
  margin: 0;
}
.rule-settings {
  min-width: 0;
  border: 1px solid var(--line);
  margin: 0 0 var(--related-gap);
  padding: var(--related-gap);
}
.rule-settings legend {
  width: auto;
  padding: 0 var(--related-gap);
  margin: 0;
  font-size: 13px;
}
.rule-actions {
  margin-bottom: var(--field-gap);
}
@media (min-width: 1024px) {
  :global(body:has(.incident-settings)),
  :global(.app-shell:has(.incident-settings)) {
    min-width: 0;
  }
}
</style>
