<script setup lang="ts">
import { computed, shallowRef } from 'vue';
import { Dropdown, Menu, MenuItem, Popconfirm } from 'ant-design-vue';
import { DownOutlined, PlusOutlined } from '@ant-design/icons-vue';
import RefreshControl from '@starbeacon/shared/components/RefreshControl.vue';
import PageHeader from '@starbeacon/shared/components/PageHeader.vue';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { useConfirm, useFeedback } from '@starbeacon/shared/composables/useFeedback.ts';
import { statusTone } from '@starbeacon/shared/statusTones.ts';
import { statusTerms } from '@starbeacon/shared/terms.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { usePageTitle } from '@starbeacon/shared/utils/usePageTitle.ts';
import { useModels } from './useModels';
import {
  checkNames,
  checkTones,
  defaultContext,
  generativeKind,
  modelPurposes,
  providerNames,
  resultNames,
  type ModelProvider,
  type ModelChange,
  type ModelRouteChange,
  type ModelProbe,
  type ModelEvaluationInput,
} from './models';
import { presetFor, tokenSize } from './presets';
import ProviderForm from './ProviderForm.vue';
import CheckDetail from './CheckDetail.vue';
import ModelRoutes from './ModelRoutes.vue';

const pageTitle = usePageTitle('模型配置');
const message = useFeedback(),
  dialogs = useConfirm();
const state = useModels();
const { items, routes, available, pending, error, busy, actionError } = state;
const editing = shallowRef<ModelProvider | null>(null),
  editorOpen = shallowRef(false),
  selectedID = shallowRef(''),
  testing = shallowRef('');
const selected = computed(() => items.value.find(item => item.id === selectedID.value) ?? null);

const current = (record: ModelProvider) =>
  record.check && record.check.provider_revision === record.revision ? record.check : null;
const uses = (record: ModelProvider) =>
  routes.value.filter(route => route.provider_id === record.id).map(route => modelPurposes[route.purpose]);
function traits(record: ModelProvider) {
  if (!generativeKind(record.kind)) return [providerNames[record.kind]];
  return [
    providerNames[record.kind],
    `上下文 ${tokenSize(record.context_tokens || defaultContext)}`,
    `输出 ${tokenSize(record.max_output_tokens)}`,
    record.vision && '图片识别',
    record.web_search && (record.search_by_default ? '默认联网' : '可联网'),
    /^http:/i.test(record.base_url) ? '未加密连接' : record.skip_tls_verify && '不验证证书',
  ].filter((item): item is string => !!item);
}
function verdict(record: ModelProvider) {
  const check = current(record);
  if (!check) return record.check ? '配置已修改，需要重新测试' : '还没有测试连接';
  if (check.state === 'succeeded')
    return `连接正常${check.result.duration_ms == null ? '' : `，用时 ${check.result.duration_ms < 1000 ? `${check.result.duration_ms} 毫秒` : `${(check.result.duration_ms / 1000).toFixed(1)} 秒`}`} · ${formatTime(check.created_at)}`;
  return resultNames[check.result.code] ?? checkNames[check.state] ?? '其他处理状态';
}
function edit(record: ModelProvider | null) {
  state.clearActionError();
  editing.value = record;
  editorOpen.value = true;
}
async function save(change: ModelChange) {
  if (await state.save(change)) {
    editorOpen.value = false;
    message.success('模型配置已保存');
  }
}
async function saveRoute(change: ModelRouteChange) {
  if (await state.saveRoute(change)) message.success(`${modelPurposes[change.purpose]}使用的模型已更新`);
}
async function test(record: ModelProvider, purpose: ModelProbe = 'connection', evaluation?: ModelEvaluationInput) {
  testing.value = record.id;
  const result = await state.test(record, purpose, evaluation);
  testing.value = '';
  if (!result) return;
  if (purpose !== 'connection') selectedID.value = record.id;
  if (result.state === 'succeeded') message.success(purpose === 'connection' ? '模型连接已验证' : '模型验证已通过');
}
function remove(record: ModelProvider) {
  dialogs.confirm({
    title: `删除 ${record.name}？`,
    content: '删除后需要重新填写密钥才能恢复。已有调用记录的模型不能删除，可以改为停用。',
    okText: '删除',
    okType: 'danger',
    cancelText: '取消',
    onOk: async () => {
      if (await state.remove(record)) message.success('模型已删除');
    },
  });
}
</script>
<template>
  <PageHeader :title="pageTitle" description="接入大模型，并为研判、对话、报告等用途选择默认模型。">
    <RefreshControl :loading="pending" @refresh="state.refresh" />
    <a-button type="primary" :disabled="pending || !available || busy || items.length >= 50" @click="edit(null)"
      ><PlusOutlined />添加模型</a-button
    >
  </PageHeader>
  <a-alert
    v-if="actionError && !editorOpen && !selected"
    type="error"
    :message="actionError"
    show-icon
    class="section-gap"
  />
  <a-alert
    v-if="!pending && !available && !error"
    type="info"
    message="模型凭据服务未启用，请联系管理员在部署配置中设置凭据密钥。"
    show-icon
    class="section-gap"
  />
  <StatePanel
    class="panel"
    :loading="pending"
    :error="error"
    :empty="items.length === 0"
    description="还没有模型。添加后，告警研判、智能对话和报告总结才能使用。"
    :action="available ? '添加模型' : undefined"
    @retry="state.refresh"
    @action="edit(null)"
  >
    <section class="models-section">
      <h2>默认模型</h2>
      <ModelRoutes
        class="panel models-routes"
        :providers="items"
        :routes="routes"
        :disabled="busy || pending"
        @save="saveRoute"
      />
    </section>
    <section class="models-section">
      <h2>
        已添加的模型 <span class="muted">{{ items.length }}</span>
      </h2>
      <div class="models-grid">
        <article
          v-for="record in items"
          :key="record.id"
          class="panel model-card"
          :data-off="!record.enabled || undefined"
        >
          <header>
            <span class="model-mark" aria-hidden="true">{{
              presetFor(record.base_url, record.allow_external).name.slice(0, 1)
            }}</span>
            <div>
              <h3 :title="record.name">{{ record.name }}</h3>
              <p class="technical" :title="record.model">{{ record.model }}</p>
            </div>
            <StatusTag v-if="!record.enabled" :tone="statusTerms.停用" value="停用" />
            <StatusTag
              v-else-if="current(record)"
              :tone="statusTone(checkTones, current(record)!.state)"
              :value="checkNames[current(record)!.state] ?? '其他处理状态'"
            />
            <StatusTag v-else :tone="statusTerms.待验证" value="待验证" />
          </header>
          <ul class="model-traits">
            <li v-for="item in traits(record)" :key="item">{{ item }}</li>
          </ul>
          <dl>
            <dt>用途</dt>
            <dd>{{ uses(record).join('、') || '未设为默认' }}</dd>
            <dt>测试</dt>
            <dd>{{ verdict(record) }}</dd>
          </dl>
          <footer>
            <Popconfirm
              title="测试这个模型的连接？"
              description="会发送一句固定文字，提供方可能按调用计费。"
              ok-text="开始测试"
              cancel-text="取消"
              :disabled="busy || !available || !record.enabled"
              @confirm="test(record)"
              ><a-button :disabled="busy || !available || !record.enabled" :loading="testing === record.id"
                >测试连接</a-button
              ></Popconfirm
            >
            <a-button :disabled="busy || !available" @click="edit(record)">编辑</a-button>
            <Dropdown :trigger="['click']">
              <a-button type="text">更多<DownOutlined /></a-button>
              <template #overlay>
                <Menu :selectable="false">
                  <MenuItem key="detail" @click="selectedID = record.id">能力验证与结果</MenuItem>
                  <MenuItem key="remove" danger :disabled="busy" @click="remove(record)">删除</MenuItem>
                </Menu>
              </template>
            </Dropdown>
          </footer>
        </article>
      </div>
    </section>
  </StatePanel>
  <ProviderForm
    v-if="editorOpen"
    :record="editing"
    :pending="busy"
    :error="actionError"
    @save="save"
    @close="editorOpen = false"
  />
  <CheckDetail :record="selected" :pending="busy" :error="actionError" @probe="test" @close="selectedID = ''" />
</template>
<style scoped>
.models-section + .models-section {
  margin-top: 20px;
}
.models-section > h2 {
  margin-bottom: 10px;
}
.models-routes {
  padding: 16px 20px;
}
.models-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(360px, 1fr));
  gap: 16px;
}
.model-card {
  display: grid;
  grid-template-rows: auto auto 1fr auto;
  gap: 14px;
  padding: 18px 20px 14px;
  margin: 0;
}
.model-card > header {
  display: grid;
  grid-template-columns: 40px minmax(0, 1fr) auto;
  gap: 12px;
  align-items: center;
}
.model-mark {
  display: grid;
  place-items: center;
  width: 40px;
  height: 40px;
  font-size: 18px;
  font-weight: 600;
  color: var(--surface);
  background: var(--action);
  border-radius: 10px;
}
.model-card[data-off] .model-mark {
  background: var(--chart-neutral);
}
.model-card h3,
.model-card p {
  margin: 0;
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
}
.model-card h3 {
  font-size: 15px;
}
.model-card p {
  font-size: 12px;
  color: var(--muted);
}
.model-traits {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  padding: 0;
  margin: 0;
  list-style: none;
}
.model-traits li {
  padding: 2px 8px;
  font-size: 12px;
  line-height: 18px;
  color: var(--status-text);
  background: var(--status-surface);
  border-radius: 4px;
}
.model-card dl {
  display: grid;
  grid-template-columns: max-content minmax(0, 1fr);
  gap: 6px 12px;
  align-content: start;
  margin: 0;
  font-size: 13px;
}
.model-card dt {
  color: var(--muted);
}
.model-card dd {
  margin: 0;
  overflow-wrap: anywhere;
}
.model-card > footer {
  display: flex;
  gap: 8px;
  padding-top: 12px;
  border-top: 1px solid var(--line);
}
.model-card > footer > :last-child {
  margin-left: auto;
}
</style>
