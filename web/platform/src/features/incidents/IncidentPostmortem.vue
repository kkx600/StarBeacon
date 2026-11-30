<script setup lang="ts">
import { computed, onScopeDispose, reactive, ref, shallowRef, watch } from 'vue';
import { Checkbox as ACheckbox } from 'ant-design-vue';
import { ApiError } from '@starbeacon/shared/api.ts';
import { formatTime } from '@starbeacon/shared/types.ts';
import { statusTerms } from '@starbeacon/shared/terms.ts';
import StatePanel from '@starbeacon/shared/components/StatePanel.vue';
import StatusTag from '@starbeacon/shared/components/StatusTag.vue';
import { session } from '../../session';
import type { IncidentRecord } from './incident';

interface Knowledge {
  title: string;
  lesson: string;
  actions: string;
}
interface Review {
  id: string;
  revision: number;
  source_revision: number;
  state: 'draft' | 'pending' | 'approved' | 'rejected';
  content: Knowledge;
  author_id: string;
  actor_id: string;
  comment?: string;
  recorded_at: string;
}
type Action = 'save' | 'submit' | 'approve' | 'reject';
interface Input {
  action: Action;
  expected_revision: number;
  content?: Knowledge;
  comment?: string;
  redacted?: boolean;
}
const props = defineProps<{ record: IncidentRecord }>();
const status = { draft: '草稿', pending: '待复核', approved: '已确认', rejected: '已驳回' } as const;
const current = shallowRef<Review>(),
  page = ref(0),
  read = ref(false),
  readError = ref(''),
  error = ref(''),
  saving = ref(false),
  verified = ref(false),
  reason = ref('');
const input = reactive<Knowledge>({ title: '', lesson: '', actions: '' });
const frozen = shallowRef<{ key: string; input: Input }>();
const path = computed(() => '/incidents/' + encodeURIComponent(props.record.id) + '/postmortem');
const sameSource = computed(() => current.value?.source_revision === props.record.revision);
const closed = computed(() => props.record.spec.status === 'closed');
const editable = computed(
  () => closed.value && (!sameSource.value || current.value?.state === 'draft' || current.value?.state === 'rejected'),
);
const sameAuthor = computed(() => current.value?.author_id === session.current.value?.id);
const changed = computed(
  () =>
    !current.value?.revision ||
    !sameSource.value ||
    (Object.keys(input) as (keyof Knowledge)[]).some(key => input[key] !== current.value?.content[key]),
);
function apply(value: Review) {
  current.value = value;
  Object.assign(
    input,
    value.revision && value.source_revision === props.record.revision
      ? value.content
      : { title: '', lesson: '', actions: '' },
  );
  verified.value = false;
  reason.value = '';
}
watch(
  [path, page],
  async ([url], _, onCleanup) => {
    const controller = new AbortController();
    onCleanup(() => controller.abort());
    read.value = true;
    readError.value = '';
    error.value = '';
    try {
      const result = await session.api.request<Review>(url, { signal: controller.signal });
      if (!controller.signal.aborted) apply(result);
    } catch (e) {
      if (!controller.signal.aborted) readError.value = e instanceof Error ? e.message : '复盘读取失败';
    } finally {
      if (!controller.signal.aborted) read.value = false;
    }
  },
  { immediate: true },
);
let mutation: AbortController | undefined;
onScopeDispose(() => mutation?.abort());
async function submit(action: Action) {
  if (saving.value) return;
  if (!frozen.value) {
    const command: Input = { action, expected_revision: current.value?.revision ?? 0 };
    if (action === 'save') {
      command.content = { title: input.title.trim(), lesson: input.lesson.trim(), actions: input.actions.trim() };
      if (Object.values(command.content).some(value => !value)) {
        error.value = '请填写脱敏标题、复盘经验和改进建议。';
        return;
      }
    } else if (action === 'reject') command.comment = reason.value.trim();
    else command.redacted = verified.value;
    frozen.value = { key: crypto.randomUUID(), input: command };
  }
  const attempt = frozen.value;
  const controller = new AbortController();
  mutation = controller;
  saving.value = true;
  error.value = '';
  try {
    const result = await session.api.request<Review>(path.value, {
      method: 'POST',
      body: attempt.input,
      headers: { 'Idempotency-Key': attempt.key },
      signal: controller.signal,
    });
    if (controller.signal.aborted) return;
    const expectedState = { save: 'draft', submit: 'pending', approve: 'approved', reject: 'rejected' } as const;
    if (
      result.revision !== attempt.input.expected_revision + 1 ||
      result.source_revision !== props.record.revision ||
      result.state !== expectedState[attempt.input.action] ||
      result.actor_id !== session.current.value?.id
    )
      throw new Error('复盘回执不完整，请核对原提交。');
    frozen.value = undefined;
    apply(result);
  } catch (e) {
    if (!controller.signal.aborted) {
      error.value = e instanceof Error ? e.message : '复盘结果尚未确认';
      if (e instanceof ApiError && e.status >= 400 && e.status < 500 && e.status !== 408) frozen.value = undefined;
    }
  } finally {
    if (!controller.signal.aborted) saving.value = false;
  }
}
</script>

<template>
  <StatePanel :loading="read" :error="readError" @retry="page++">
    <div v-if="current" class="postmortem">
      <div v-if="current.revision && sameSource" class="review-state">
        <StatusTag :value="status[current.state]" :tone="statusTerms[status[current.state]]" />
        <span class="muted">{{ formatTime(current.recorded_at) }}</span>
      </div>
      <a-alert v-if="!closed" type="info" show-icon message="结案后可整理脱敏复盘。" class="section-gap" />
      <a-alert
        v-else-if="current.revision && !sameSource"
        type="info"
        show-icon
        message="事件已有新的结案修订，请基于当前材料建立复盘草稿。"
        class="section-gap"
      />
      <a-alert
        v-if="current.comment && sameSource"
        type="warning"
        show-icon
        :message="current.comment"
        class="section-gap"
      />
      <a-alert v-if="error" type="error" show-icon :message="error" class="section-gap" />
      <a-form
        v-if="closed || (current.revision && sameSource)"
        layout="vertical"
        :disabled="saving || !!frozen"
        @finish="submit('save')"
      >
        <a-form-item label="脱敏标题" html-for="postmortem-title" required>
          <a-input id="postmortem-title" v-model:value="input.title" :readonly="!editable" :maxlength="120" />
        </a-form-item>
        <a-form-item label="复盘经验" html-for="postmortem-lesson" required>
          <a-textarea
            id="postmortem-lesson"
            v-model:value="input.lesson"
            :readonly="!editable"
            :maxlength="2048"
            :rows="3"
          />
        </a-form-item>
        <a-form-item label="改进建议" html-for="postmortem-actions" required>
          <a-textarea
            id="postmortem-actions"
            v-model:value="input.actions"
            :readonly="!editable"
            :maxlength="2048"
            :rows="3"
          />
        </a-form-item>
        <template v-if="closed && !frozen">
          <a-checkbox
            v-if="
              (sameSource && current.state === 'draft' && sameAuthor && !changed) ||
              (sameSource && current.state === 'pending' && !sameAuthor)
            "
            v-model:checked="verified"
            class="section-gap"
          >
            已核对脱敏内容，清除账号、主机、地址及敏感标识
          </a-checkbox>
          <p v-if="sameSource && current.state === 'pending' && sameAuthor" class="muted">
            等待另一名具备事件调查权限的账号审核。
          </p>
          <a-form-item
            v-if="sameSource && current.state === 'pending' && !sameAuthor"
            label="驳回说明"
            html-for="postmortem-reason"
          >
            <a-textarea id="postmortem-reason" v-model:value="reason" :maxlength="1024" :rows="2" />
          </a-form-item>
          <div class="filter-actions">
            <a-button
              v-if="editable"
              type="primary"
              html-type="submit"
              :disabled="!changed && current.state !== 'rejected'"
              >保存草稿</a-button
            >
            <a-button
              v-if="sameSource && current.state === 'draft' && sameAuthor"
              :disabled="!verified || changed"
              @click="submit('submit')"
              >提交复核</a-button
            >
            <template v-if="sameSource && current.state === 'pending' && !sameAuthor">
              <a-button :disabled="!reason.trim()" @click="submit('reject')">驳回</a-button>
              <a-button type="primary" :disabled="!verified" @click="submit('approve')">审核并发布</a-button>
            </template>
          </div>
        </template>
      </a-form>
      <a-button v-if="frozen" type="primary" :loading="saving" @click="submit(frozen.input.action)"
        >核对原提交</a-button
      >
      <a-button v-else-if="error && !saving" @click="page++">重新读取复盘</a-button>
    </div>
  </StatePanel>
</template>

<style scoped>
.postmortem {
  max-width: 720px;
}
.review-state {
  display: flex;
  align-items: center;
  gap: var(--related-gap);
  margin-bottom: var(--related-gap);
}
</style>
