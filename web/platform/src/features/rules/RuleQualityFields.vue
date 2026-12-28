<script setup lang="ts">
import { CheckboxGroup as ACheckboxGroup, Switch as ASwitch, InputNumber as AInputNumber } from 'ant-design-vue';
import { qualityInput, triggerNames, validPolicy, qualityError, type QualityDraft } from './quality';
defineProps<{ batchSeconds?: number; disabled: boolean }>();
const form = defineModel<QualityDraft>({ required: true });
const triggers = Object.entries(triggerNames).map(([value, label]) => ({ value, label }));
</script>
<template>
  <section class="quality-fields section-gap">
    <label class="enable"
      ><a-switch v-model:checked="form.enabled" :disabled="disabled" aria-label="发布后自动回退" />发布后自动回退</label
    >
    <template v-if="form.enabled">
      <p class="field-hint">
        每台采集器单独核对，只恢复该机仍有效的原规则。以下四项同时满足时视为持续丢包。样本不足或出现没有勾选的异常时停止发布，保留新规则。
      </p>
      <div class="thresholds">
        <label
          >丢包率（%）<a-input-number
            aria-label="丢包率"
            v-model:value="form.drop"
            :min="0.01"
            :max="100"
            :precision="2"
            :disabled="disabled"
        /></label>
        <label
          >增幅（百分点）<a-input-number
            aria-label="较基线增幅"
            v-model:value="form.increase"
            :min="0.01"
            :max="100"
            :precision="2"
            :disabled="disabled"
        /></label>
        <label
          >持续时间（秒）<a-input-number
            aria-label="持续时间"
            v-model:value="form.duration"
            :min="1"
            :max="3600"
            :precision="0"
            :disabled="disabled"
        /></label>
        <label
          >最小样本量（包）<a-input-number
            aria-label="最小样本量"
            v-model:value="form.packets"
            :min="1"
            :max="Number.MAX_SAFE_INTEGER"
            :precision="0"
            :disabled="disabled"
        /></label>
        <label v-if="batchSeconds === undefined"
          >观察时间（秒）<a-input-number
            aria-label="质量观察时间"
            v-model:value="form.observation"
            :min="30"
            :max="3600"
            :precision="0"
            :disabled="disabled"
        /></label>
      </div>
      <p class="field-hint">以装载前最近一个有效统计区间为基线，基线和连续丢包区间均须达到最小样本量。</p>
      <fieldset class="triggers">
        <legend>这些异常也自动回退</legend>
        <a-checkbox-group v-model:value="form.triggers" :options="triggers" :disabled="disabled" />
      </fieldset>
      <div v-if="form.triggers.includes('alerts')" class="thresholds">
        <label
          >告警量倍数<a-input-number
            aria-label="告警量倍数"
            v-model:value="form.ratio"
            :min="2"
            :max="1000"
            :precision="0"
            :disabled="disabled"
        /></label>
        <label
          >每分钟最少告警<a-input-number
            aria-label="每分钟最少告警"
            v-model:value="form.alerts"
            :min="1"
            :max="1000000"
            :precision="0"
            :disabled="disabled"
        /></label>
      </div>
      <p v-if="form.triggers.length" class="field-hint">
        除引擎退出外，异常须持续达到上面的持续时间。发布前已经存在的异常不能作为回退依据，此时不会开始装载。
      </p>
      <p v-if="!validPolicy(qualityInput(form, batchSeconds))" class="field-hint">{{ qualityError }}</p>
    </template>
  </section>
</template>
<style scoped>
.quality-fields,
.thresholds label {
  display: grid;
  gap: 8px;
}
.enable {
  display: flex;
  align-items: center;
  gap: 8px;
  width: fit-content;
}
.thresholds {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(125px, 1fr));
  gap: 12px;
}
.thresholds :deep(.ant-input-number) {
  width: 100%;
}
.triggers {
  margin: 0;
  padding: 0;
  border: 0;
}
.triggers legend {
  margin-bottom: 8px;
  font-size: inherit;
}
.quality-fields p {
  margin: 0;
}
</style>
