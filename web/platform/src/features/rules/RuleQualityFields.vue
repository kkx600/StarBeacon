<script setup lang="ts">
import { Switch as ASwitch, InputNumber as AInputNumber } from 'ant-design-vue';
import { qualityInput, validPolicy, qualityError, type QualityDraft } from './quality';
defineProps<{ batchSeconds?: number; disabled: boolean }>();
const form = defineModel<QualityDraft>({ required: true });
</script>
<template>
  <section class="quality-fields section-gap">
    <label class="enable"
      ><a-switch
        v-model:checked="form.enabled"
        :disabled="disabled"
        aria-label="持续丢包自动回退"
      />持续丢包自动回退</label
    >
    <template v-if="form.enabled">
      <p class="field-hint">
        每台采集器单独核对。四项条件同时满足时，只回退到该机仍有效的原包。样本不足或出现其他异常时暂停核实。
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
.quality-fields p {
  margin: 0;
}
</style>
