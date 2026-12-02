import { statusTerms } from '@starbeacon/shared/terms.ts';
export type ProviderKind = 'openai_responses' | 'openai_chat' | 'jev' | 'laya';
export interface ModelPrice {
  currency: string;
  input_micros_per_million: number;
  output_micros_per_million: number;
}
export interface ModelCost {
  currency: string;
  micros: number;
}
export interface ModelUsage {
  input_tokens: number;
  output_tokens: number;
  total_tokens: number;
}
export interface ModelResult {
  state: string;
  code: string;
  returned_model?: string;
  usage: ModelUsage | null;
  cost?: ModelCost;
  decision?: { choice: string; confidence: number };
  evaluation?: { sample_id: string; sha256: string; expected: string; observed: string; matched: boolean };
  http_status?: number;
  duration_ms?: number | null;
}
export interface ModelCheck {
  id: string;
  provider_revision: number;
  purpose?: ModelProbe;
  state: string;
  result: ModelResult;
  created_at: string;
  finished_at: string | null;
}
export interface ModelProvider {
  id: string;
  revision: number;
  name: string;
  kind: ProviderKind;
  base_url: string;
  model: string;
  enabled: boolean;
  allow_external: boolean;
  max_output_tokens: number;
  timeout_seconds: number;
  daily_requests: number;
  price?: ModelPrice;
  triage_job_micros?: number;
  triage_day_micros?: number;
  has_key: boolean;
  updated_at: string;
  check: ModelCheck | null;
  probes?: ModelCheck[];
}
export interface ModelChange {
  id: string;
  expected_revision: number;
  replace_key: boolean;
  config: {
    name: string;
    kind: ProviderKind;
    base_url: string;
    model: string;
    api_key: string;
    enabled: boolean;
    allow_external: boolean;
    max_output_tokens: number;
    timeout_seconds: number;
    daily_requests: number;
    price?: ModelPrice;
    triage_job_micros?: number;
    triage_day_micros?: number;
  };
}
export const modelPurposes = {
  triage: '告警研判',
  chat: '智能对话',
  report: '报告生成',
  rule_generation: '规则生成',
} as const;
export type ModelPurpose = keyof typeof modelPurposes;
export interface ModelRoute {
  purpose: ModelPurpose;
  provider_id: string;
  provider_revision: number;
  revision: number;
}
export interface ModelRouteChange {
  purpose: ModelPurpose;
  provider_id: string;
  expected_revision: number;
}
export const modelProbes = {
  connection: '连接验证',
  structured: '结构化输出',
  tool: '工具调用',
  stream: '流式输出与取消',
  domain: '领域评测',
} as const;
export type ModelProbe = keyof typeof modelProbes;
export interface ModelEvaluationInput {
  sample_id: string;
  observation: string;
  expected: string;
  allow_context: boolean;
}
export const evaluationLabels: Record<string, string> = {
  investigate: '待调查',
  routine: '可能的日常活动',
  insufficient: '证据不足',
};
export function routedProvider(
  routes: readonly ModelRoute[],
  purpose: ModelPurpose,
  providers: readonly Pick<ModelProvider, 'id' | 'revision' | 'enabled'>[],
) {
  const route = routes.find(item => item.purpose === purpose);
  if (!route?.provider_id) return;
  return providers.find(p => p.enabled && p.id === route.provider_id && p.revision === route.provider_revision);
}
export const providerNames: Record<ProviderKind, string> = {
  openai_responses: 'Responses API',
  openai_chat: 'Chat Completions API',
  jev: 'Jev 分类接口',
  laya: 'Laya 分类接口',
};
export const generativeProvider = (p: ModelProvider) => p.enabled && p.kind !== 'jev' && p.kind !== 'laya';
export const formatModelCost = (cost?: ModelCost) =>
  cost
    ? `${(cost.micros / 1_000_000).toLocaleString('zh-CN', { maximumFractionDigits: 6 })} ${cost.currency}`
    : '无数据';
export const checkNames: Record<string, string> = {
  running: '验证中',
  succeeded: '已验证',
  failed: '验证失败',
  uncertain: '结果未知',
  refused: '提供方拒答',
  incomplete: '不完整',
};
export const checkTones = {
  running: 'info',
  succeeded: statusTerms.已验证,
  failed: statusTerms.验证失败,
  uncertain: statusTerms.结果未知,
  refused: 'warning',
  incomplete: statusTerms.不完整,
} as const;
export const resultNames: Record<string, string> = {
  completed: '接口已返回有效结果',
  invalid_config: '模型配置或请求参数无效',
  target_denied: '目标不在允许的网络范围内',
  response_too_large: '响应超过读取上限',
  provider_redirect: '提供方返回重定向，调用已停止',
  provider_rejected: '提供方拒绝请求',
  provider_rate_limited: '提供方限制请求频率',
  provider_result_unknown: '请求可能已执行，结果未知',
  request_cancelled: '请求在发送前取消',
  provider_unavailable: '提供方暂不可连接',
  invalid_response: '提供方响应不符合约定',
  invalid_usage: '提供方返回的用量不一致',
  empty_response: '提供方未返回文本',
  incomplete_output: '提供方未完成输出',
  provider_refused: '提供方拒绝生成内容',
  unexpected_tool_call: '响应包含未授权的工具调用',
  model_revision_mismatch: '实际返回模型与配置标识不一致',
  decision_abstained: '模型选择拒答',
  capability_output_mismatch: '接口返回的结果未达到验证要求',
  evaluation_label_mismatch: '模型分类与评测标签不一致',
};
