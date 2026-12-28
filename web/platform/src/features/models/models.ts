import { statusTerms } from '@starbeacon/shared/terms.ts';
export type ProviderKind = 'openai_responses' | 'openai_chat' | 'anthropic_messages' | 'jev' | 'laya';
export type SearchStyle = 'builtin' | 'search_options' | 'qwen' | 'zhipu' | 'deepseek';
/** 模型能接收的内容和请求写法。旧配置没有这些字段。 */
export interface ModelCapabilities {
  context_tokens?: number;
  vision?: boolean;
  web_search?: SearchStyle;
  search_by_default?: boolean;
  structured_output?: 'json_object' | 'prompt';
  legacy_token_field?: boolean;
  effort?: 'low' | 'medium' | 'high';
}
export interface CatalogModel {
  id: string;
  name?: string;
  context_tokens?: number;
  max_output_tokens?: number;
  vision?: boolean;
}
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
export interface ModelProvider extends ModelCapabilities {
  id: string;
  revision: number;
  name: string;
  kind: ProviderKind;
  base_url: string;
  model: string;
  enabled: boolean;
  allow_external: boolean;
  skip_tls_verify?: boolean;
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
  config: ModelCapabilities & {
    name: string;
    kind: ProviderKind;
    base_url: string;
    model: string;
    api_key: string;
    enabled: boolean;
    allow_external: boolean;
    skip_tls_verify?: boolean;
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
  playbook_draft: '编排草稿',
  plugin_generation: '联动插件生成',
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
  stream: '流式输出',
  vision: '图片识别',
  search: '联网搜索',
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
/** 某类任务默认使用的模型：优先取模型配置中指定的，没有指定时取第一个可用的。报告不指定模型时只出统计结果。 */
export function defaultProvider(
  routes: readonly ModelRoute[],
  purpose: ModelPurpose,
  providers: readonly Pick<ModelProvider, 'id' | 'enabled' | 'has_key'>[],
) {
  const wanted = routes.find(item => item.purpose === purpose)?.provider_id,
    usable = providers.filter(item => item.enabled && item.has_key);
  return usable.find(item => item.id === wanted) ?? (purpose === 'report' ? undefined : usable[0]);
}
export const providerNames: Record<ProviderKind, string> = {
  openai_responses: 'OpenAI Responses',
  openai_chat: 'OpenAI Chat Completions',
  anthropic_messages: 'Claude Messages',
  jev: 'Jev 分类接口',
  laya: 'Laya 分类接口',
};
export const searchStyles: Record<SearchStyle, string> = {
  builtin: '接口自带的搜索工具',
  search_options: 'web_search_options 参数（OpenAI 搜索模型）',
  qwen: 'enable_search 参数（通义千问）',
  zhipu: 'web_search 工具（智谱）',
  deepseek: 'deepseek_web_search 工具（DeepSeek）',
};
/** 联网写法与协议有关，只列出当前协议可用的。 */
export const searchChoices = (kind: ProviderKind): SearchStyle[] =>
  kind === 'openai_chat' ? ['search_options', 'qwen', 'zhipu', 'deepseek'] : ['builtin'];
export const defaultContext = 32768;
export const generativeKind = (kind: ProviderKind) => kind !== 'jev' && kind !== 'laya';
export const generativeProvider = (p: ModelProvider) => p.enabled && generativeKind(p.kind);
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
  context_exceeded: '内容超出模型的上下文大小，请求没有发送',
  search_source_missing: '接口返回了回答，但没有给出联网来源',
  target_denied: '平台没有获准访问这个地址，内网地址需要部署管理员授权',
  certificate_untrusted: '服务端证书不受信任',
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
  incomplete_output: '达到输出上限，回答不完整',
  provider_refused: '提供方拒绝生成内容',
  unexpected_tool_call: '响应包含未授权的工具调用',
  model_revision_mismatch: '实际返回模型与配置标识不一致',
  decision_abstained: '模型选择拒答',
  capability_output_mismatch: '接口返回的结果未达到验证要求',
  evaluation_label_mismatch: '模型分类与评测标签不一致',
};
