import type { ModelCapabilities, ProviderKind } from './models';

// 各服务商的地址与请求写法取自其公开接口文档，选中后自动填好，管理员只需填写密钥和模型。
export interface ModelPreset {
  key: string;
  name: string;
  hint: string;
  kind: ProviderKind;
  base_url: string;
  external: boolean;
  example: string;
  capabilities: ModelCapabilities;
}

const compatible: ModelCapabilities = { legacy_token_field: true };
export const modelPresets: ModelPreset[] = [
  {
    key: 'openai',
    name: 'OpenAI',
    hint: 'Responses API',
    kind: 'openai_responses',
    base_url: 'https://api.openai.com/v1',
    external: true,
    example: '填写控制台显示的模型名称',
    capabilities: { vision: true, web_search: 'builtin' },
  },
  {
    key: 'claude',
    name: 'Claude',
    hint: 'Messages API',
    kind: 'anthropic_messages',
    base_url: 'https://api.anthropic.com',
    external: true,
    example: 'claude-opus-5-6',
    capabilities: { vision: true, web_search: 'builtin' },
  },
  {
    key: 'qwen',
    name: '通义千问',
    hint: '阿里云百炼',
    kind: 'openai_chat',
    base_url: 'https://dashscope.aliyuncs.com/compatible-mode/v1',
    external: true,
    example: 'qwen-plus',
    capabilities: { ...compatible, web_search: 'qwen' },
  },
  {
    key: 'deepseek',
    name: 'DeepSeek',
    hint: '深度求索',
    kind: 'openai_chat',
    base_url: 'https://api.deepseek.com',
    external: true,
    example: 'deepseek-flash',
    capabilities: { ...compatible, web_search: 'deepseek', structured_output: 'json_object' },
  },
  {
    key: 'zhipu',
    name: '智谱 GLM',
    hint: '智谱开放平台',
    kind: 'openai_chat',
    base_url: 'https://open.bigmodel.cn/api/paas/v4',
    external: true,
    example: 'glm-5.3',
    capabilities: { ...compatible, web_search: 'zhipu', structured_output: 'json_object' },
  },
  {
    key: 'kimi',
    name: 'Kimi',
    hint: '月之暗面',
    kind: 'openai_chat',
    base_url: 'https://api.moonshot.cn/v1',
    external: true,
    example: '填写控制台显示的模型名称',
    capabilities: { ...compatible, vision: true },
  },
  {
    key: 'volcengine',
    name: '豆包',
    hint: '火山方舟',
    kind: 'openai_responses',
    base_url: 'https://ark.cn-beijing.volces.com/api/v3',
    external: true,
    example: '填写模型或接入点编号',
    capabilities: { vision: true, web_search: 'builtin' },
  },
  {
    key: 'private',
    name: '本地部署',
    hint: 'vLLM、Ollama 等',
    kind: 'openai_chat',
    base_url: '',
    external: false,
    example: '填写服务启动时的模型名称',
    capabilities: { ...compatible },
  },
  {
    key: 'other',
    name: '其他',
    hint: '兼容接口',
    kind: 'openai_chat',
    base_url: '',
    external: true,
    example: '填写提供方支持的模型名称',
    capabilities: {},
  },
];

/** 按地址识别服务商，识别不出时归为本地部署或其他。 */
export function presetFor(baseURL: string, external: boolean) {
  const host = (value: string) => {
    try {
      return new URL(value).hostname;
    } catch {
      return '';
    }
  };
  const target = host(baseURL);
  return (
    modelPresets.find(item => item.base_url && host(item.base_url) === target) ??
    modelPresets.find(item => item.key === (external ? 'other' : 'private'))!
  );
}

/** 上下文大小按常用写法显示，如 128K、1M。 */
export function tokenSize(value: number) {
  if (value >= 1_000_000) return `${Number((value / 1_000_000).toFixed(1))}M`;
  if (value % 1024 === 0 && value >= 1024) return `${value / 1024}K`;
  return value >= 1000 ? `${Number((value / 1000).toFixed(1))}K` : String(value);
}
