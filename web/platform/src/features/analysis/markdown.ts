import MarkdownIt from 'markdown-it';

export interface AnswerSource {
  id: string;
  label: string;
  value: string;
}

// 回答来自模型，不允许 HTML，也不加载图片，避免借图片地址向外发送内容。
const markdown = new MarkdownIt({ html: false, linkify: true, breaks: true, typographer: false });
markdown.disable('image');
markdown.validateLink = url => /^(https?:|mailto:)/i.test(url.trim());
const escape = markdown.utils.escapeHtml;

markdown.renderer.rules.link_open = (tokens, index, options, _env, self) => {
  const token = tokens[index]!;
  token.attrSet('target', '_blank');
  token.attrSet('rel', 'noopener noreferrer nofollow');
  return self.renderToken(tokens, index, options);
};
// 宽表格在自己的区域内滚动，不撑开对话。
markdown.renderer.rules.table_open = () => '<div class="answer-table"><table>';
markdown.renderer.rules.table_close = () => '</table></div>';
// [[编号]] 是平台统计的引用，显示为序号，悬停可以看到统计值。
markdown.inline.ruler.before('link', 'platform_source', (state, silent) => {
  if (state.src.slice(state.pos, state.pos + 2) !== '[[') return false;
  const end = state.src.indexOf(']]', state.pos + 2);
  if (end < 0) return false;
  const source = (state.env.sources as Map<string, AnswerSource>).get(state.src.slice(state.pos + 2, end));
  if (!source) return false;
  if (!silent) state.push('platform_source', '', 0).meta = { ...source };
  state.pos = end + 2;
  return true;
});
markdown.renderer.rules.platform_source = (tokens, index, _options, env) => {
  const source = tokens[index]!.meta as unknown as AnswerSource;
  const used = env!.used as string[];
  if (!used.includes(source.id)) used.push(source.id);
  const note = escape(`${source.label}：${source.value}`);
  return `<sup class="answer-source" tabindex="0" title="${note}" aria-label="来源 ${note}">${used.indexOf(source.id) + 1}</sup>`;
};

/** 把回答转换为可以安全显示的 HTML，并返回引用到的统计。 */
export function renderAnswer(text: string, sources: readonly AnswerSource[] = []) {
  const env = { sources: new Map(sources.map(item => [item.id, item])), used: [] as string[] };
  const html = markdown.render(text, env);
  return { html, used: env.used.map(id => env.sources.get(id)!) };
}
