export interface SearchField {
  name: string;
  label: string;
  type: string;
  aliases: string[];
  operators: string[];
}
interface CompletionRange {
  start: number;
  end: number;
  prefix: string;
}
export interface SearchOperator {
  name: string;
  label: string;
  range: CompletionRange;
}
const tokenCharacter = /[A-Za-z0-9_@.]/;
const types = new Set(['protocol', 'ip', 'mac', 'port', 'identifier', 'time', 'string', 'keyword', 'text']);
const operatorLabels: Record<string, string> = {
  '==': '任意值等于',
  '!=': '全部值不等于',
  '===': '全部值等于',
  '!==': '任意值不等于',
  in: '属于集合',
  '>': '大于',
  '>=': '大于或等于',
  '<': '小于',
  '<=': '小于或等于',
  contains: '包含',
};
const operators = new Set(['exists', ...Object.keys(operatorLabels)]);

export function readSearchFields(value: unknown): SearchField[] {
  if (
    !value ||
    typeof value !== 'object' ||
    !('fields' in value) ||
    !Array.isArray(value.fields) ||
    value.fields.length > 256
  )
    throw new Error('检索字段目录不完整，请重试');
  const names = new Set<string>();
  return value.fields.map((field: unknown) => {
    if (!field || typeof field !== 'object') throw new Error('检索字段目录格式无效');
    const f = field as Record<string, unknown>;
    if (
      typeof f.name !== 'string' ||
      !/^[@A-Za-z_][A-Za-z0-9_@.]{0,127}$/.test(f.name) ||
      names.has(f.name) ||
      typeof f.label !== 'string' ||
      !f.label ||
      f.label.length > 256 ||
      typeof f.type !== 'string' ||
      !types.has(f.type) ||
      !Array.isArray(f.aliases) ||
      f.aliases.length > 32 ||
      f.aliases.some(a => typeof a !== 'string' || !/^[@A-Za-z_][A-Za-z0-9_@.]{0,127}$/.test(a)) ||
      !Array.isArray(f.operators) ||
      f.operators.length > 16 ||
      f.operators.some(o => typeof o !== 'string' || !operators.has(o))
    )
      throw new Error('检索字段目录格式无效');
    names.add(f.name);
    return {
      name: f.name,
      label: f.label,
      type: f.type,
      aliases: [...f.aliases] as string[],
      operators: [...f.operators] as string[],
    };
  });
}

export function completionRange(source: string, cursor: number): CompletionRange | undefined {
  if (!Number.isInteger(cursor) || cursor < 0 || cursor > source.length) return;
  let quoted = false,
    escaped = false;
  for (let i = 0; i < cursor; i++) {
    const c = source[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (quoted && c === '\\') {
      escaped = true;
      continue;
    }
    if (c === '"') quoted = !quoted;
  }
  if (quoted) return;
  let start = cursor,
    end = cursor;
  while (start > 0 && tokenCharacter.test(source[start - 1]!)) start--;
  while (end < source.length && tokenCharacter.test(source[end]!)) end++;
  return { start, end, prefix: source.slice(start, cursor) };
}

export function suggestFields(
  source: string,
  cursor: number,
  fields: readonly SearchField[],
  explicit = false,
): SearchField[] {
  const range = completionRange(source, cursor);
  if (!range || (!range.prefix && !explicit)) return [];
  const prefix = range.prefix.toLowerCase();
  return fields
    .filter(field => [field.name, ...field.aliases].some(name => name.toLowerCase().startsWith(prefix)))
    .slice(0, 8);
}

export function suggestOperators(source: string, cursor: number, fields: readonly SearchField[]): SearchOperator[] {
  if (!completionRange(source, cursor)) return [];
  const fieldAndOperator = /(?:^|[\s(!])([@A-Za-z_][A-Za-z0-9_@.]*)(?:[ \t]+([A-Za-z_!<=>]*)|([!<=>]+))$/.exec(
    source.slice(0, cursor),
  );
  if (!fieldAndOperator) return [];
  const field = fields.find(
    field => field.name === fieldAndOperator[1] || field.aliases.includes(fieldAndOperator[1]!),
  );
  if (!field) return [];
  const prefix = fieldAndOperator[2] ?? fieldAndOperator[3] ?? '';
  let end = cursor;
  while (end < source.length && /[A-Za-z_!<=>]/.test(source[end]!)) end++;
  const range = { start: cursor - prefix.length, end, prefix };
  return field.operators
    .filter(name => name !== 'exists' && name.startsWith(prefix))
    .slice(0, 8)
    .map(name => ({ name, label: operatorLabels[name] ?? name, range }));
}

export function insertSearchOperator(source: string, operator: SearchOperator): { value: string; cursor: number } {
  const before = source.slice(0, operator.range.start);
  const after = source.slice(operator.range.end);
  const inserted = before + (/\s$/.test(before) ? '' : ' ') + operator.name;
  return { value: inserted + (/^\s/.test(after) ? after : ' ' + after), cursor: inserted.length + 1 };
}

export function insertSearchField(
  source: string,
  cursor: number,
  field: SearchField,
): { value: string; cursor: number } {
  const range = completionRange(source, cursor);
  const replace =
    range &&
    (range.prefix
      ? [field.name, ...field.aliases].some(name => name.toLowerCase().startsWith(range.prefix.toLowerCase()))
      : !source.slice(0, cursor).trim() ||
        /(?:\b(?:and|or|xor|not)|&&|\|\||\^\^|[(!])\s*$/.test(source.slice(0, cursor)));
  const start = replace ? range.start : source.length;
  const end = replace ? range.end : source.length;
  const before = source.slice(0, start),
    after = source.slice(end);
  const join = replace || !source.trim() ? '' : `${/\s$/.test(before) ? '' : ' '}and `;
  const existingComparison =
    /^\s*(?:==|!=|>=|<=|>|<|\b(?:eq|ne|any_eq|all_eq|any_ne|all_ne|ge|le|gt|lt|contains|in)\b)/.test(after);
  const operator = field.operators.includes('==') ? '==' : (field.operators.find(o => o !== 'exists') ?? '==');
  const suffix = field.type === 'protocol' || existingComparison ? '' : ` ${operator} `;
  const inserted = `${join}${field.name}${suffix}`;
  return { value: before + inserted + after, cursor: before.length + inserted.length };
}
