// 接口响应的通用判断。响应可以多出未知字段，只核对页面用到的字段。
export const isRecord = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
export const hasFields = (v: unknown, names: readonly string[]): v is Record<string, unknown> =>
  isRecord(v) && names.every(name => Object.hasOwn(v, name));
export const isID = (v: unknown): v is string => typeof v === 'string' && /^[a-z0-9][a-z0-9_-]{0,63}$/.test(v);
export const isSHA256 = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
export const isDateText = (v: unknown): v is string => typeof v === 'string' && Number.isFinite(Date.parse(v));
export const isCount = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
export const isInteger = (v: unknown, min: number, max: number): v is number =>
  typeof v === 'number' && Number.isSafeInteger(v) && v >= min && v <= max;
// 限制说明的条数和措辞由服务端决定，页面只负责完整展示。
export const isLimitations = (v: unknown): v is string[] =>
  Array.isArray(v) &&
  v.length >= 1 &&
  v.length <= 32 &&
  v.every(s => typeof s === 'string' && s.trim() === s && s !== '' && [...s].length <= 256 && !/\p{Cc}/u.test(s));
