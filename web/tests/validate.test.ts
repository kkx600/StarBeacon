import { describe, expect, it } from 'vitest';
import {
  hasFields,
  isCount,
  isDateText,
  isID,
  isInteger,
  isLimitations,
  isRecord,
  isSHA256,
} from '../packages/shared/src/utils/validate';

describe('接口响应通用判断', () => {
  it('多出的字段不影响结果，缺少字段或结构不符时拒绝', () => {
    expect(hasFields({ id: 'a', name: '', extra: 1 }, ['id', 'name'])).toBe(true);
    expect(hasFields({ id: 'a' }, ['id', 'name'])).toBe(false);
    expect(hasFields(Object.create({ id: 'a' }), ['id'])).toBe(false);
    for (const value of [null, undefined, [], 'text', 1]) expect(isRecord(value)).toBe(false);
  });

  it('编号、摘要、时间与计数不接受近似值', () => {
    expect(isID('sensor_1')).toBe(true);
    for (const value of ['', 'Bad', '../a', 'a'.repeat(65), 1]) expect(isID(value)).toBe(false);
    expect(isSHA256('a'.repeat(64))).toBe(true);
    expect(isSHA256('A'.repeat(64))).toBe(false);
    expect(isDateText('2026-12-27T00:00:00Z')).toBe(true);
    expect(isDateText(0)).toBe(false);
    expect(isCount(0)).toBe(true);
    for (const value of [-1, 1.5, '1', NaN]) expect(isCount(value)).toBe(false);
    expect(isInteger(3, 1, 3)).toBe(true);
    expect(isInteger(4, 1, 3)).toBe(false);
  });

  it('限制说明的条数由服务端决定，空列表与控制字符仍拒绝', () => {
    for (const size of [1, 5, 8]) expect(isLimitations(Array(size).fill('仅供参考'))).toBe(true);
    for (const value of [[], [''], [' 前置空格'], ['a\u0000'], Array(33).fill('过多'), null])
      expect(isLimitations(value)).toBe(false);
  });
});
