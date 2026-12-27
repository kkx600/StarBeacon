import { expect, it } from 'vitest';
import { engineSupported } from '../packages/shared/src/engine';

it('检测引擎按最低版本判断，更新的正式版本都可用', () => {
  for (const version of ['8.0.7', '8.0.9', '8.0.10', '8.1.0', '9.0.0', '10.0.0'])
    expect(engineSupported(version), version).toBe(true);
  for (const version of ['8.0.6', '7.0.12', '7.10.9', '', '8.0', '8.0.9-dev', undefined, 8])
    expect(engineSupported(version), String(version)).toBe(false);
});
