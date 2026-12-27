// 检测引擎的最低版本，只限制下限，更高的版本一律接受，与后端 contract.MinimumEngineVersion 一致。
export const minimumEngineVersion = '8.0.7';

export function engineSupported(version: unknown): boolean {
  const parse = (text: string) => /^(\d{1,4})\.(\d{1,4})\.(\d{1,4})$/.exec(text)?.slice(1).map(Number);
  const actual = typeof version === 'string' ? parse(version) : undefined;
  if (!actual) return false;
  const minimum = parse(minimumEngineVersion)!;
  const difference = actual.findIndex((part, index) => part !== minimum[index]);
  return difference < 0 || actual[difference]! > minimum[difference]!;
}
