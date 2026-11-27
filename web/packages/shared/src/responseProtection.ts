export interface ResponseProtection {
  schema_version: 'response.protection.v1';
  command_sha256: string;
  check_sha256: string;
  check: {
    schema_version: 'watchlist-response-check.v1';
    checked_at: string;
    state_sha256: string;
    matches: readonly unknown[];
  };
}

const hash = /^[a-f0-9]{64}$/;
const object = (value: unknown): value is Record<string, unknown> =>
  !!value && typeof value === 'object' && !Array.isArray(value);

// 新封禁和隔离须携带同事务的保护核对，时间绑定原授权。回读和解除引用原任务。
export function validResponseProtection(
  value: unknown,
  kind: string,
  requestedAt: string,
  expiresAt: string,
): value is ResponseProtection | undefined {
  if (kind !== 'response.block' && kind !== 'response.isolate') return value === undefined;
  if (
    !object(value) ||
    Object.keys(value).length !== 4 ||
    value.schema_version !== 'response.protection.v1' ||
    typeof value.command_sha256 !== 'string' ||
    !hash.test(value.command_sha256) ||
    typeof value.check_sha256 !== 'string' ||
    !hash.test(value.check_sha256) ||
    !object(value.check)
  )
    return false;
  const check = value.check;
  if (
    Object.keys(check).length !== 4 ||
    check.schema_version !== 'watchlist-response-check.v1' ||
    typeof check.checked_at !== 'string' ||
    typeof check.state_sha256 !== 'string' ||
    !hash.test(check.state_sha256) ||
    !Array.isArray(check.matches) ||
    check.matches.length !== 0
  )
    return false;
  const at = Date.parse(check.checked_at),
    requested = Date.parse(requestedAt),
    expiry = Date.parse(expiresAt);
  return (
    Number.isFinite(at) &&
    Number.isFinite(requested) &&
    Number.isFinite(expiry) &&
    Math.abs(at - requested) <= 30000 &&
    at < expiry
  );
}
