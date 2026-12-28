import type { Sensor } from '@starbeacon/shared/types.ts';
import { formatTime } from '@starbeacon/shared/types.ts';

// 探针隧道固定使用 TLS 1.3 与双向证书，未连接时没有握手结果可显示。
export function connectionTitle(sensor: Sensor) {
  const link = sensor.connection;
  return link
    ? `${link.cipher_suite}，双向证书验证。证书 ${formatTime(link.certificate_expires_at)} 到期，到期前自动续签`
    : '探针未连接，没有当前加密状态';
}

export function openCollector(sensor: Sensor) {
  window.open(`/collector/${encodeURIComponent(sensor.id)}/`, '_blank', 'noopener');
}

export function consoleHint(sensor: Sensor) {
  if (sensor.console) return '经加密隧道打开采集器管理页面，不需要再次登录';
  if (sensor.status !== 'online') return '探针不在线';
  return '探针没有建立管理通道：版本较旧，或在本机关闭了平台管理';
}
