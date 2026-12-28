// 平台随附一份以 /console/ 为资源路径构建的采集器页面，经隧道管理探针时在平台域名下打开。
// 页面沿用平台登录，接口改走平台的代理地址，不直接访问采集器。
const managed = /^\/collector\/([a-z0-9][a-z0-9_-]{0,63})(?:\/|$)/.exec(window.location.pathname);

export const consoleSensor = managed?.[1] ?? '';
export const apiPrefix = consoleSensor ? `/api/v1/sensors/${consoleSensor}/console` : '/api/local/v1';
export const routeBase = consoleSensor ? `/collector/${consoleSensor}/` : import.meta.env.BASE_URL;
export const platformSensors = '/sensors/list';

export function returnToPlatform(path = platformSensors) {
  window.location.assign(path);
}
