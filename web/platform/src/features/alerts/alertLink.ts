// 直接打开指定告警。时间用于缩小检索范围，告警页据此只查该条并展开详情。
export function alertLink(id: string, at: string) {
  return { path: '/alerts/list', query: { alert: id, at } };
}
