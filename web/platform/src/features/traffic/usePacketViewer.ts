import { onScopeDispose, shallowRef } from 'vue';
import { session } from '../../session';

// 逐包查看依赖可选部署的离线解析环境，未部署时页面改用只解析包头的简易查看。
export function usePacketViewer() {
  const available = shallowRef(false),
    controller = new AbortController();
  if (session.current.value?.role !== 'admin') return available;
  void session.api
    .request<{ available: boolean }>('/packet-files/status', { signal: controller.signal })
    .then(value => (available.value = value.available))
    .catch(() => undefined);
  onScopeDispose(() => controller.abort());
  return available;
}
