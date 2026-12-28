import { onScopeDispose, shallowReadonly, shallowRef } from 'vue';
import { ApiError } from '@starbeacon/shared/api.ts';
import type { Sensor } from '@starbeacon/shared/types.ts';
import { upgradeSteps, validUpgradeView } from '@starbeacon/shared/upgrades.ts';
import { session } from '../../session';

export interface CollectorProgress {
  state: 'waiting' | 'sending' | 'running' | 'done' | 'failed';
  text: string;
}
// 采集器重启后需要重新建立管理通道，规则较多时引擎装载也要时间。
const patience = 10 * 60 * 1000;

// 逐台升级：一台确认正常运行后才开始下一台，失败时停止，不影响其余采集器。
export function useCollectorUpgrades() {
  const progress = shallowRef<Record<string, CollectorProgress>>({});
  const running = shallowRef(false);
  let controller: AbortController | undefined;

  function report(id: string, state: CollectorProgress['state'], text: string) {
    progress.value = { ...progress.value, [id]: { state, text } };
  }
  const pause = (signal: AbortSignal) =>
    new Promise<void>(resolve => {
      const timer = setTimeout(done, 3000);
      function done() {
        clearTimeout(timer);
        signal.removeEventListener('abort', done);
        resolve();
      }
      signal.addEventListener('abort', done);
    });

  async function follow(id: string, version: string, signal: AbortSignal) {
    const deadline = Date.now() + patience;
    while (Date.now() < deadline) {
      await pause(signal);
      if (signal.aborted) return;
      try {
        const value = await session.api.request<unknown>(`/sensors/${encodeURIComponent(id)}/console/upgrade`, {
          signal,
        });
        if (!validUpgradeView(value)) throw new Error('采集器返回的升级状态不完整。');
        if (value.pending) continue;
        if (value.active && value.active.phase !== 'stuck') {
          const phase = value.active.phase;
          report(id, 'running', upgradeSteps.find(item => item.phase === phase)?.title ?? '正在升级');
          continue;
        }
        const last = value.active ?? value.history[0];
        if (value.version === version && last?.phase === 'done') return;
        throw new Error(last?.message || '采集器没有切换到新版本。');
      } catch (cause) {
        if (signal.aborted) return;
        // 服务重启期间通道断开，等待它重新连接。
        if (cause instanceof ApiError && [0, 502, 503, 504].includes(cause.status)) {
          report(id, 'running', '正在重启，等待重新连接');
          continue;
        }
        throw cause;
      }
    }
    throw new Error('10 分钟内没有恢复连接，请到采集器主机上查看状态。');
  }

  async function start(sensors: readonly Pick<Sensor, 'id'>[], version: string) {
    if (running.value || !sensors.length) return;
    const current = new AbortController();
    controller = current;
    running.value = true;
    progress.value = Object.fromEntries(sensors.map(item => [item.id, { state: 'waiting', text: '等待' }]));
    try {
      for (const { id } of sensors) {
        report(id, 'sending', '正在传送升级包');
        try {
          await session.api.request(`/upgrade/collectors/${encodeURIComponent(id)}`, {
            method: 'POST',
            body: { version },
            signal: current.signal,
          });
          report(id, 'running', '正在升级');
          await follow(id, version, current.signal);
        } catch (cause) {
          if (current.signal.aborted) return;
          report(id, 'failed', cause instanceof Error ? cause.message : '升级失败。');
          for (const [other, item] of Object.entries(progress.value))
            if (item.state === 'waiting') report(other, 'failed', '前一台没有成功，已停止');
          return;
        }
        if (current.signal.aborted) return;
        report(id, 'done', `已升级到 ${version}`);
      }
    } finally {
      if (controller === current) running.value = false;
    }
  }
  onScopeDispose(() => controller?.abort());
  return { progress: shallowReadonly(progress), running: shallowReadonly(running), start };
}
