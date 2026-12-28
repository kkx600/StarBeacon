import { shallowRef, watch } from 'vue';
import { readSensorDirectory } from '@starbeacon/shared/sensors.ts';
import type { SensorDirectory } from '@starbeacon/shared/sensorDirectory.ts';
import { session } from './session';

// 探针名称在各列表与筛选项中反复用到，读取后保留一分钟。
export function sensorNames(): SensorDirectory {
  const names = shallowRef<ReadonlyMap<string, string>>(new Map());
  let loadedAt = 0,
    reading: Promise<void> | undefined,
    controller: AbortController | undefined;
  watch(
    () => session.current.value?.id,
    () => {
      controller?.abort();
      reading = undefined;
      loadedAt = 0;
      names.value = new Map();
    },
  );
  function load() {
    if (reading) return reading;
    if (Date.now() - loadedAt < 60_000) return Promise.resolve();
    const current = new AbortController();
    controller = current;
    reading = readSensorDirectory(session.api, current.signal)
      .then(rows => {
        if (current.signal.aborted) return;
        names.value = new Map(rows.map(row => [row.id, row.name || row.id]));
        loadedAt = Date.now();
      })
      // 名称只用于显示，读取失败时各处仍显示编号。
      .catch(() => undefined)
      .finally(() => {
        if (controller === current) reading = undefined;
      });
    return reading;
  }
  return { names, load };
}
