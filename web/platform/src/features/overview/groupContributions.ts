export interface GroupCompany {
  tenant_id: string;
  name: string;
}

export type Contribution<S extends GroupCompany, C> = S & { counts?: C; error?: string };

// 分别读取各家委托的统计，最后按仍有效的公司和期间合计。单家公司暂不可读时保留其状态。
export async function readGroupContributions<S extends GroupCompany, C>(
  signal: AbortSignal,
  sources: () => Promise<S[]>,
  counts: (source: S) => Promise<C>,
  previous: Contribution<S, C>[],
  only?: string,
  sameScope: (left: S, right: S) => boolean = () => true,
): Promise<Contribution<S, C>[]> {
  const list = await sources();
  if (signal.aborted) return [];
  const old = new Map(previous.map(row => [row.tenant_id, row]));
  const result: Contribution<S, C>[] = list.map(source => {
    const saved = old.get(source.tenant_id);
    return only && source.tenant_id !== only && saved && sameScope(saved, source)
      ? { ...saved, ...source }
      : { ...source };
  });
  const work = result.filter(row => !only || row.tenant_id === only);
  const queue = work.values();
  async function run() {
    for (const row of queue) {
      if (signal.aborted) return;
      try {
        row.counts = await counts(row);
      } catch (cause) {
        if (!signal.aborted) row.error = cause instanceof Error ? cause.message : '统计暂不可用';
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(3, work.length) }, run));
  if (signal.aborted) return [];
  const final = work.length ? await sources() : list;
  const byID = new Map(result.map(row => [row.tenant_id, row]));
  return final.map(source => {
    const row = byID.get(source.tenant_id);
    return row && sameScope(row, source) ? { ...row, ...source } : { ...source };
  });
}
