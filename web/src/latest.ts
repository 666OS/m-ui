export interface LatestRequestGuard {
  begin: () => { seq: number; signal: AbortSignal };
  isCurrent: (seq: number, signal?: AbortSignal) => boolean;
  cancel: () => void;
}

export function createLatestGuard(): LatestRequestGuard {
  let seq = 0;
  let controller: AbortController | null = null;

  return {
    begin() {
      controller?.abort();
      const next = new AbortController();
      controller = next;
      return { seq: ++seq, signal: next.signal };
    },
    isCurrent(id: number, signal?: AbortSignal) {
      return id === seq && !signal?.aborted;
    },
    cancel() {
      seq++;
      controller?.abort();
      controller = null;
    },
  };
}
