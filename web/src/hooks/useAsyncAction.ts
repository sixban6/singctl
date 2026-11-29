import { useCallback, useState } from 'react';
import { useToast } from '../ui';

export function errorMessage(err: unknown, fallback = '操作失败'): string {
  return err instanceof Error && err.message ? err.message : fallback;
}

export interface AsyncActionOptions<T> {
  successMessage?: string | ((res: T) => string);
  errorMessage?: string;
  silentError?: boolean;
  onSuccess?: (res: T) => unknown;
  onError?: (err: unknown) => void;
}

export function useAsyncAction() {
  const { success, error } = useToast();
  const [busyKey, setBusyKey] = useState<string | null>(null);

  const run = useCallback(
    async <T,>(key: string, fn: () => Promise<T>, opts?: AsyncActionOptions<T>): Promise<T | undefined> => {
      setBusyKey(key);
      try {
        const res = await fn();
        if (opts?.successMessage) {
          const msg = typeof opts.successMessage === 'function' ? opts.successMessage(res) : opts.successMessage;
          if (msg) success(msg);
        }
        await opts?.onSuccess?.(res);
        return res;
      } catch (err) {
        if (!opts?.silentError) error(errorMessage(err, opts?.errorMessage || '操作失败'));
        opts?.onError?.(err);
        return undefined;
      } finally {
        setBusyKey((prev) => (prev === key ? null : prev));
      }
    },
    [error, success],
  );

  return {
    busyKey,
    isBusy: busyKey !== null,
    isKeyBusy: (key: string) => busyKey === key,
    run,
  };
}
