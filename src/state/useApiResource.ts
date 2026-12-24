import { useCallback, useEffect, useRef, useState } from 'react';

export interface ApiResource<T> {
  data: T | null;
  loading: boolean;
  refreshing: boolean;
  error: unknown;
  reload: () => Promise<T | null>;
  setData: (next: T | null) => void;
}

/**
 * Small read helper for V1.1 admin endpoints: loads once on mount, exposes a
 * manual reload (never polls), ignores stale responses and keeps the previous
 * snapshot while refreshing so tables don't flash empty.
 */
export function useApiResource<T>(loader: () => Promise<T>): ApiResource<T> {
  const loaderRef = useRef(loader);
  useEffect(() => {
    loaderRef.current = loader;
  }, [loader]);
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const seq = useRef(0);

  const reload = useCallback(async (): Promise<T | null> => {
    const current = ++seq.current;
    setError(null);
    setRefreshing(true);
    try {
      const result = await loaderRef.current();
      if (current !== seq.current) return null;
      setData(result);
      return result;
    } catch (err) {
      if (current !== seq.current) return null;
      setError(err);
      return null;
    } finally {
      if (current === seq.current) {
        setLoading(false);
        setRefreshing(false);
      }
    }
  }, []);

  useEffect(() => {
    let active = true;
    const current = ++seq.current;
    (async () => {
      setLoading(true);
      setRefreshing(true);
      setError(null);
      try {
        const result = await loaderRef.current();
        if (!active || current !== seq.current) return;
        setData(result);
      } catch (err) {
        if (!active || current !== seq.current) return;
        setError(err);
      } finally {
        if (active && current === seq.current) {
          setLoading(false);
          setRefreshing(false);
        }
      }
    })();
    return () => {
      active = false;
      seq.current += 1;
    };
  }, []);

  return { data, loading, refreshing, error, reload, setData };
}
