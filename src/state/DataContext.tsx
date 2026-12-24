import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { ApiError, apiErrorMessage, apiGet } from '../lib/api';
import { applyBootstrap, applyDashboard } from '../data/live';
import type { BootstrapData, DashboardRange, TimeRangeId } from '../types';
import { useAuth } from './AuthContext';

interface DataContextValue {
  data: BootstrapData | null;
  loading: boolean;
  refreshing: boolean;
  error: string | null;
  refresh: () => Promise<BootstrapData | null>;
  clearError: () => void;
  dashboardLoadingRange: TimeRangeId | null;
  dashboardError: string | null;
  loadDashboard: (range: TimeRangeId) => Promise<void>;
}

const DataContext = createContext<DataContextValue | null>(null);

export function DataProvider({ children }: { children: ReactNode }) {
  const { status } = useAuth();
  const [data, setData] = useState<BootstrapData | null>(null);
  // DataProvider only mounts inside the authenticated route guard, so the first bootstrap fetch is always pending.
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [dashboardLoadingRange, setDashboardLoadingRange] = useState<TimeRangeId | null>(null);
  const [dashboardError, setDashboardError] = useState<string | null>(null);
  const requestSeq = useRef(0);
  const dashboardSeq = useRef(0);

  const refresh = useCallback(async (): Promise<BootstrapData | null> => {
    const seq = ++requestSeq.current;
    setError(null);
    try {
      const snapshot = await apiGet<BootstrapData>('/api/bootstrap');
      if (seq !== requestSeq.current) return null;
      applyBootstrap(snapshot);
      setData(snapshot);
      return snapshot;
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return null;
      if (seq === requestSeq.current) setError(apiErrorMessage(err));
      return null;
    }
  }, []);

  // Fetch bootstrap whenever an authenticated session appears; clear on sign-out.
  useEffect(() => {
    if (status !== 'authenticated') {
      // On sign-out the route guard unmounts this provider; clear the live bindings so no
      // previous session's records can be read after the next login.
      requestSeq.current += 1;
      dashboardSeq.current += 1;
      applyBootstrap(null);
      return;
    }

    let cancelled = false;
    const seq = ++requestSeq.current;
    (async () => {
      // State updates happen inside the async task (after the effects phase) to avoid cascading renders.
      await Promise.resolve();
      if (cancelled || seq !== requestSeq.current) return;
      setLoading(true);
      setRefreshing(false);
      setError(null);
      try {
        const snapshot = await apiGet<BootstrapData>('/api/bootstrap');
        if (cancelled || seq !== requestSeq.current) return;
        applyBootstrap(snapshot);
        setData(snapshot);
      } catch (err) {
        if (cancelled || seq !== requestSeq.current) return;
        if (err instanceof ApiError && err.status === 401) return;
        setError(apiErrorMessage(err));
      } finally {
        if (!cancelled && seq === requestSeq.current) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [status]);

  const reload = useCallback(async (): Promise<BootstrapData | null> => {
    setRefreshing(true);
    try {
      return await refresh();
    } finally {
      setRefreshing(false);
    }
  }, [refresh]);

  const loadDashboard = useCallback(async (range: TimeRangeId) => {
    const seq = ++dashboardSeq.current;
    setDashboardLoadingRange(range);
    setDashboardError(null);
    try {
      const payload = await apiGet<DashboardRange>(`/api/dashboard?range=${encodeURIComponent(range)}`);
      if (seq !== dashboardSeq.current) return;
      if (!payload || typeof payload !== 'object' || !payload.metrics) {
        throw new Error('The gateway returned an unexpected dashboard payload.');
      }
      applyDashboard(payload);
    } catch (err) {
      if (seq !== dashboardSeq.current) return;
      if (err instanceof ApiError && err.status === 401) return;
      setDashboardError(apiErrorMessage(err));
    } finally {
      if (seq === dashboardSeq.current) setDashboardLoadingRange(null);
    }
  }, []);

  const clearError = useCallback(() => setError(null), []);

  const value = useMemo<DataContextValue>(
    () => ({
      data,
      loading,
      refreshing,
      error,
      refresh: reload,
      clearError,
      dashboardLoadingRange,
      dashboardError,
      loadDashboard,
    }),
    [data, loading, refreshing, error, reload, clearError, dashboardLoadingRange, dashboardError, loadDashboard],
  );

  return <DataContext.Provider value={value}>{children}</DataContext.Provider>;
}

export function useData(): DataContextValue {
  const context = useContext(DataContext);
  if (!context) throw new Error('useData must be used inside <DataProvider>');
  return context;
}
