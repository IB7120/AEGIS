import { useCallback, useEffect, useState } from "react";
import { getJson, Unauthorized, type Alert, type Asset, type QuarantineRequest, type SiteSummary, type VlanChange } from "./api";

export interface Fleet {
  alerts: Alert[];
  pending: Asset[];
  sites: SiteSummary[];
  quarantinePending: QuarantineRequest[];
  vlanPending: VlanChange[];
  loaded: boolean;
  error: string | null;
  lastLoaded: Date | null;
  refresh: () => Promise<void>;
}

const REFRESH_MS = 60_000;

/** Loads the data every page shares, and reloads it every minute. */
export function useFleet(onUnauthorized: () => void): Fleet {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [pending, setPending] = useState<Asset[]>([]);
  const [sites, setSites] = useState<SiteSummary[]>([]);
  const [quarantinePending, setQuarantinePending] = useState<QuarantineRequest[]>([]);
  const [vlanPending, setVlanPending] = useState<VlanChange[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lastLoaded, setLastLoaded] = useState<Date | null>(null);

  const refresh = useCallback(async () => {
    try {
      const [a, p, s, q, v] = await Promise.all([
        getJson<Alert[]>("/api/v1/alerts"),
        getJson<Asset[]>("/api/v1/assets?status=PENDING_APPROVAL"),
        getJson<SiteSummary[]>("/api/v1/sites"),
        getJson<QuarantineRequest[]>("/api/v1/quarantine?status=PENDING"),
        getJson<VlanChange[]>("/api/v1/vlan-changes?status=PENDING"),
      ]);
      setVlanPending(v);
      setQuarantinePending(q);
      setAlerts(a);
      setPending(p);
      setSites(s);
      setError(null);
      setLastLoaded(new Date());
    } catch (e) {
      if (e instanceof Unauthorized) return onUnauthorized();
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoaded(true);
    }
  }, [onUnauthorized]);

  useEffect(() => {
    refresh();
    const timer = window.setInterval(refresh, REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [refresh]);

  return { alerts, pending, sites, quarantinePending, vlanPending, loaded, error, lastLoaded, refresh };
}
