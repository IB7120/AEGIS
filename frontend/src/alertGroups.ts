import { SEVERITIES, type Alert, type Severity } from "./api";

/**
 * The hub raises one alert per (CVE, asset role), so one CVE on both the Head
 * Office servers and the POS boxes arrives as two alerts. The dashboard shows
 * one row per CVE and lists the per-role alerts inside it.
 */
export interface AlertGroup {
  key: string;
  cveId: string | null;
  headline: string;
  severity: Severity; // worst member tier
  score: number; // highest member score
  inKev: boolean;
  noPatch: boolean;
  siteIds: string[]; // union across members
  assetCount: number;
  packages: string[];
  members: Alert[]; // highest score first
}

const rank = (s: Severity) => SEVERITIES.indexOf(s);

export function groupAlerts(alerts: Alert[]): AlertGroup[] {
  const byKey = new Map<string, Alert[]>();
  for (const a of alerts) {
    const key = a.cve_id ?? `alert-${a.id}`;
    byKey.set(key, [...(byKey.get(key) ?? []), a]);
  }
  const groups: AlertGroup[] = [];
  for (const [key, list] of byKey) {
    const members = [...list].sort((x, y) => y.composite_risk_score - x.composite_risk_score);
    const top = members[0];
    groups.push({
      key,
      cveId: top.cve_id,
      headline: top.headline ?? top.cve_id ?? top.title,
      severity: members.map((m) => m.severity).sort((x, y) => rank(x) - rank(y))[0],
      score: Math.round(top.composite_risk_score),
      inKev: members.some((m) => m.in_cisa_kev),
      noPatch: members.some((m) => m.patch_available === false),
      siteIds: [...new Set(members.flatMap((m) => m.affected_site_ids))].sort(),
      assetCount: new Set(members.flatMap((m) => m.affected_asset_ids)).size,
      packages: [...new Set(members.flatMap((m) => m.packages))],
      members,
    });
  }
  return groups.sort((a, b) => b.score - a.score || rank(a.severity) - rank(b.severity));
}

/** "DEMO-2026-0001 affecting 2 POS Back-of-House Systems across 2 sites" -> "2 POS Back-of-House Systems across 2 sites" */
export function scopeOf(alert: Alert): string {
  const m = alert.title.match(/affecting (.+)$/);
  return m ? m[1] : alert.title;
}

export function matchesSearch(g: AlertGroup, q: string): boolean {
  if (!q) return true;
  const hay = [g.cveId, g.headline, ...g.packages, ...g.siteIds, ...g.members.map((m) => m.title)].join(" ").toLowerCase();
  return q.toLowerCase().split(/\s+/).filter(Boolean).every((word) => hay.includes(word));
}
