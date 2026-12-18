// Hub API shapes and fetch helpers. Field names follow the hub's JSON (snake_case).
export type ApprovalStatus =
  | "PENDING_APPROVAL"
  | "APPROVED"
  | "PASSIVE_ONLY"
  | "BYOD_PASSIVE_ONLY"
  | "BLOCKED_EXCLUDED";

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
export type AlertStatus = "NEW" | "ACKNOWLEDGED" | "SNOOZED" | "RESOLVED";

export interface Remediation {
  executive_summary: string;
  remediation_steps: string[];
  cited_advisory_reference: string;
  draft_script: { script_type: string; review_banner: string; content: string } | null;
}

export interface Alert {
  id: number;
  cve_id: string | null;
  title: string;
  headline: string | null;
  packages: string[];
  severity: Severity;
  composite_risk_score: number;
  in_cisa_kev: boolean;
  epss_score: number;
  patch_available: boolean | null;
  affected_site_ids: string[];
  affected_asset_ids: number[];
  status: AlertStatus;
  requires_unverified_warning: boolean;
  ui_warning_banner: string | null;
  remediation: Remediation | null;
}

export interface AlertFinding {
  asset_id: number;
  site_id: string;
  ip_address: string;
  hostname: string | null;
  package: string;
  installed_version: string;
  fixed_version: string | null;
  advisory_id: string | null;
}

export interface Asset {
  id: number;
  site_id: string;
  ip_address: string;
  mac_address: string;
  hostname: string | null;
  vlan_id: number | null;
  role: string;
  status: ApprovalStatus;
  vendor: string | null;
  device_class: string | null;
  os_release: string | null;
  os_family?: string | null;
  auth_scan_eligible: boolean;
  first_seen: string | null;
  last_seen: string | null;
  last_scan_at: string | null;
  open_findings: number;
}

export interface Finding {
  id: number;
  cve_id: string;
  advisory_id: string | null;
  package: string;
  installed_version: string;
  fixed_version: string | null;
  patch_available: boolean | null;
  distro_priority: string | null;
  cvss_score: number | null;
  first_seen: string | null;
  asset_id: number;
  site_id: string;
  hostname: string | null;
  ip_address: string;
  role: string | null;
}

export interface SiteSummary {
  site_id: string;
  assets: number;
  pending: number;
  open_findings: number;
  last_seen: string | null;
}

export class Unauthorized extends Error {}

export async function getJson<T>(url: string): Promise<T> {
  const resp = await fetch(url);
  if (resp.status === 401) throw new Unauthorized();
  if (!resp.ok) throw new Error(`${url} returned HTTP ${resp.status}`);
  return resp.json() as Promise<T>;
}

export async function postJson<T = unknown>(url: string, body: unknown): Promise<T> {
  const resp = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (resp.status === 401) throw new Unauthorized();
  if (!resp.ok) {
    // The hub explains refusals in "detail" (e.g. why a VLAN change can't go ahead); show that
    const detail = await resp.json().then((b) => b?.detail).catch(() => null);
    throw new Error(typeof detail === "string" ? detail : `${url} returned HTTP ${resp.status}`);
  }
  return resp.json() as Promise<T>;
}

export const SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

/** "4 min ago", "3 h ago", "12 Dec" for an ISO timestamp. */
export function ago(iso: string | null | undefined): string {
  if (!iso) return "never";
  const then = new Date(iso);
  const s = (Date.now() - then.getTime()) / 1000;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  if (s < 7 * 86400) return `${Math.floor(s / 86400)} d ago`;
  return then.toLocaleDateString([], { day: "numeric", month: "short", year: "numeric" });
}

/** Worst open tier per site, from the alerts' affected site lists. */
export function worstTierBySite(alerts: Alert[]): Map<string, Severity> {
  const out = new Map<string, Severity>();
  for (const a of alerts) {
    if (a.status === "RESOLVED") continue;
    for (const site of a.affected_site_ids) {
      const cur = out.get(site);
      if (!cur || SEVERITIES.indexOf(a.severity) < SEVERITIES.indexOf(cur)) out.set(site, a.severity);
    }
  }
  return out;
}

export type QuarantineStatus = "PENDING" | "APPLIED" | "FAILED" | "REJECTED" | "RELEASED" | "DRY_RUN";

export interface QuarantineRequest {
  id: number;
  asset_id: number;
  site_id: string;
  mac_address: string;
  hostname: string | null;
  ip_address: string | null;
  reason: string;
  cve_ids: string[];
  status: QuarantineStatus;
  trigger: string | null;
  requested_by: string;
  requested_at: string;
  decided_by: string | null;
  decided_at: string | null;
  policy: string | null;
  result: string | null;
}

/** Meraki gear is read from the Meraki Dashboard API; os_family is "Cisco Meraki <model>". */
export function isMerakiGear(a: { os_family?: string | null }): boolean {
  return (a.os_family ?? "").startsWith("Cisco Meraki");
}

export interface QuarantineSettings {
  configured: boolean;
  quarantine_policy: string;
  auto_mode: "off" | "dry_run" | "live";
  rogue_vlans: number[];
  store_daily_max: number;
  fleet_daily_max: number;
  guest_policy: string | null;
}

export interface Camera {
  asset_id: number;
  site_id: string;
  hostname: string | null;
  ip_address: string;
  mac_address: string;
  vlan_id: number | null;
  source: "meraki" | "agent";
  make: string;
  model: string | null;
  firmware: string | null;
  approval: string | null;
  health: "online" | "offline" | "alerting" | "dormant";
  health_source: "meraki" | "agent";
  last_seen: string | null;
  open_findings: number;
  kev_findings: number;
  camera_vlans: number[];
  wrong_vlan: boolean;
  vlan_change: { id: number; status: VlanChangeStatus; to_vlan: number; to_label: string | null } | null;
}

export interface CamerasResponse {
  summary: { total: number; online: number; offline: number; wrong_vlan: number; with_kev: number; with_findings: number; sites: number };
  cameras: Camera[];
  offline_minutes: number;
}

export type VlanChangeStatus = "PENDING" | "APPLIED" | "FAILED" | "REJECTED" | "REVERTED";

export interface VlanChange {
  id: number;
  asset_id: number;
  site_id: string;
  mac_address: string;
  hostname: string | null;
  ip_address: string | null;
  to_vlan: number;
  to_label: string | null;
  from_vlan: number | null;
  reason: string;
  status: VlanChangeStatus;
  requested_by: string;
  requested_at: string;
  decided_by: string | null;
  decided_at: string | null;
  switch_name: string | null;
  switch_serial: string | null;
  port_id: string | null;
  result: string | null;
}

export interface VlanProfiles {
  profiles: { name: string; vlan: number }[];
  camera_vlans: number[];
  configured: boolean;
  meraki_configured: boolean;
}
