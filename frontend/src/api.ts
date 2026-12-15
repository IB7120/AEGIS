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
}

export interface SiteSummary {
  site_id: string;
  assets: number;
  pending: number;
  open_findings: number;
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
  if (!resp.ok) throw new Error(`${url} returned HTTP ${resp.status}`);
  return resp.json() as Promise<T>;
}

export const SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
