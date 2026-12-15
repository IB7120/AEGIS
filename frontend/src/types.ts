// Shapes returned by the hub API. Field names match the dashboard's current mock data.

export type ApprovalStatus =
  | "PENDING_APPROVAL"
  | "APPROVED"
  | "PASSIVE_ONLY"
  | "BYOD_PASSIVE_ONLY"
  | "BLOCKED_EXCLUDED";

export interface PendingAsset {
  id: number;
  siteId: string;
  ip: string;
  mac: string;
  hostname: string;
  vlan: number | null;
  vendor: string;
  deviceClass: string;
  status: ApprovalStatus;
}

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
export type AlertStatus = "NEW" | "ACKNOWLEDGED" | "SNOOZED" | "RESOLVED";

export interface FleetAlertItem {
  id: number;
  cveId: string;
  title: string;
  headline: string;
  severity: Severity;
  compositeScore: number;
  inCisaKev: boolean;
  affectedSites: number;
  status: AlertStatus;
  requiresUnverifiedWarning?: boolean;
  uiWarningBanner?: string;
}
