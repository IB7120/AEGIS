import { useState } from "react";
import { getJson, postJson, type Alert, type AlertFinding, type AlertStatus } from "../api";
import type { Fleet } from "../fleet";
import { Button, EmptyState, PageHeader, SEV_TEXT, SeverityTag, Tag, td, th } from "../components/ui";

const STATUS_LABEL: Record<AlertStatus, string> = {
  NEW: "New",
  ACKNOWLEDGED: "Acknowledged",
  SNOOZED: "Snoozed",
  RESOLVED: "Resolved",
};

function AlertDetail({ alert, findings, onStatus }: {
  alert: Alert;
  findings: AlertFinding[] | null;
  onStatus: (s: AlertStatus) => void;
}) {
  const r = alert.remediation;
  return (
    <div className="space-y-4 border-t border-line bg-canvas/60 px-4 py-4 text-sm">
      {alert.requires_unverified_warning && alert.ui_warning_banner && (
        <div role="note" className="border-l-2 border-sev-medium bg-sev-medium/10 px-3 py-2 font-medium text-ink">{alert.ui_warning_banner}</div>
      )}
      <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-xs sm:grid-cols-4">
        <div><dt className="text-ink-faint">Advisory</dt><dd className="font-mono text-ink">{alert.cve_id}</dd></div>
        <div><dt className="text-ink-faint">Packages</dt><dd className="font-mono text-ink">{alert.packages.join(", ") || "n/a"}</dd></div>
        <div><dt className="text-ink-faint">EPSS</dt><dd className="tabular-nums text-ink">{(alert.epss_score * 100).toFixed(1)}%</dd></div>
        <div><dt className="text-ink-faint">Vendor patch</dt><dd className="text-ink">{alert.patch_available === false ? "Not yet released" : alert.patch_available ? "Available" : "Unknown"}</dd></div>
      </dl>

      {r && (
        <div className="space-y-2">
          <h3 className="text-[11px] font-semibold uppercase tracking-wider text-ink-muted">Remediation advice</h3>
          <p className="text-ink">{r.executive_summary}</p>
          <ol className="ml-5 list-decimal space-y-1 text-ink">
            {r.remediation_steps.map((step, i) => <li key={i}>{step}</li>)}
          </ol>
          <p className="text-xs text-ink-faint">Source: {r.cited_advisory_reference}</p>
          {r.draft_script && (
            <div>
              <div className="text-xs font-semibold text-sev-medium">{r.draft_script.review_banner}</div>
              {/* Rendered as text, never as HTML: React escapes it */}
              <pre className="mt-1 overflow-x-auto whitespace-pre-wrap border border-line bg-black/50 p-3 font-mono text-xs">{r.draft_script.content}</pre>
            </div>
          )}
        </div>
      )}

      <div>
        <h3 className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-ink-muted">Affected assets</h3>
        {findings === null ? (
          <p className="text-xs text-ink-faint">Loading…</p>
        ) : findings.length === 0 ? (
          <p className="text-xs text-ink-faint">No open findings recorded for this alert.</p>
        ) : (
          <div className="overflow-x-auto border border-line">
            <table className="w-full text-xs">
              <thead className="border-b border-line bg-panel">
                <tr><th className={th}>Site</th><th className={th}>Host</th><th className={th}>Package</th><th className={th}>Installed</th><th className={th}>Fixed in</th><th className={th}>Advisory</th></tr>
              </thead>
              <tbody className="font-mono">
                {findings.map((f) => (
                  <tr key={`${f.asset_id}-${f.package}`} className="border-b border-line/70 last:border-0">
                    <td className={td}>{f.site_id}</td>
                    <td className={td}>{f.hostname || f.ip_address}</td>
                    <td className={td}>{f.package}</td>
                    <td className={td}>{f.installed_version}</td>
                    <td className={td}>{f.fixed_version ?? <span className="text-sev-medium">no fix yet</span>}</td>
                    <td className={td}>{f.advisory_id}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="flex flex-wrap gap-2">
        <Button onClick={() => onStatus("ACKNOWLEDGED")} disabled={alert.status === "ACKNOWLEDGED"}>Acknowledge</Button>
        <Button onClick={() => onStatus("SNOOZED")} disabled={alert.status === "SNOOZED"}>Snooze</Button>
        <Button onClick={() => onStatus("RESOLVED")}>Mark resolved</Button>
      </div>
    </div>
  );
}

export default function Alerts({ fleet }: { fleet: Fleet }) {
  const { alerts, loaded, refresh } = fleet;
  const [openId, setOpenId] = useState<number | null>(null);
  const [findings, setFindings] = useState<AlertFinding[] | null>(null);

  const toggle = async (id: number) => {
    if (openId === id) return setOpenId(null);
    setOpenId(id);
    setFindings(null);
    try {
      setFindings(await getJson<AlertFinding[]>(`/api/v1/alerts/${id}/findings`));
    } catch {
      setFindings([]);
    }
  };

  const setStatus = async (id: number, status: AlertStatus) => {
    await postJson(`/api/v1/alerts/${id}/status`, { status });
    await refresh();
  };

  return (
    <>
      <PageHeader title="Fleet alerts" subtitle="Open alerts across all sites, highest composite risk first." />
      {loaded && alerts.length === 0 ? (
        <EmptyState title="No open fleet alerts">Alerts appear after the nightly scan, or run one from the README.</EmptyState>
      ) : (
        <div className="border border-line bg-panel">
          <div className="hidden grid-cols-[110px_64px_1fr_90px_120px] border-b border-line md:grid">
            <div className={th}>Tier</div><div className={`${th} text-right`}>Score</div><div className={th}>Alert</div>
            <div className={`${th} text-right`}>Sites</div><div className={th}>Status</div>
          </div>
          <ul>
            {alerts.map((a) => {
              const open = openId === a.id;
              return (
                <li key={a.id} className="border-b border-line last:border-0">
                  <button onClick={() => toggle(a.id)} aria-expanded={open}
                    className={`grid w-full grid-cols-[1fr_auto] items-start gap-x-3 gap-y-1 px-1 py-1 text-left text-sm hover:bg-panel-2 md:grid-cols-[110px_64px_1fr_90px_120px] md:items-center md:gap-0 ${open ? "bg-panel-2" : ""}`}>
                    <div className={td}><SeverityTag severity={a.severity} /></div>
                    <div className={`${td} text-right text-base font-semibold tabular-nums ${SEV_TEXT[a.severity]}`}>
                      {Math.round(a.composite_risk_score)}<span className="text-xs font-normal text-ink-faint">/100</span>
                    </div>
                    <div className={`${td} col-span-2 md:col-span-1`}>
                      <div className="font-medium text-ink">{a.headline ?? a.cve_id}</div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-xs text-ink-faint">
                        <span>{a.title}</span>
                        {a.in_cisa_kev && <Tag tone="kev" title="Listed in CISA's Known Exploited Vulnerabilities catalogue">CISA KEV</Tag>}
                        {a.patch_available === false && <Tag tone="warn">No vendor patch</Tag>}
                      </div>
                    </div>
                    <div className={`${td} hidden text-right tabular-nums md:block`}>{a.affected_site_ids.length}</div>
                    <div className={`${td} hidden text-xs md:block ${a.status === "NEW" ? "text-ink" : "text-ink-muted"}`}>{STATUS_LABEL[a.status]}</div>
                  </button>
                  {open && <AlertDetail alert={a} findings={findings} onStatus={(s) => setStatus(a.id, s)} />}
                </li>
              );
            })}
          </ul>
        </div>
      )}
    </>
  );
}
