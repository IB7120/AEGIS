import type { ReactNode } from "react";
import type { Severity } from "../api";

export const SEV_BG: Record<Severity, string> = {
  CRITICAL: "bg-sev-critical",
  HIGH: "bg-sev-high",
  MEDIUM: "bg-sev-medium",
  LOW: "bg-sev-low",
};

export const SEV_TEXT: Record<Severity, string> = {
  CRITICAL: "text-sev-critical-text",
  HIGH: "text-sev-high",
  MEDIUM: "text-sev-medium",
  LOW: "text-sev-low",
};

export const SEV_LABEL: Record<Severity, string> = {
  CRITICAL: "Critical",
  HIGH: "High",
  MEDIUM: "Medium",
  LOW: "Low",
};

/** Tier label: a coloured square plus the word, so colour never carries the meaning alone. */
export function SeverityTag({ severity }: { severity: Severity }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-ink">
      <span aria-hidden className={`inline-block h-2.5 w-2.5 ${SEV_BG[severity]}`} />
      {SEV_LABEL[severity]}
    </span>
  );
}

export function Tag({ children, tone = "neutral", title }: { children: ReactNode; tone?: "neutral" | "kev" | "warn"; title?: string }) {
  const tones = {
    neutral: "border-line-strong text-ink-muted",
    kev: "border-sev-critical/70 text-sev-critical-text",
    warn: "border-sev-medium/60 text-sev-medium",
  };
  return (
    <span title={title} className={`inline-block border px-1.5 py-px text-[10px] font-semibold uppercase tracking-wider ${tones[tone]}`}>
      {children}
    </span>
  );
}

export function Panel({ title, actions, children, className = "", bodyClass = "p-4" }: {
  title?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClass?: string;
}) {
  return (
    <section className={`border border-line bg-panel ${className}`}>
      {(title || actions) && (
        <header className="flex items-center justify-between gap-3 border-b border-line px-4 py-2.5">
          <h2 className="text-[11px] font-semibold uppercase tracking-[0.12em] text-ink-muted">{title}</h2>
          {actions}
        </header>
      )}
      <div className={bodyClass}>{children}</div>
    </section>
  );
}

export function Button({ children, onClick, variant = "default", disabled, type = "button", title }: {
  children: ReactNode;
  onClick?: () => void;
  variant?: "default" | "primary" | "ghost";
  disabled?: boolean;
  type?: "button" | "submit";
  title?: string;
}) {
  const variants = {
    default: "border border-line-strong bg-panel-2 text-ink hover:border-ink-faint hover:bg-[#1b232d]",
    primary: "border border-accent bg-accent-fill text-white hover:bg-accent-fill-hover",
    ghost: "border border-transparent text-ink-muted hover:text-ink hover:bg-panel-2",
  };
  return (
    <button type={type} title={title} disabled={disabled} onClick={onClick}
      className={`px-3 py-1.5 text-xs font-medium disabled:cursor-not-allowed disabled:opacity-40 ${variants[variant]}`}>
      {children}
    </button>
  );
}

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-3 border-b border-line pb-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-ink">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-ink-muted">{subtitle}</p>}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </div>
  );
}

export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="border border-dashed border-line-strong px-6 py-10 text-center">
      <p className="text-sm font-medium text-ink">{title}</p>
      {children && <p className="mt-1 text-sm text-ink-muted">{children}</p>}
    </div>
  );
}

/** A number with its label, for the overview strip. */
export function Stat({ label, value, note, accent, to }: { label: string; value: ReactNode; note?: ReactNode; accent?: string; to?: string }) {
  const body = (
    <>
      <div className="text-[11px] font-semibold uppercase tracking-[0.12em] text-ink-muted">{label}</div>
      <div className={`mt-1 text-2xl font-semibold tabular-nums ${accent ?? "text-ink"}`}>{value}</div>
      {note && <div className="mt-0.5 text-xs text-ink-faint">{note}</div>}
    </>
  );
  const box = "block border border-line bg-panel px-4 py-3";
  return to ? <a href={to} className={`${box} hover:border-line-strong hover:bg-panel-2`}>{body}</a> : <div className={box}>{body}</div>;
}

export const th = "px-3 py-2 text-left text-[11px] font-semibold uppercase tracking-wider text-ink-muted";
export const td = "px-3 py-2 align-top";

const APPROVAL: Record<string, { label: string; tone: string }> = {
  PENDING_APPROVAL: { label: "Pending", tone: "border-sev-medium/60 text-sev-medium" },
  APPROVED: { label: "Approved", tone: "border-line-strong text-ink" },
  PASSIVE_ONLY: { label: "Passive only", tone: "border-line-strong text-ink-muted" },
  BYOD_PASSIVE_ONLY: { label: "BYOD, passive", tone: "border-line-strong text-ink-muted" },
  BLOCKED_EXCLUDED: { label: "Excluded", tone: "border-line-strong text-ink-faint" },
};

export function ApprovalTag({ status }: { status: string }) {
  const a = APPROVAL[status] ?? { label: status, tone: "border-line-strong text-ink-muted" };
  return <span className={`inline-block whitespace-nowrap border px-1.5 py-px text-[10px] font-semibold uppercase tracking-wider ${a.tone}`}>{a.label}</span>;
}

/** Sortable column header: click to sort, click again to flip. */
export function SortHeader<K extends string>({ label, k, sort, onSort, align = "left" }: {
  label: string; k: K; sort: { key: K; dir: 1 | -1 }; onSort: (k: K) => void; align?: "left" | "right";
}) {
  const active = sort.key === k;
  return (
    <th className={`${th} ${align === "right" ? "text-right" : ""}`} aria-sort={active ? (sort.dir === 1 ? "ascending" : "descending") : "none"}>
      <button type="button" onClick={() => onSort(k)} className={`uppercase tracking-wider hover:text-ink ${active ? "text-ink" : ""}`}>
        {label}<span aria-hidden className="ml-1 inline-block w-2">{active ? (sort.dir === 1 ? "▲" : "▼") : ""}</span>
      </button>
    </th>
  );
}

export const searchInput = "border border-line-strong bg-canvas px-3 py-1.5 text-sm text-ink placeholder:text-ink-faint focus:border-accent focus:outline-none";

/** One short device description: the likely device class, or the vendor when the class is unknown. */
export function deviceLabel(vendor: string | null, deviceClass: string | null): { text: string; title: string } {
  const known = deviceClass && deviceClass !== "Unknown" ? deviceClass : null;
  return { text: known ?? vendor ?? "Unknown", title: [vendor, deviceClass].filter(Boolean).join(" · ") };
}
