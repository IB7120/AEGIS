import { useEffect, useState } from "react";

// Hash routes keep the page across a refresh and need no server-side rewrites in nginx.
// "#/alerts?tier=CRITICAL" -> path ["alerts"], query tier=CRITICAL
// "#/sites/DEMO-HO"        -> path ["sites", "DEMO-HO"]
function parse(): string[] {
  const path = window.location.hash.replace(/^#\/?/, "").split("?")[0];
  const parts = path.split("/").filter(Boolean).map(decodeURIComponent);
  return parts.length ? parts : ["overview"];
}

/** Current route parts, plus the raw hash so a page can remount when a link changes its query. */
export function useRoute(): { path: string[]; hash: string } {
  const [state, setState] = useState(() => ({ path: parse(), hash: window.location.hash }));
  useEffect(() => {
    const onChange = () => setState({ path: parse(), hash: window.location.hash });
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);
  return state;
}

export function href(...parts: string[]): string {
  return "#/" + parts.map(encodeURIComponent).join("/");
}

/** href with a query string: hrefQ(["alerts"], { tier: "CRITICAL" }) -> "#/alerts?tier=CRITICAL" */
export function hrefQ(parts: string[], query: Record<string, string>): string {
  const qs = new URLSearchParams(query).toString();
  return href(...parts) + (qs ? `?${qs}` : "");
}

export function navigate(...parts: string[]): void {
  window.location.hash = href(...parts);
}

/** Query string of the current hash route. */
export function hashQuery(): URLSearchParams {
  const hash = window.location.hash;
  const i = hash.indexOf("?");
  return new URLSearchParams(i >= 0 ? hash.slice(i + 1) : "");
}

/** Rewrite the hash query without adding a history entry or firing hashchange. */
export function replaceHashQuery(params: URLSearchParams): void {
  const base = window.location.hash.split("?")[0] || "#/";
  const qs = params.toString();
  window.history.replaceState(null, "", qs ? `${base}?${qs}` : base);
}
