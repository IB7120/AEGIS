import { useEffect, useState } from "react";

// Hash routes keep the page across a refresh and need no server-side rewrites in nginx.
// "#/alerts" -> ["alerts"], "#/sites/DEMO-HO" -> ["sites", "DEMO-HO"]
function parse(): string[] {
  const parts = window.location.hash.replace(/^#\/?/, "").split("/").filter(Boolean).map(decodeURIComponent);
  return parts.length ? parts : ["overview"];
}

export function useRoute(): string[] {
  const [route, setRoute] = useState(parse);
  useEffect(() => {
    const onChange = () => setRoute(parse());
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);
  return route;
}

export function href(...parts: string[]): string {
  return "#/" + parts.map(encodeURIComponent).join("/");
}

export function navigate(...parts: string[]): void {
  window.location.hash = href(...parts);
}
